"""PCAP download tools for FortiAnalyzer.

Provides tools for searching IPS/attack logs and downloading associated
PCAP (packet capture) files for forensic analysis and incident response.

Based on the fortianalyzer-pcap-downloader project workflow.
"""

import asyncio
import base64
import io
import logging
import os
import re
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from fortianalyzer_mcp.api.client import FortiAnalyzerClient
from fortianalyzer_mcp.server import get_faz_client, mcp
from fortianalyzer_mcp.tool_annotations import READ_ONLY
from fortianalyzer_mcp.tools.log_tools import _clamp_timeout, _page_filled, _run_logsearch_page
from fortianalyzer_mcp.utils.responses import redact
from fortianalyzer_mcp.utils.time_range import parse_time_range
from fortianalyzer_mcp.utils.validation import (
    ValidationError,
    assert_within_directory,
    base64_decoded_size,
    build_device_filter,
    get_default_adom,
    plain_filter_token,
    sanitize_filter_value,
    validate_adom,
    validate_cve,
    validate_ip_or_cidr,
    validate_ips_action,
    validate_output_path,
    validate_pcapurl,
    validate_port,
    validate_session_id,
    validate_severity,
)

logger = logging.getLogger(__name__)

# Constants
DEFAULT_SEARCH_TIMEOUT = 60
MAX_PCAP_SIZE = 50 * 1024 * 1024  # 50MB per PCAP file


def _get_client() -> FortiAnalyzerClient:
    """Get the FortiAnalyzer client instance."""
    client = get_faz_client()
    if not client:
        raise RuntimeError("FortiAnalyzer client not initialized")
    return client


def _has_capture_of(directory: Path, session_id: object) -> bool:
    """Whether ``directory`` holds a capture of ``session_id``.

    A capture is named ``<member>_<session>_<YYYYMMDD>_<HHMMSS>.pcap``, with
    ``_<n>`` before ``.pcap`` when the name was taken. The session id is read
    by its position from the end of the name, so a session id equal to the
    date, the time or the number of a name does not match it.
    """
    tail = re.compile(rf"_{re.escape(str(session_id))}_[0-9]{{8}}_[0-9]{{6}}(?:_[0-9]+)?\.pcap\Z")
    return any(tail.search(path.name) for path in directory.iterdir())


def _unused_path(directory: Path, filename: str) -> Path:
    """``directory / filename``, numbered ``<stem>_1<suffix>``, ``_2`` ... when taken.

    A capture name carries a timestamp to the second, so two captures saved
    in one second can get the same name. save_report numbers its files the
    same way.
    """
    candidate = directory / filename
    stem, suffix = os.path.splitext(filename)
    counter = 1
    while candidate.exists():
        candidate = directory / f"{stem}_{counter}{suffix}"
        counter += 1
    return candidate


async def _parse_time_range(time_range: str) -> dict[str, str]:
    """Parse time range using FAZ system TZ for alignment.

    Custom absolute ranges (``"start|end"``) skip the TZ lookup since
    the caller is already supplying explicit timestamps. Relative
    presets pull the cached FAZ timezone off the client so naive
    timestamps land in FAZ's local TZ.
    """
    if "|" in time_range:
        return parse_time_range(time_range)
    client = _get_client()
    faz_tz = await client.get_system_timezone()
    return parse_time_range(time_range, faz_tz=faz_tz)


def _build_ips_filter(
    severity: list[str] | None = None,
    attack_contains: str | None = None,
    attack_exact: str | None = None,
    action: list[str] | None = None,
    has_cve: bool = False,
    cve: str | None = None,
    srcip: str | None = None,
    dstip: str | None = None,
    srcport: int | None = None,
    dstport: int | None = None,
    session_id: int | None = None,
    has_pcap: bool = False,
) -> str | None:
    """Build FortiAnalyzer filter string for IPS log search.

    Args:
        severity: List of severities ["critical", "high", "medium", "low"]
        attack_contains: Partial match on attack name
        attack_exact: Exact match on attack name
        action: List of actions ["detected", "blocked", "dropped", "reset"]
        has_cve: Only return entries with CVE assigned
        cve: Specific CVE identifier (e.g., "CVE-2025-2945")
        srcip: Source IP address
        dstip: Destination IP address
        srcport: Source port
        dstport: Destination port
        session_id: Specific session ID
        has_pcap: Only return entries with PCAP available

    Returns:
        Filter string for FortiAnalyzer API, or None if no filters
    """
    filters = []

    # Severity filter: (severity="critical" or severity="high")
    # Each value validated against the severity allowlist.
    if severity:
        sev_values = [validate_severity(s) for s in severity]
        if len(sev_values) == 1:
            filters.append(f'severity="{sev_values[0]}"')
        else:
            sev_parts = [f'severity="{s}"' for s in sev_values]
            filters.append(f"({' or '.join(sev_parts)})")

    # Attack name filter (free text). sanitize_filter_value refuses what no
    # filter literal can hold and quotes the rest with the quote character the
    # value does not contain, before interpolation. Keep the baseline
    # `attack="..."` (single `=`, always quoted) form for backward compatibility.
    # One attack clause only: the second argument used to be dropped (#187).
    if attack_exact and attack_contains:
        raise ValidationError("pass attack_exact or attack_contains, not both")
    if attack_exact:
        safe = sanitize_filter_value(attack_exact, "attack_exact")
        if not safe.startswith(('"', "'")):
            safe = f'"{safe}"'
        filters.append(f"attack={safe}")
    elif attack_contains:
        # Wildcard search: attack=*Remote.Code.Execution*
        # The wildcard syntax requires an unquoted value, so a value that is
        # not a simple token is refused rather than quoted: neither quote
        # character fits here.
        safe = plain_filter_token(attack_contains, "attack_contains")
        filters.append(f"attack=*{safe}*")

    # Action filter: (action="blocked" or action="dropped")
    # Each value validated against the IPS action allowlist.
    if action:
        act_values = [validate_ips_action(a) for a in action]
        if len(act_values) == 1:
            filters.append(f'action="{act_values[0]}"')
        else:
            act_parts = [f'action="{a}"' for a in act_values]
            filters.append(f"({' or '.join(act_parts)})")

    # For cve, the IPs, the ports and the session ID only None means "not
    # supplied". A supplied "" or 0 has to reach its validator and be refused:
    # dropping it would run the search without the filter the caller asked for.

    # CVE filters
    if cve is not None:
        filters.append(f'cve="{validate_cve(cve)}"')
    elif has_cve:
        filters.append('cve!=""')

    # IP filters (validated as IP/CIDR)
    if srcip is not None:
        filters.append(f'srcip="{validate_ip_or_cidr(srcip, "srcip")}"')
    if dstip is not None:
        filters.append(f'dstip="{validate_ip_or_cidr(dstip, "dstip")}"')

    # Port filters (validated as integers 1-65535)
    if srcport is not None:
        filters.append(f"srcport=={validate_port(srcport, 'srcport')}")
    if dstport is not None:
        filters.append(f"dstport=={validate_port(dstport, 'dstport')}")

    # Session ID filter (validated as positive integer)
    if session_id is not None:
        filters.append(f"sessionid=={validate_session_id(session_id)}")

    # PCAP availability filter
    if has_pcap:
        filters.append('pcapurl!=""')

    if not filters:
        return None

    return " and ".join(filters)


@mcp.tool(annotations=READ_ONLY)
async def search_ips_logs(
    adom: str | None = None,
    severity: list[str] | None = None,
    attack_contains: str | None = None,
    attack_exact: str | None = None,
    action: list[str] | None = None,
    has_cve: bool = False,
    cve: str | None = None,
    srcip: str | None = None,
    dstip: str | None = None,
    srcport: int | None = None,
    dstport: int | None = None,
    has_pcap: bool = False,
    device: str | None = None,
    time_range: str = "24-hour",
    limit: int = 100,
    timeout: int = DEFAULT_SEARCH_TIMEOUT,
) -> dict[str, Any]:
    """Search IPS/attack logs with advanced filtering.

    Search FortiAnalyzer for IPS (Intrusion Prevention System) events
    with flexible filtering options. Returns log entries that can be
    used to download associated PCAP files.

    This is the right entry point for IPS work -- it filters on CVE and PCAP
    availability, which query_logs(logtype="attack", filters=[...]) cannot.
    Note the returned `tid` is NOT a pagination handle (see Returns); raise
    `limit` instead of trying to page, and pass has_pcap=True when the goal
    is a PCAP download.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)
        severity: Filter by severity levels. Options:
            - "critical": Critical severity attacks
            - "high": High severity attacks
            - "medium": Medium severity attacks
            - "low": Low severity attacks
            - "info": Informational
            Can provide multiple: ["critical", "high"]
        attack_contains: Partial match on attack name (e.g., "Remote.Code.Execution")
        attack_exact: Exact match on attack name. Pass this or
            attack_contains, not both.
        action: Filter by action taken. Options:
            - "detected": Attack detected but allowed
            - "blocked": Attack blocked
            - "dropped": Packet dropped
            - "reset": Connection reset
            Can provide multiple: ["blocked", "dropped"]
        has_cve: Only return attacks with CVE identifiers assigned
        cve: Filter by specific CVE (e.g., "CVE-2025-2945")
        srcip: Filter by source IP address
        dstip: Filter by destination IP address
        srcport: Filter by source port
        dstport: Filter by destination port
        has_pcap: Only return entries that have PCAP files available
        device: Device filter (serial number or "All_FortiGate")
        time_range: Time range for search. Options:
            - "5-min", "30-min": Recent minutes
            - "1-hour", "6-hour", "12-hour", "24-hour": Hours
            - "1-day", "7-day", "30-day": Days
            - Custom: "2024-01-01 00:00:00|2024-01-02 00:00:00"
        limit: Maximum results to return (default: 100, max: 1000)
        timeout: Search timeout in seconds (default: 60)

    Returns:
        dict with keys:
            - status: "success" or "error"
            - count: Number of logs found
            - total, total_is_known: FortiAnalyzer's match count for the search
            - total_is_lower_bound: True when the page filled; `total` is then a
              floor, because the search may have stopped before the end of the
              window
            - logs: List of IPS log entries with fields:
                - sessionid: Session ID (use for PCAP download)
                - attack: Attack/signature name
                - severity: Attack severity
                - action: Action taken
                - srcip, dstip: Source and destination IPs
                - srcport, dstport: Source and destination ports
                - cve: CVE identifier (if available)
                - pcapurl: PCAP URL (if available, use for download)
                - date, time: Event timestamp
            - filter_applied: Filter string used
            - tid: Reaped appliance task id (vestigial echo, not a pagination handle)
            - message: Error message if failed

    Example:
        >>> # Find critical and high severity attacks
        >>> result = await search_ips_logs(
        ...     severity=["critical", "high"],
        ...     time_range="7-day"
        ... )

        >>> # Find attacks with PCAP available from specific source
        >>> result = await search_ips_logs(
        ...     srcip="192.168.1.100",
        ...     has_pcap=True,
        ...     time_range="24-hour"
        ... )

        >>> # Find specific CVE attacks
        >>> result = await search_ips_logs(
        ...     cve="CVE-2025-2945",
        ...     action=["blocked", "dropped"]
        ... )
    """
    try:
        # Validate inputs
        adom = validate_adom(adom or get_default_adom())

        client = _get_client()

        # Build filter string
        filter_str = _build_ips_filter(
            severity=severity,
            attack_contains=attack_contains,
            attack_exact=attack_exact,
            action=action,
            has_cve=has_cve,
            cve=cve,
            srcip=srcip,
            dstip=dstip,
            srcport=srcport,
            dstport=dstport,
            has_pcap=has_pcap,
        )

        # Parse time range
        time_range_dict = await _parse_time_range(time_range)

        # Build device filter
        device_filter = build_device_filter(device)

        logger.info(f"Searching IPS logs: adom={adom}, filter={filter_str}")

        # Clamp here so the timed_out message reflects the effective budget.
        timeout = _clamp_timeout(timeout)
        # Run one search page (start -> poll logsearch_fetch until percentage>=100).
        # logtype "attack" for IPS logs.
        page = await _run_logsearch_page(
            client,
            adom=adom,
            logtype="attack",
            device_filter=device_filter,
            time_range=time_range_dict,
            filter=filter_str,
            offset=0,
            limit=limit,
            timeout=timeout,
        )

        if page["timed_out"]:
            return {
                "status": "error",
                "message": f"Search timed out after {timeout} seconds",
                "tid": page["tid"],
            }

        logs = page["logs"]
        total = page["total"]

        # Count how many have PCAP available
        pcap_available = sum(1 for log in logs if log.get("pcapurl"))

        # A full page may have stopped the search before the end of the
        # window, so its total-count is a floor (see _page_filled).
        total_is_lower_bound = total is not None and _page_filled(len(logs), limit)

        # When FAZ omits total-count, report the unknown honestly instead of
        # fabricating total=len(logs): a limit-capped page would otherwise be
        # indistinguishable from "exactly N matches" (silent truncation).
        response = {
            "status": "success",
            "count": len(logs),
            "pcap_available_count": pcap_available,
            "total": total,
            "total_is_known": total is not None and not total_is_lower_bound,
            "total_is_lower_bound": total_is_lower_bound,
            "logs": logs,
            "filter_applied": filter_str or "none",
            "tid": page["tid"],
            "time_range": time_range_dict,
        }
        if total is None:
            response["warning"] = (
                "Total match count is unavailable from FortiAnalyzer for this "
                "search; results are a single page and may be truncated. "
                "Narrow the time window or filter to be sure of full coverage."
            )
        elif total_is_lower_bound:
            response["warning"] = (
                f"This page filled, so FortiAnalyzer may have stopped the search before "
                f"the end of the window: total ({total}) is a lower bound. Use "
                "query_logs(logtype='attack', count_only=True) for the window's count."
            )
        return response

    except ValidationError as e:
        return {"status": "error", "message": f"Validation error: {e}"}
    except Exception as e:
        logger.error(f"Failed to search IPS logs: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def get_pcap_by_session(
    session_id: int,
    adom: str | None = None,
    device: str | None = None,
    time_range: str = "24-hour",
    output_dir: str = "~/Downloads",
    timeout: int = DEFAULT_SEARCH_TIMEOUT,
) -> dict[str, Any]:
    """Download PCAP file for a specific session ID.

    Searches for an IPS log entry by session ID and downloads the
    associated PCAP file if available.

    Args:
        session_id: The session ID to download PCAP for
        adom: ADOM name (default: from config DEFAULT_ADOM)
        device: Device filter (optional, defaults to All_FortiGate)
        time_range: Time range to search for the session. Options:
            - "1-hour", "6-hour", "12-hour", "24-hour"
            - "1-day", "7-day", "30-day"
            - Custom: "start_time|end_time"
        output_dir: Directory to save PCAP file (default: ~/Downloads)
        timeout: Search timeout in seconds (default: 60)

    Returns:
        dict with keys:
            - status: "success", "no_pcap", or "error"
            - session_id: The session ID
            - file_path: Path to saved PCAP file (if successful)
            - file_size: Size of PCAP file in bytes
            - attack_info: Attack details from log entry
            - message: Status or error message
            - devices, warnings: only when the session id matched rows from
              more than one device. Session ids are per device; ``devices``
              lists devid and devname of each, the one the result is from
              first. Pass ``device`` to choose. When the row the result is
              from has no devid, its device is not known, and one other
              device is enough for them.

    Example:
        >>> result = await get_pcap_by_session(
        ...     session_id=906654,
        ...     time_range="7-day"
        ... )
        >>> if result["status"] == "success":
        ...     print(f"PCAP saved to: {result['file_path']}")
    """
    try:
        # Validate inputs
        adom = validate_adom(adom or get_default_adom())
        output_path = validate_output_path(output_dir)
        session_id = validate_session_id(session_id)

        client = _get_client()

        # Build filter for specific session ID
        filter_str = f"sessionid=={session_id}"
        time_range_dict = await _parse_time_range(time_range)
        device_filter = build_device_filter(device)

        logger.info(f"Searching for session {session_id} in ADOM {adom}")

        # Clamp here so the timed_out message reflects the effective budget.
        timeout = _clamp_timeout(timeout)
        # Run one search page (start -> poll logsearch_fetch until percentage>=100).
        page = await _run_logsearch_page(
            client,
            adom=adom,
            logtype="attack",
            device_filter=device_filter,
            time_range=time_range_dict,
            filter=filter_str,
            offset=0,
            limit=10,
            timeout=timeout,
        )

        if page["timed_out"]:
            return {
                "status": "error",
                "session_id": session_id,
                "message": f"Search timed out after {timeout} seconds",
            }

        # Check results
        logs = page["logs"]
        if not logs:
            return {
                "status": "error",
                "session_id": session_id,
                "message": f"No IPS log found for session ID {session_id} in time range {time_range}",
            }

        # Several rows can match one session id and only some carry a capture,
        # so use the first row that has a pcapurl. With none, the first row
        # describes the no_pcap result below.
        rows = logs if isinstance(logs, list) else [logs]
        log_entry = next((row for row in rows if row.get("pcapurl")), rows[0])
        pcapurl = log_entry.get("pcapurl")

        # Session ids are per device, so rows from another device are another
        # session with the same id (#187). Name each device, the one this
        # result is from first. The identity goes under devid/devname, which
        # masking types; the warning names none. A row without a devid names
        # no device. A devid is compared, not hashed: the appliance's value
        # is not typed.
        devices: list[dict[str, Any]] = []
        for row in [log_entry, *rows]:
            devid = row.get("devid")
            if devid and all(device["devid"] != devid for device in devices):
                devices.append({"devid": devid, "devname": row.get("devname")})
        device_note: dict[str, Any] = {}
        # Without a devid on the result's row its device is not known, so
        # one device that matched is already worth naming.
        known = bool(log_entry.get("devid"))
        if len(devices) > (1 if known else 0):
            source = "the first entry of 'devices'" if known else "a row without a devid"
            count = f"{len(devices)} device" + ("s" if len(devices) > 1 else "")
            device_note = {
                "devices": devices,
                "warnings": [
                    f"Session id {session_id} matched rows from {count}, "
                    f"and session ids are per device. This result is from {source}. "
                    "Pass device= to choose another."
                ],
            }

        if not pcapurl:
            return {
                "status": "no_pcap",
                "session_id": session_id,
                "attack_info": {
                    "attack": log_entry.get("attack"),
                    "severity": log_entry.get("severity"),
                    "action": log_entry.get("action"),
                    "srcip": log_entry.get("srcip"),
                    "dstip": log_entry.get("dstip"),
                },
                "message": "Log entry found but no PCAP available for this session",
                **device_note,
            }

        # Download PCAP
        logger.info(f"Downloading PCAP for session {session_id}")
        pcap_result = await client.get_pcapfile(key_data=pcapurl, key_type="pcapurl")

        if not isinstance(pcap_result, dict):
            return {
                "status": "error",
                "session_id": session_id,
                "message": "Unexpected response format from PCAP download",
            }

        # Extract base64 data
        data_b64 = pcap_result.get("data")
        if not data_b64:
            return {
                "status": "error",
                "session_id": session_id,
                "message": "No PCAP data in response",
            }

        # The archive is held to the PCAP limit before it is decoded.
        if base64_decoded_size(data_b64) > MAX_PCAP_SIZE:
            return {
                "status": "error",
                "session_id": session_id,
                "message": f"PCAP file too large: exceeds {MAX_PCAP_SIZE} bytes",
            }

        # Decode and extract PCAP
        try:
            zip_data = base64.b64decode(data_b64)
        except Exception as e:
            return {
                "status": "error",
                "session_id": session_id,
                "message": f"Failed to decode base64 data: {e}",
            }

        # Create output directory
        output_path.mkdir(parents=True, exist_ok=True)

        # Extract from ZIP
        saved_file = None
        file_size = 0
        try:
            with zipfile.ZipFile(io.BytesIO(zip_data), "r") as zf:
                for filename in zf.namelist():
                    if filename.endswith("/"):
                        continue

                    # Check file size
                    info = zf.getinfo(filename)
                    if info.file_size > MAX_PCAP_SIZE:
                        return {
                            "status": "error",
                            "session_id": session_id,
                            "message": f"PCAP file too large: {info.file_size} bytes",
                        }

                    # The central-directory file_size above is untrusted metadata;
                    # cap the actual decompressed bytes too.
                    with zf.open(filename) as src:
                        content = src.read(MAX_PCAP_SIZE + 1)
                    if len(content) > MAX_PCAP_SIZE:
                        return {
                            "status": "error",
                            "session_id": session_id,
                            "message": f"PCAP file too large: exceeds {MAX_PCAP_SIZE} bytes",
                        }
                    file_size = len(content)

                    # Generate filename with session ID and timestamp
                    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    base_name = os.path.basename(filename)
                    name_part = os.path.splitext(base_name)[0]
                    out_filename = f"{name_part}_{session_id}_{timestamp}.pcap"

                    # Defense-in-depth: ensure the resolved path stays inside
                    # the validated output directory.
                    out_file = assert_within_directory(
                        _unused_path(output_path, out_filename), output_path
                    )
                    with open(out_file, "wb") as f:
                        f.write(content)

                    saved_file = str(out_file)
                    logger.info(f"Saved PCAP: {saved_file}")
                    break  # Only save first file

        except zipfile.BadZipFile:
            return {
                "status": "error",
                "session_id": session_id,
                "message": "Invalid ZIP data received",
            }

        if not saved_file:
            return {
                "status": "error",
                "session_id": session_id,
                "message": "No PCAP file found in ZIP archive",
            }

        return {
            "status": "success",
            "session_id": session_id,
            "file_path": saved_file,
            "file_size": file_size,
            "attack_info": {
                "attack": log_entry.get("attack"),
                "severity": log_entry.get("severity"),
                "action": log_entry.get("action"),
                "srcip": log_entry.get("srcip"),
                "dstip": log_entry.get("dstip"),
                "cve": log_entry.get("cve"),
            },
            "message": f"PCAP downloaded successfully to {saved_file}",
            **device_note,
        }

    except ValidationError as e:
        return {"status": "error", "message": f"Validation error: {e}"}
    except Exception as e:
        logger.error(f"Failed to download PCAP for session {session_id}: {e}")
        return {"status": "error", "session_id": session_id, "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def download_pcap_by_url(
    pcapurl: str,
    output_dir: str = "~/Downloads",
    filename_prefix: str | None = None,
) -> dict[str, Any]:
    """Download PCAP file using a pcapurl from search results.

    Use this when you already have the pcapurl from a previous
    search_ips_logs call.

    Args:
        pcapurl: The pcapurl value from an IPS log entry
        output_dir: Directory to save PCAP file (default: ~/Downloads)
        filename_prefix: Optional prefix for filename (e.g., session ID)

    Returns:
        dict with keys:
            - status: "success" or "error"
            - file_path: Path to saved PCAP file
            - file_size: Size in bytes
            - message: Status or error message

    Example:
        >>> # First search for logs
        >>> logs = await search_ips_logs(severity=["critical"], has_pcap=True)
        >>> # Then download PCAP for first result
        >>> if logs["logs"][0].get("pcapurl"):
        ...     result = await download_pcap_by_url(
        ...         pcapurl=logs["logs"][0]["pcapurl"],
        ...         filename_prefix=str(logs["logs"][0]["sessionid"])
        ...     )
    """
    try:
        output_path = validate_output_path(output_dir)

        # Validate the caller-supplied pcapurl is a FAZ resource reference,
        # not an arbitrary external URL, before forwarding it to FAZ.
        pcapurl = validate_pcapurl(pcapurl)

        client = _get_client()

        logger.info("Downloading PCAP by URL")
        pcap_result = await client.get_pcapfile(key_data=pcapurl, key_type="pcapurl")

        if not isinstance(pcap_result, dict):
            return {"status": "error", "message": "Unexpected response format"}

        data_b64 = pcap_result.get("data")
        if not data_b64:
            return {"status": "error", "message": "No PCAP data in response"}

        # The archive is held to the PCAP limit before it is decoded.
        if base64_decoded_size(data_b64) > MAX_PCAP_SIZE:
            return {"status": "error", "message": f"PCAP too large: exceeds {MAX_PCAP_SIZE} bytes"}

        # Decode
        try:
            zip_data = base64.b64decode(data_b64)
        except Exception as e:
            return {"status": "error", "message": f"Failed to decode base64: {e}"}

        # Create output directory
        output_path.mkdir(parents=True, exist_ok=True)

        # Extract
        saved_file = None
        file_size = 0
        try:
            with zipfile.ZipFile(io.BytesIO(zip_data), "r") as zf:
                for filename in zf.namelist():
                    if filename.endswith("/"):
                        continue

                    info = zf.getinfo(filename)
                    if info.file_size > MAX_PCAP_SIZE:
                        return {
                            "status": "error",
                            "message": f"PCAP too large: {info.file_size} bytes",
                        }

                    # The central-directory file_size above is untrusted metadata;
                    # cap the actual decompressed bytes too.
                    with zf.open(filename) as src:
                        content = src.read(MAX_PCAP_SIZE + 1)
                    if len(content) > MAX_PCAP_SIZE:
                        return {
                            "status": "error",
                            "message": f"PCAP too large: exceeds {MAX_PCAP_SIZE} bytes",
                        }
                    file_size = len(content)

                    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                    base_name = os.path.basename(filename)
                    name_part = os.path.splitext(base_name)[0]

                    if filename_prefix:
                        out_filename = f"{name_part}_{filename_prefix}_{timestamp}.pcap"
                    else:
                        out_filename = f"{name_part}_{timestamp}.pcap"

                    # Defense-in-depth: ensure the resolved path stays inside
                    # the validated output directory.
                    out_file = assert_within_directory(
                        _unused_path(output_path, out_filename), output_path
                    )
                    with open(out_file, "wb") as f:
                        f.write(content)

                    saved_file = str(out_file)
                    break

        except zipfile.BadZipFile:
            return {"status": "error", "message": "Invalid ZIP data received"}

        if not saved_file:
            return {"status": "error", "message": "No PCAP file found in archive"}

        return {
            "status": "success",
            "file_path": saved_file,
            "file_size": file_size,
            "message": f"PCAP downloaded to {saved_file}",
        }

    except ValidationError as e:
        return {"status": "error", "message": f"Validation error: {e}"}
    except Exception as e:
        logger.error(f"Failed to download PCAP: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def search_and_download_pcaps(
    adom: str | None = None,
    severity: list[str] | None = None,
    attack_contains: str | None = None,
    action: list[str] | None = None,
    has_cve: bool = False,
    cve: str | None = None,
    srcip: str | None = None,
    dstip: str | None = None,
    device: str | None = None,
    time_range: str = "24-hour",
    output_dir: str = "~/Downloads",
    max_downloads: int = 10,
    skip_existing: bool = True,
    timeout: int = DEFAULT_SEARCH_TIMEOUT,
) -> dict[str, Any]:
    """Search for IPS events and download all matching PCAPs.

    Convenience function that combines search_ips_logs and PCAP download
    into a single operation. Useful for bulk forensic collection.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)
        severity: Filter by severity ["critical", "high", "medium", "low"]
        attack_contains: Partial match on attack name
        action: Filter by action ["detected", "blocked", "dropped", "reset"]
        has_cve: Only attacks with CVE identifiers
        cve: Specific CVE to search for
        srcip: Source IP address filter
        dstip: Destination IP address filter
        device: Device filter
        time_range: Time range for search (default: "24-hour")
        output_dir: Directory to save PCAP files (default: ~/Downloads)
        max_downloads: Maximum PCAPs to download (default: 10, max: 50)
        skip_existing: Skip if PCAP for session already exists (default: True)
        timeout: Search timeout in seconds

    Returns:
        dict with keys:
            - status: "success" or "error"
            - search_results: Number of IPS logs found
            - pcap_available: Number with PCAP available
            - downloaded: Number successfully downloaded
            - skipped: Number skipped (already exists, or repeats a session
              already handled in this run)
            - failed: Number that failed to download
            - files: List of downloaded file paths
            - errors: List of error messages for failed downloads
            - message: Summary message

    Example:
        >>> # Download all critical attack PCAPs from last 7 days
        >>> result = await search_and_download_pcaps(
        ...     severity=["critical"],
        ...     time_range="7-day",
        ...     max_downloads=20
        ... )
        >>> print(f"Downloaded {result['downloaded']} PCAPs")

        >>> # Download PCAPs for attacks from specific IP
        >>> result = await search_and_download_pcaps(
        ...     srcip="192.168.1.100",
        ...     time_range="24-hour"
        ... )
    """
    try:
        # Validate inputs
        adom = validate_adom(adom or get_default_adom())
        output_path = validate_output_path(output_dir)

        # Limit max downloads
        max_downloads = min(max_downloads, 50)

        client = _get_client()

        # Build filter - force has_pcap=True since we're downloading
        filter_str = _build_ips_filter(
            severity=severity,
            attack_contains=attack_contains,
            action=action,
            has_cve=has_cve,
            cve=cve,
            srcip=srcip,
            dstip=dstip,
            has_pcap=True,  # Only get entries with PCAP
        )

        time_range_dict = await _parse_time_range(time_range)
        device_filter = build_device_filter(device)

        logger.info(f"Searching IPS logs for PCAP download: {filter_str}")

        # Clamp here so the timed_out message reflects the effective budget.
        timeout = _clamp_timeout(timeout)
        # Run one search page (start -> poll logsearch_fetch until percentage>=100).
        # Get extra in case some fail.
        page = await _run_logsearch_page(
            client,
            adom=adom,
            logtype="attack",
            device_filter=device_filter,
            time_range=time_range_dict,
            filter=filter_str,
            offset=0,
            limit=max_downloads * 2,
            timeout=timeout,
        )

        if page["timed_out"]:
            return {"status": "error", "message": f"Search timed out after {timeout}s"}

        logs = page["logs"]

        # Filter to only those with pcapurl
        logs_with_pcap = [log for log in logs if log.get("pcapurl")]

        if not logs_with_pcap:
            return {
                "status": "success",
                "search_results": len(logs),
                "pcap_available": 0,
                "downloaded": 0,
                "skipped": 0,
                "failed": 0,
                "files": [],
                "errors": [],
                "message": "No IPS events found with PCAP available",
            }

        # Create output directory
        output_path.mkdir(parents=True, exist_ok=True)

        # Track unique session IDs to avoid duplicates
        seen_sessions = set()
        downloaded_files: list[str] = []
        skipped_count = 0
        failed_count = 0
        errors = []

        for log in logs_with_pcap:
            # The quota counts files written. A row that is skipped or fails
            # must not use it up, or the spare rows the search asked for are
            # never reached and a re-run stops at the same rows again.
            if len(downloaded_files) >= max_downloads:
                break

            session_id = log.get("sessionid")
            if not session_id:
                errors.append("Log entry without sessionid: PCAP not downloaded")
                failed_count += 1
                continue
            if session_id in seen_sessions:
                skipped_count += 1
                continue

            seen_sessions.add(session_id)

            # Check if already exists
            if skip_existing and _has_capture_of(output_path, session_id):
                logger.info(f"Skipping session {session_id} - already exists")
                skipped_count += 1
                continue

            # Download PCAP
            try:
                pcapurl = log.get("pcapurl")
                pcap_result = await client.get_pcapfile(key_data=pcapurl, key_type="pcapurl")

                if not isinstance(pcap_result, dict) or not pcap_result.get("data"):
                    errors.append(f"Session {session_id}: No data in response")
                    failed_count += 1
                    continue

                # The archive is held to the PCAP limit before it is decoded.
                if base64_decoded_size(pcap_result["data"]) > MAX_PCAP_SIZE:
                    errors.append(f"Session {session_id}: File too large")
                    failed_count += 1
                    continue

                zip_data = base64.b64decode(pcap_result["data"])

                with zipfile.ZipFile(io.BytesIO(zip_data), "r") as zf:
                    for filename in zf.namelist():
                        if filename.endswith("/"):
                            continue

                        info = zf.getinfo(filename)
                        if info.file_size > MAX_PCAP_SIZE:
                            errors.append(f"Session {session_id}: File too large")
                            failed_count += 1
                            break

                        # The central-directory file_size above is untrusted
                        # metadata; cap the actual decompressed bytes too.
                        with zf.open(filename) as src:
                            content = src.read(MAX_PCAP_SIZE + 1)
                        if len(content) > MAX_PCAP_SIZE:
                            errors.append(f"Session {session_id}: File too large")
                            failed_count += 1
                            break
                        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                        base_name = os.path.basename(filename)
                        name_part = os.path.splitext(base_name)[0]
                        out_filename = f"{name_part}_{session_id}_{timestamp}.pcap"

                        # Defense-in-depth: ensure the resolved path stays
                        # inside the validated output directory.
                        out_file = assert_within_directory(
                            _unused_path(output_path, out_filename), output_path
                        )
                        with open(out_file, "wb") as f:
                            f.write(content)

                        downloaded_files.append(str(out_file))
                        logger.info(f"Downloaded: {out_file}")
                        break
                    else:
                        # No file entry in the archive, so nothing was written.
                        errors.append(f"Session {session_id}: No PCAP file found in ZIP archive")
                        failed_count += 1

            except Exception as e:
                errors.append(f"Session {session_id}: {str(e)}")
                failed_count += 1

            # Small delay between downloads
            await asyncio.sleep(0.5)

        return {
            "status": "success",
            "search_results": len(logs),
            "pcap_available": len(logs_with_pcap),
            "downloaded": len(downloaded_files),
            "skipped": skipped_count,
            "failed": failed_count,
            "files": downloaded_files,
            "errors": errors if errors else None,
            "output_dir": str(output_path),
            "message": f"Downloaded {len(downloaded_files)} PCAPs, skipped {skipped_count}, failed {failed_count}",
        }

    except ValidationError as e:
        return {"status": "error", "message": f"Validation error: {e}"}
    except Exception as e:
        logger.error(f"Failed to search and download PCAPs: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def list_available_pcaps(
    adom: str | None = None,
    severity: list[str] | None = None,
    attack_contains: str | None = None,
    srcip: str | None = None,
    dstip: str | None = None,
    device: str | None = None,
    time_range: str = "24-hour",
    limit: int = 50,
    timeout: int = DEFAULT_SEARCH_TIMEOUT,
) -> dict[str, Any]:
    """List IPS events that have PCAP files available.

    Quick way to see what PCAPs are available before downloading.
    Returns a summary of each event with session ID for targeted download.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)
        severity: Filter by severity levels
        attack_contains: Partial match on attack name
        srcip: Source IP filter
        dstip: Destination IP filter
        device: Device filter
        time_range: Time range (default: "24-hour")
        limit: Maximum results (default: 50)
        timeout: Search timeout in seconds

    Returns:
        dict with keys:
            - status: "success" or "error"
            - count: Number of events with PCAP
            - events: List of event summaries with:
                - session_id: Use for get_pcap_by_session
                - attack: Attack name
                - severity: Severity level
                - action: Action taken
                - srcip, dstip: Source/dest IPs
                - timestamp: Event time
            - message: Error message if failed

    Example:
        >>> # List critical attacks with PCAP available
        >>> result = await list_available_pcaps(
        ...     severity=["critical"],
        ...     time_range="7-day"
        ... )
        >>> for event in result["events"]:
        ...     print(f"Session {event['session_id']}: {event['attack']}")
    """
    try:
        adom = validate_adom(adom or get_default_adom())

        # Use search_ips_logs with has_pcap=True
        search_result: dict[str, Any] = await search_ips_logs(
            adom=adom,
            severity=severity,
            attack_contains=attack_contains,
            srcip=srcip,
            dstip=dstip,
            device=device,
            time_range=time_range,
            has_pcap=True,
            limit=limit,
            timeout=timeout,
        )

        if search_result.get("status") != "success":
            return search_result

        # Format results for easy reading
        events = []
        for log in search_result.get("logs", []):
            events.append(
                {
                    "session_id": log.get("sessionid"),
                    "attack": log.get("attack"),
                    "severity": log.get("severity"),
                    "action": log.get("action"),
                    "srcip": log.get("srcip"),
                    "dstip": log.get("dstip"),
                    "srcport": log.get("srcport"),
                    "dstport": log.get("dstport"),
                    "cve": log.get("cve"),
                    "timestamp": f"{log.get('date', '')} {log.get('time', '')}".strip(),
                }
            )

        return {
            "status": "success",
            "count": len(events),
            "events": events,
            "time_range": search_result.get("time_range"),
            "message": f"Found {len(events)} IPS events with PCAP available",
        }

    except ValidationError as e:
        return {"status": "error", "message": f"Validation error: {e}"}
    except Exception as e:
        logger.error(f"Failed to list available PCAPs: {e}")
        return {"status": "error", "message": redact(str(e))}
