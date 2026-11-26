"""IOC (Indicators of Compromise) tools for FortiAnalyzer.

Based on FNDN FortiAnalyzer 7.6.4 IOC API specifications.
Provides IOC detection, acknowledgment, and rescan operations.
"""

import asyncio
import logging
from typing import Any

from pydantic import BaseModel, ConfigDict, model_validator

from fortianalyzer_mcp.api.client import FortiAnalyzerClient
from fortianalyzer_mcp.server import get_faz_client, mcp
from fortianalyzer_mcp.tool_annotations import CREATES, READ_ONLY, UPDATES
from fortianalyzer_mcp.utils.responses import redact
from fortianalyzer_mcp.utils.time_range import parse_time_range
from fortianalyzer_mcp.utils.validation import build_device_filter, get_default_adom, validate_adom

logger = logging.getLogger(__name__)


class IocEventRef(BaseModel):
    """One IOC event to acknowledge.

    An IOC event has no standalone id. The appliance addresses it by the
    endpoint it fired on (``endpoint-id`` and/or ``source-ip``) plus the
    ``timestamp`` it fired at -- so an acknowledgement needs the identity
    triple, not an opaque handle. A Pydantic model rather than a dict so
    MCPServer publishes a real JSON schema and a caller cannot silently omit
    the whole identity.

    Take the values straight off an IOC event row rather than composing
    them by hand.
    """

    model_config = ConfigDict(extra="forbid")

    endpoint_id: str | None = None
    source_ip: str | None = None
    timestamp: str
    comment: str | None = None

    @model_validator(mode="after")
    def _require_an_identity(self) -> "IocEventRef":
        """An event with neither endpoint nor source IP identifies nothing."""
        if not self.endpoint_id and not self.source_ip:
            raise ValueError("give endpoint_id or source_ip (or both) to identify the event")
        return self

    def to_payload(self) -> dict[str, str]:
        """Render to the API's hyphenated field names, dropping empties."""
        payload = {
            "endpoint-id": self.endpoint_id,
            "source-ip": self.source_ip,
            "timestamp": self.timestamp,
            "comment": self.comment,
        }
        return {k: v for k, v in payload.items() if v}


def _get_client() -> FortiAnalyzerClient:
    """Get the FortiAnalyzer client instance."""
    client = get_faz_client()
    if not client:
        raise RuntimeError("FortiAnalyzer client not initialized")
    return client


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


@mcp.tool(annotations=READ_ONLY)
async def get_ioc_license_state() -> dict[str, Any]:
    """Get IOC license state.

    Checks the current IOC license status and capabilities.
    IOC detection requires an active FortiGuard IOC license.

    Returns:
        dict with license state information

    Example:
        >>> result = await get_ioc_license_state()
        >>> if result["data"]["valid"]:
        ...     print("IOC license is valid")
    """
    try:
        client = _get_client()

        logger.info("Getting IOC license state")

        result = await client.get_ioc_license_state()

        return {
            "status": "success",
            "data": result,
        }
    except Exception as e:
        logger.error(f"Failed to get IOC license state: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=UPDATES)
async def acknowledge_ioc_events(
    events: list[IocEventRef],
    comment: str | None = None,
    adom: str | None = None,
) -> dict[str, Any]:
    """Acknowledge IOC events.

    Marks IOC detection events as acknowledged for SOC tracking.

    Identify each event the way the appliance does -- by endpoint plus the
    timestamp it fired at. This tool used to take a list of ``ioc_ids``
    with a ``user``; neither an event-id nor an acknowledging-user field
    exists in the IOC API on 7.6.6 or 8.0.0, so those never reached the
    appliance in a form it could act on.

    Args:
        events: Events to acknowledge. Each needs ``timestamp`` plus
            ``endpoint_id`` and/or ``source_ip``, and may carry its own
            ``comment``.
        comment: Acknowledgement note applied to every event that does not
            carry its own.
        adom: ADOM name (default: from config DEFAULT_ADOM)

    Returns:
        dict with acknowledgment result

    Example:
        >>> result = await acknowledge_ioc_events(
        ...     events=[
        ...         IocEventRef(
        ...             endpoint_id="1234",
        ...             source_ip="10.0.0.5",
        ...             timestamp="2024-01-15 09:30:00",
        ...         )
        ...     ],
        ...     comment="triaged - false positive",
        ... )
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        if not events:
            raise ValueError("events must not be empty")
        client = _get_client()

        logger.info(f"Acknowledging {len(events)} IOC events in ADOM {adom}")

        result = await client.acknowledge_ioc_events(
            adom=adom,
            events=[event.to_payload() for event in events],
            comment=comment,
        )

        return {
            "status": "success",
            "adom": adom,
            "acknowledged_count": len(events),
            # The count is of events sent, not of changes confirmed (#187).
            "message": (
                f"Submitted {len(events)} IOC event{'' if len(events) == 1 else 's'} to "
                "FortiAnalyzer for acknowledgement. The count is of events sent, not of "
                "changes FortiAnalyzer confirmed; its answer is under 'data'."
            ),
            "data": result,
        }
    except Exception as e:
        logger.error(f"Failed to acknowledge IOC events: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=CREATES)
async def run_ioc_rescan(
    adom: str | None = None,
    device: str | None = None,
    time_range: str = "7-day",
) -> dict[str, Any]:
    """Start an IOC rescan.

    Initiates a rescan of historical logs against current IOC database.
    Returns a TID for tracking the rescan progress.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)
        device: Device filter (optional)
        time_range: Time range for logs to rescan. Options:
            - "1-day", "7-day", "30-day"
            - Custom: "2024-01-01 00:00:00|2024-01-02 00:00:00"

    Returns:
        dict with TID for tracking rescan

    Example:
        >>> result = await run_ioc_rescan(time_range="7-day")
        >>> tid = result["tid"]
        >>> # Check progress with get_ioc_rescan_status
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()
        tr = await _parse_time_range(time_range)

        logger.info(f"Starting IOC rescan in ADOM {adom}")

        result = await client.ioc_rescan_run(
            adom=adom,
            device=build_device_filter(device),
            time_range=tr,
        )

        tid = result.get("tid") if isinstance(result, dict) else None
        if not tid:
            # Without a tid the rescan cannot be tracked; surface the failed
            # launch instead of a success-shaped payload with tid=None.
            return {
                "status": "error",
                "message": "Failed to get TID from IOC rescan",
            }

        return {
            "status": "success",
            "tid": tid,
            "adom": adom,
            "time_range": tr,
        }
    except Exception as e:
        logger.error(f"Failed to start IOC rescan: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def get_ioc_rescan_status(
    tid: int,
    adom: str | None = None,
) -> dict[str, Any]:
    """Get IOC rescan status.

    Check the progress of an IOC rescan operation.

    Args:
        tid: Task ID from run_ioc_rescan
        adom: ADOM name (default: from config DEFAULT_ADOM)

    Returns:
        dict with rescan status

    Example:
        >>> result = await get_ioc_rescan_status(tid=12345)
        >>> print(f"Progress: {result['data'].get('percentage', 0)}%")
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()

        logger.info(f"Getting IOC rescan status for TID {tid}")

        result = await client.ioc_rescan_status(
            adom=adom,
            tid=tid,
        )

        return {
            "status": "success",
            "tid": tid,
            "adom": adom,
            "data": result,
        }
    except Exception as e:
        logger.error(f"Failed to get IOC rescan status: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def get_ioc_rescan_history(
    adom: str | None = None,
) -> dict[str, Any]:
    """Get IOC rescan history.

    Retrieves history of previous IOC rescan operations.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)

    Returns:
        dict with rescan history

    Example:
        >>> result = await get_ioc_rescan_history()
        >>> for scan in result["data"]:
        ...     print(f"{scan['time-begin']}: {scan['status']}")
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()

        logger.info(f"Getting IOC rescan history for ADOM {adom}")

        result = await client.get_ioc_rescan_history(adom=adom)

        # Handle various response formats
        if isinstance(result, dict):
            data = result.get("data", [])
        elif isinstance(result, list):
            data = result
        elif isinstance(result, str):
            # API may return empty string or status message
            data = []
        else:
            data = []

        if not isinstance(data, list):
            data = [data] if data else []

        return {
            "status": "success",
            "adom": adom,
            "count": len(data),
            "data": data,
        }
    except Exception as e:
        logger.error(f"Failed to get IOC rescan history: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=CREATES)
async def run_and_wait_ioc_rescan(
    adom: str | None = None,
    device: str | None = None,
    time_range: str = "7-day",
    timeout: int = 300,
) -> dict[str, Any]:
    """Run IOC rescan and wait for completion.

    Convenience function that starts an IOC rescan and polls until completion.
    Handles the TID workflow automatically.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)
        device: Device filter (optional)
        time_range: Time range for logs to rescan (default: "7-day")
        timeout: Maximum wait time in seconds (default: 300)

    Returns:
        dict with rescan result. An error after the rescan was started
        carries its ``tid``.

    Example:
        >>> result = await run_and_wait_ioc_rescan(time_range="7-day")
        >>> if result["status"] == "success":
        ...     print(f"Found {result['data'].get('hits', 0)} IOC matches")
    """
    tid: Any = None
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()
        tr = await _parse_time_range(time_range)

        logger.info("Running IOC rescan and waiting for completion")

        # Start the rescan
        run_result = await client.ioc_rescan_run(
            adom=adom,
            device=build_device_filter(device),
            time_range=tr,
        )

        tid = run_result.get("tid") if isinstance(run_result, dict) else None
        if not tid:
            return {
                "status": "error",
                "message": "Failed to get TID from IOC rescan",
            }

        # Poll for completion
        # Bound the wait so one call can't pin the shared client for hours.
        timeout = max(1, min(timeout, 3600))
        start_time = asyncio.get_running_loop().time()
        poll_interval = 2.0

        while True:
            elapsed = asyncio.get_running_loop().time() - start_time
            if elapsed > timeout:
                return {
                    "status": "timeout",
                    "tid": tid,
                    "message": f"IOC rescan timed out after {timeout}s",
                }

            status_result = await client.ioc_rescan_status(adom=adom, tid=tid)

            if isinstance(status_result, dict):
                state = status_result.get("state", status_result.get("status", ""))
                raw_pct = status_result.get("percentage", status_result.get("percent", 0))
                # FAZ can send a null percentage; treat anything non-numeric as 0.
                percentage = raw_pct if isinstance(raw_pct, (int, float)) else 0
                # The spelling of a failed state was not measured, so it is
                # compared in lower case, and before the percentage: a failed
                # rescan can report 100 (#204).
                state_key = str(state or "").lower()

                if state_key in ("error", "failed"):
                    return {
                        "status": "error",
                        "tid": tid,
                        "message": f"IOC rescan failed with state: {state}",
                        "data": status_result,
                    }

                if state_key in ("done", "completed") or percentage >= 100:
                    return {
                        "status": "success",
                        "tid": tid,
                        "adom": adom,
                        "time_range": tr,
                        "data": status_result,
                    }

            await asyncio.sleep(poll_interval)

    except Exception as e:
        logger.error(f"Failed to run and wait for IOC rescan: {e}")
        if tid:
            # The rescan was started before the error; without its tid a
            # retry starts a second one (#187).
            return {
                "status": "error",
                "tid": tid,
                "message": (
                    f"{redact(str(e))}. The rescan was started as tid {tid} before this "
                    f"error: look it up with get_ioc_rescan_status(tid={tid}) before "
                    "starting another."
                ),
            }
        return {"status": "error", "message": redact(str(e))}
