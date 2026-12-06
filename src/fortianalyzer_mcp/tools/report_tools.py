"""Report management tools for FortiAnalyzer.

Based on FNDN FortiAnalyzer 7.6.4 Report API specifications.
Provides report generation, template management, and report retrieval using TID-based workflow.
"""

import asyncio
import base64
import io
import logging
import os
import re
import zipfile
import zlib
from datetime import datetime
from typing import Any

from fortianalyzer_mcp.api.client import FortiAnalyzerClient
from fortianalyzer_mcp.query.shape import project_payload
from fortianalyzer_mcp.server import get_faz_client, mcp
from fortianalyzer_mcp.tool_annotations import READ_ONLY
from fortianalyzer_mcp.utils.responses import coerce_num, error_response, redact
from fortianalyzer_mcp.utils.time_range import parse_time_range
from fortianalyzer_mcp.utils.validation import (
    ValidationError,
    assert_within_directory,
    base64_decoded_size,
    get_default_adom,
    strip_device,
    validate_adom,
    validate_output_path,
)

logger = logging.getLogger(__name__)

# Size limits of save_report
MAX_EXTRACT_SIZE = 100 * 1024 * 1024  # 100MB per file
MAX_TOTAL_SIZE = 500 * 1024 * 1024  # 500MB total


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


def _convert_to_api_time_period(time_range: str) -> str:
    """Convert user-friendly time range to FortiAnalyzer API time-period format.

    FortiAnalyzer report API expects time-period in format like:
    - "last-n-hours" (e.g., "last-1-hours", "last-6-hours")
    - "last-n-days" (e.g., "last-7-days", "last-30-days")
    - "last-n-weeks" (e.g., "last-4-weeks")
    - "last-n-months" (e.g., "last-1-months")
    - "other" for custom date range

    Args:
        time_range: User input like "1-hour", "7-day", "30-day", or custom "YYYY-MM-DD|YYYY-MM-DD"

    Returns:
        API-compatible time-period string
    """
    # If already in API format, return as-is
    if time_range.startswith("last-") and (
        time_range.endswith("-hours")
        or time_range.endswith("-days")
        or time_range.endswith("-weeks")
        or time_range.endswith("-months")
    ):
        return time_range

    # If custom date range, return "other"
    if "|" in time_range:
        return "other"

    # Map common formats to API format
    time_map = {
        "1-hour": "last-1-hours",
        "6-hour": "last-6-hours",
        "12-hour": "last-12-hours",
        "24-hour": "last-24-hours",
        "1-day": "last-1-days",
        "7-day": "last-7-days",
        "30-day": "last-30-days",
        "90-day": "last-90-days",
    }

    api_period = time_map.get(time_range)
    if api_period is None:
        raise ValidationError(
            f"Unknown time_range {time_range!r}. Valid values: {', '.join(sorted(time_map))}, "
            "an API period like 'last-N-days', or a custom "
            "'YYYY-MM-DD HH:MM:SS|YYYY-MM-DD HH:MM:SS' range."
        )
    return api_period


# A custom "start|end" window is delivered inside the report RUN's nested
# ``schedule-param`` object (time-period="other" + the two timedate bounds),
# NOT on the schedule config object and NOT as flat run params -- both of those
# fail to scope the window (ignored / empty report on 7.6.7 and 8.0.0, verified
# live). period-start / period-end are "hh:mm:ss YYYY/MM/DD" as the FNDN
# reference spells them: measured on 7.6.8 and 8.0.2 with and without a
# schedule, the window ran to the minute (00:00:00 to 12:30:00). The older
# "HH:MM yyyy/mm/dd" spelling also ran on 7.6.7, 8.0.0 and 7.6.8.
_PERIOD_TIMEDATE_FMT = "%H:%M:%S %Y/%m/%d"


def _format_period_timedate(ts: str) -> str:
    """Convert a parse_time_range timestamp ('YYYY-MM-DD HH:MM:SS') to timedate."""
    return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").strftime(_PERIOD_TIMEDATE_FMT)


def _custom_window_timedate(time_range: str) -> tuple[str, str]:
    """FortiOS ``timedate`` (period-start, period-end) for a custom 'start|end' range."""
    tr = parse_time_range(time_range)
    return _format_period_timedate(tr["start"]), _format_period_timedate(tr["end"])


# Every run carries its period in the run's nested ``schedule-param`` (#198),
# and that object takes the time-period ENUM of the FNDN reference, not
# "last-<count>-<unit>" strings. Measured by the
# maintainer on 7.6.7 (issue #181): "last-1-hours" is rejected there ("parse
# object 'time-period' error"), "last-n-hours" plus "period-last-n": 1 runs.
# "last-7-days" and "last-30-days" are enum members as they are; any other
# count of hours, days or weeks goes in the generic form with period-last-n.
_SCHEDULE_PARAM_ENUM_PERIODS = frozenset({"last-7-days", "last-30-days"})
_COUNTED_PERIOD_RE = re.compile(r"last-([0-9]+)-(hours|days|weeks)")
_MONTH_PERIOD_RE = re.compile(r"last-[0-9]+-months")


def _schedule_param_time_period(time_period: str) -> tuple[str, int | None]:
    """(time-period, period-last-n) for a run through ``schedule-param``.

    ``time_period`` is the API string from _convert_to_api_time_period.
    """
    if time_period in _SCHEDULE_PARAM_ENUM_PERIODS:
        return time_period, None
    counted = _COUNTED_PERIOD_RE.fullmatch(time_period)
    if counted:
        count = int(counted.group(1))
        if count == 0:
            raise ValidationError(
                f"A report cannot run for {time_period!r}: the count has to be at least 1."
            )
        return f"last-n-{counted.group(2)}", count
    if _MONTH_PERIOD_RE.fullmatch(time_period):
        # Measured on 7.6.7 (#189): "last-1-months" is rejected inside
        # schedule-param ("parse object 'time-period' error"). Refused here,
        # before a run request is made, with the periods that do run.
        raise ValidationError(
            f"A report cannot run for {time_period!r}: FortiAnalyzer takes no month "
            "period in a run request. Use a number of days (last-N-days) or weeks "
            "(last-N-weeks), or a custom 'start|end' range."
        )
    # "other" (custom window) needs no mapping. A period without a count has
    # no measured spelling here: it is sent unchanged so the appliance answers
    # for it rather than this code guessing a window.
    return time_period, None


def _run_period_args(has_schedule: bool, time_period: str) -> dict[str, Any]:
    """client.report_run arguments for the period.

    Every run carries the period in ``schedule-param``, with or without a
    schedule: beside a schedule's name, a top-level time-period is ignored
    and the schedule's stored period runs instead (#198).
    """
    sp_time_period, period_last_n = _schedule_param_time_period(time_period)
    return {
        "time_period": sp_time_period,
        "period_last_n": period_last_n,
        "has_schedule": has_schedule,
    }


_BLANK_LAYOUT = (
    "layout is blank: pass a layout-id or a title. "
    "Use list_report_layouts() to see available reports."
)


async def _get_layout_id_by_title(
    client: Any, adom: str, title: str
) -> tuple[int | None, list[str]]:
    """Look up layout-id by report title.

    Searches LAYOUTS (not templates). Only layouts can be run.

    Args:
        client: FortiAnalyzer client
        adom: ADOM name
        title: Report layout title to search for

    Returns:
        (layout-id or None when no layout matches, warnings). A match by
        substring is named in the warnings, because the title that runs is
        not the one the caller wrote.

    Raises:
        Whatever reading the layout list raised: a failed read says nothing
        about whether the layout exists (#187).
    """
    result = await client.get_report_layouts(adom=adom)
    layouts = result.get("data", []) if isinstance(result, dict) else result
    if not isinstance(layouts, list):
        layouts = [layouts] if layouts else []

    # Filter out templates - only search actual layouts
    layouts = [layout for layout in layouts if layout.get("is-template") != 1]

    # Search for matching title (case-insensitive). A null title is read as
    # no title, so one such row does not fail every lookup.
    title_lower = title.lower()
    for layout in layouts:
        layout_title = layout.get("title") or ""
        if layout_title.lower() == title_lower:
            layout_id = layout.get("layout-id")
            return (layout_id if isinstance(layout_id, int) else None), []

    # Try partial match if exact match fails
    for layout in layouts:
        layout_title = layout.get("title") or ""
        if title_lower in layout_title.lower():
            layout_id = layout.get("layout-id")
            if not isinstance(layout_id, int):
                return None, []
            return layout_id, [
                f"No layout is titled '{title}'. Ran '{layout_title}' "
                f"(layout-id {layout_id}), the first layout whose title contains it."
            ]

    return None, []


async def _check_schedule_exists(client: Any, adom: str, layout_id: int) -> dict[str, Any]:
    """Report whether a schedule exists for the given layout.

    Read only: a missing schedule is never created (issue #181). The layout
    runs either way, see _run_period_args.

    Args:
        client: FortiAnalyzer client
        adom: ADOM name
        layout_id: Layout ID to look the schedule up for

    Returns:
        {"exists": True, "schedule": ...} or {"exists": False}. When the lookup
        itself failed the dict carries an "error" key, and "exists" then says
        nothing about the layout.
    """
    try:
        # Check if schedule already exists
        result = await client.get_report_schedules(adom=adom, layout_id=layout_id)
        schedules = result.get("data", []) if isinstance(result, dict) else result
        if not isinstance(schedules, list):
            schedules = [schedules] if schedules else []

        if schedules:
            logger.info(f"Schedule exists for layout-id {layout_id}")
            return {"exists": True, "schedule": schedules[0]}

        logger.info(f"No schedule for layout-id {layout_id}")
        return {"exists": False}

    except Exception as e:
        error = str(e) or type(e).__name__
        logger.warning(f"Failed to look up the schedule: {redact(error)}")
        return {"exists": False, "error": error}


@mcp.tool(annotations=READ_ONLY)
async def list_report_layouts(adom: str | None = None) -> dict[str, Any]:
    """List available report layouts in FortiAnalyzer.

    IMPORTANT: Layouts are runnable reports. Templates are read-only blueprints.
    When a user asks to "run a report", you need to search layouts, not templates.

    Each layout has a layout-id which is required to run reports.
    A layout runs whether or not it has a schedule; running one never creates a schedule.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)

    Returns:
        dict with report layouts list including:
        - layout-id: Unique ID for running reports
        - title: Human-readable name
        - description: Layout description
        - category: Report category

    Example:
        >>> result = await list_report_layouts("root")
        >>> for layout in result["data"]:
        ...     print(f"[{layout['layout-id']}] {layout['title']}")
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()

        logger.info(f"Listing report layouts in ADOM {adom}")

        result = await client.get_report_layouts(adom=adom)

        data = result.get("data", []) if isinstance(result, dict) else result
        if not isinstance(data, list):
            data = [data] if data else []

        # Simplify output to most useful fields, filter out templates (is-template=1)
        simplified = []
        for layout in data:
            # Skip templates - only show actual layouts
            if layout.get("is-template") == 1:
                continue
            simplified.append(
                {
                    "layout-id": layout.get("layout-id"),
                    "title": layout.get("title"),
                    "description": layout.get("description", ""),
                    "category": layout.get("category", ""),
                }
            )

        return {
            "status": "success",
            "adom": adom,
            "count": len(simplified),
            "data": simplified,
        }
    except Exception as e:
        logger.error(f"Failed to list report layouts: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def list_report_templates(adom: str | None = None) -> dict[str, Any]:
    """List available read-only report templates in FortiAnalyzer.

    IMPORTANT: Templates are protected blueprints, not runnable reports. To run
    a report use list_report_layouts() + run_report() instead. Templates are
    typically cloned into custom layouts via the FortiAnalyzer GUI/CLI.

    Returns templates served by the dedicated FAZ endpoint
    GET /report/adom/{adom}/template/list, which is distinct from the
    layout endpoint that list_report_layouts() uses.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)

    Returns:
        dict with report templates list including:
        - layout-id: Template ID (NOT directly runnable — clone first)
        - title: Human-readable name (e.g., "Template - Security Analysis")
        - description: Template description
        - category: Report category (Security, Application, System, ...)
        - language: Template language (e.g., "en")
        - content-pack-uuid: Content pack UUID if from a content pack

    Example:
        >>> result = await list_report_templates("root")
        >>> for tmpl in result["data"]:
        ...     print(f"[{tmpl['layout-id']}] {tmpl['title']}")
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()

        logger.info(f"Listing report templates in ADOM {adom}")

        result = await client.report_list_templates(adom=adom)

        data = result.get("data", []) if isinstance(result, dict) else result
        if not isinstance(data, list):
            data = [data] if data else []

        simplified = [
            {
                "layout-id": tmpl.get("layout-id"),
                "title": tmpl.get("title"),
                "description": tmpl.get("description", ""),
                "category": tmpl.get("category", ""),
                "language": tmpl.get("language", "en"),
                "content-pack-uuid": tmpl.get("content-pack-uuid", ""),
            }
            for tmpl in data
        ]

        return {
            "status": "success",
            "adom": adom,
            "count": len(simplified),
            "data": simplified,
        }
    except Exception as e:
        logger.error(f"Failed to list report templates: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def run_report(
    layout: str,
    adom: str | None = None,
    device: str | None = None,
    time_range: str = "7-day",
) -> dict[str, Any]:
    """Run a report in FortiAnalyzer.

    IMPORTANT: This runs a LAYOUT, not a template. Templates are read-only blueprints.
    Use list_report_layouts() to see available reports.

    This function:
    1. Looks up the layout-id by title (or uses directly if numeric)
    2. Checks whether the layout has a schedule. Nothing is created or
       changed: a layout with a schedule runs through it with its own devices
       and settings, a layout without one runs on all devices. Either way the
       period, and ``device`` when given, travel in the run request's
       schedule-param, so they apply to this run only
    3. Runs the report and returns the TID for tracking

    Reports run asynchronously. Use get_running_reports() to check progress
    and get_report_data() to download the completed report.

    Args:
        layout: Report layout identifier - can be either:
            - Layout ID (number as string, e.g., "10042")
            - Layout title (e.g., "Secure SD-WAN Report", "VPN Report")
            Use list_report_layouts() to see available layouts.
        adom: ADOM name (default: from config DEFAULT_ADOM)
        device: Device name (optional - run for this device only). Sent as a
            plain name; a serial or a VDOM suffix is not measured.
        time_range: Time range. Options:
            - Short format: "1-hour", "6-hour", "12-hour", "24-hour",
              "1-day", "7-day", "30-day", "90-day"
            - API format: "last-7-days", "last-30-days", "last-4-weeks"
            - Custom "start|end" range, e.g.
              "2026-06-27 00:00:00|2026-06-28 00:00:00".

    Returns:
        dict with TID for tracking report progress. ``schedule_created`` is
        always False: this tool never creates a schedule. ``warnings`` is
        present when no layout has the given title and one whose title
        contains it ran; it names that title.

    Example:
        >>> # Run by layout title
        >>> result = await run_report(layout="Secure SD-WAN Report", time_range="30-day")
        >>> # Or run by layout ID
        >>> result = await run_report(layout="10042", time_range="last-30-days")
        >>> print(f"TID: {result['tid']}")
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        if not layout.strip():
            # Every title contains an empty text and most contain a space, so
            # the substring lookup would run the first such layout.
            return error_response(
                error="validation_error",
                message=_BLANK_LAYOUT,
                operation="run_report",
                adom=adom,
            )
        client = _get_client()
        device = strip_device(device)

        # Step 1: Determine layout_id
        layout_id: int | None = None
        layout_warnings: list[str] = []
        if layout.isascii() and layout.isdigit():
            layout_id = int(layout)
            logger.info(f"Using layout-id {layout_id}")
        else:
            # Look up layout-id by title
            layout_id, layout_warnings = await _get_layout_id_by_title(client, adom, layout)
            if layout_id is None:
                return {
                    "status": "error",
                    "message": f"Report layout '{layout}' not found. Use list_report_layouts() to see available reports.",
                }
            logger.info(f"Found layout-id {layout_id} for '{layout}'")

        # Step 2: Look the layout's schedule up; it decides the form of the run.
        # A failed lookup says nothing about the layout, so nothing is started.
        schedule_result = await _check_schedule_exists(client, adom, layout_id)
        if "error" in schedule_result:
            return {
                "status": "error",
                "message": (
                    f"Failed to look up the schedule for layout-id {layout_id}: "
                    f"{redact(schedule_result['error'])}. No report was started."
                ),
            }

        # Step 3: Resolve the time range. It travels in the run's nested
        # schedule-param, a custom "start|end" range as period-start/period-end
        # (see _run_period_args and client.report_run).
        time_period = _convert_to_api_time_period(time_range)
        period_start = period_end = None
        if time_period == "other":
            period_start, period_end = _custom_window_timedate(time_range)

        # Step 4: Run the report
        logger.info(f"Running report with layout-id {layout_id}, time-period: {time_period}")
        result = await client.report_run(
            adom=adom,
            layout_id=layout_id,
            device_name=device or None,
            period_start=period_start,
            period_end=period_end,
            **_run_period_args(schedule_result["exists"], time_period),
        )

        tid = result.get("tid") if isinstance(result, dict) else None

        if not tid:
            return {
                "status": "error",
                "message": "Failed to get TID from report execution",
                "api_response": result,
            }

        response: dict[str, Any] = {
            "status": "success",
            "tid": tid,
            "layout": layout,
            "layout_id": layout_id,
            "adom": adom,
            "time_period": time_period,
            "schedule_created": False,
            "message": f"Report started. Use get_running_reports() to check progress, then get_report_data(tid='{tid}') to download.",
        }
        if layout_warnings:
            response["warnings"] = layout_warnings
        return response
    except Exception as e:
        logger.error(f"Failed to run report '{layout}': {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def fetch_report(
    tid: str,
    adom: str | None = None,
) -> dict[str, Any]:
    """Fetch report status and progress by TID.

    Check the progress of a running report.

    Args:
        tid: Task ID (UUID string) from run_report
        adom: ADOM name (default: from config DEFAULT_ADOM)

    Returns:
        dict with report status including progress percentage

    Example:
        >>> result = await fetch_report(tid="97c1a1c2-d11a-11f0-9ae2-bc2411fc5515")
        >>> print(f"Progress: {result.get('data', {}).get('percentage', 0)}%")
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()

        logger.info(f"Fetching report status for TID {tid}")

        result = await client.report_fetch(adom=adom, tid=tid)

        return {
            "status": "success",
            "tid": tid,
            "adom": adom,
            "data": result,
        }
    except Exception as e:
        logger.error(f"Failed to fetch report status: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def get_report_data(
    tid: str,
    adom: str | None = None,
    output_format: str = "PDF",
) -> dict[str, Any]:
    """Download completed report data.

    Retrieves the generated report content after completion.
    The report data is returned as base64-encoded content.

    Args:
        tid: Task ID (UUID string) from run_report
        adom: ADOM name (default: from config DEFAULT_ADOM)
        output_format: Output format - "PDF", "HTML", "CSV", "XML" (default: "PDF")

    Returns:
        dict with report data including:
        - name: Report filename
        - data: Base64-encoded report content
        - data-type: Content type (e.g., "zip/base64")
        - checksum: MD5 hash for verification

    Example:
        >>> result = await get_report_data(tid="97c1a1c2-d11a-11f0...")
        >>> # Decode and save the report
        >>> import base64
        >>> data = result["data"]["data"]
        >>> with open("report.zip", "wb") as f:
        ...     f.write(base64.b64decode(data))
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()

        logger.info(f"Downloading report data for TID {tid}")

        result = await client.report_get_data(adom=adom, tid=tid, output_format=output_format)

        return {
            "status": "success",
            "tid": tid,
            "adom": adom,
            "data": result,
        }
    except Exception as e:
        logger.error(f"Failed to get report data: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def get_running_reports(
    adom: str | None = None,
) -> dict[str, Any]:
    """Get currently running reports.

    Check the status of reports that are currently being generated.
    Use this after run_report() to monitor progress.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)

    Returns:
        dict with list of running reports and their progress

    Example:
        >>> result = await get_running_reports()
        >>> for report in result["data"]:
        ...     print(f"TID: {report['tid']} - {report.get('percent', 0)}%")
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()

        logger.info(f"Getting running reports in ADOM {adom}")

        result = await client.get_running_reports(adom=adom)

        data = result.get("data", []) if isinstance(result, dict) else result
        if not isinstance(data, list):
            data = [data] if data else []

        return {
            "status": "success",
            "adom": adom,
            "count": len(data),
            "data": data,
        }
    except Exception as e:
        logger.error(f"Failed to get running reports: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def get_report_history(
    adom: str | None = None,
    time_range: str = "30-day",
    title: str | None = None,
    fields: list[str] | None = None,
) -> dict[str, Any]:
    """Get report history - list of generated reports.

    Retrieves list of completed/generated reports.

    Args:
        adom: ADOM name (default: from config DEFAULT_ADOM)
        time_range: Time range to search (default: "30-day")
        title: Filter by report title (optional)
        fields: Which keys each report record carries. There is no verified
            catalogue of what a report record emits, so omitting this returns
            full rows plus a warning rather than a guessed subset. Pass the
            keys you want -- ``tid`` is the handle fetch_report,
            get_report_data and save_report all take -- or ["*"] to keep full
            rows and silence the warning.

    Returns:
        dict with report history

    Example:
        >>> result = await get_report_history(time_range="7-day")
        >>> for report in result["data"]:
        ...     print(f"{report['title']}: {report['state']}")
        >>> # Narrow to the handle plus enough to pick a report:
        >>> result = await get_report_history(fields=["tid", "title", "state"])
    """
    try:
        adom = validate_adom(adom or get_default_adom())
        client = _get_client()
        tr = await _parse_time_range(time_range)

        logger.info(f"Getting report history in ADOM {adom}")

        result = await client.report_get_state(
            adom=adom,
            time_range=tr,
            state="generated",  # Only "generated" is supported by the API
            title=title,
        )

        data = result.get("data", []) if isinstance(result, dict) else result
        if not isinstance(data, list):
            data = [data] if data else []

        data, returned, projection_warnings = project_payload("report", data, fields)

        return {
            "status": "success",
            "adom": adom,
            "count": len(data),
            "data": data,
            "fields_returned": returned,
            "warnings": projection_warnings,
        }
    except ValidationError as e:
        return error_response(
            error="validation_error",
            message=e,
            operation="get_report_history",
            adom=adom,
        )
    except Exception as e:
        logger.error(f"Failed to get report history: {e}")
        return {"status": "error", "message": redact(str(e))}


@mcp.tool(annotations=READ_ONLY)
async def run_and_wait_report(
    layout: str,
    adom: str | None = None,
    device: str | None = None,
    time_range: str = "7-day",
    timeout: int = 300,
) -> dict[str, Any]:
    """Run a report and wait for completion.

    IMPORTANT: This runs a LAYOUT, not a template. Use list_report_layouts() to see available reports.

    Convenience function that:
    1. Looks up the layout-id by title
    2. Checks whether the layout has a schedule. Nothing is created or
       changed: a layout with a schedule runs through it with its own devices
       and settings, a layout without one runs on all devices. Either way the
       period, and ``device`` when given, travel in the run request's
       schedule-param, so they apply to this run only
    3. Runs the report
    4. Polls until completion or timeout

    Args:
        layout: Report layout identifier - can be either:
            - Layout ID (number as string, e.g., "10042")
            - Layout title (e.g., "Secure SD-WAN Report", "VPN Report")
            Use list_report_layouts() to see available layouts.
        adom: ADOM name (default: from config DEFAULT_ADOM)
        device: Device name (optional - run for this device only). Sent as a
            plain name; a serial or a VDOM suffix is not measured.
        time_range: Time range. Options:
            - Short format: "1-hour", "6-hour", "12-hour", "24-hour",
              "1-day", "7-day", "30-day", "90-day"
            - API format: "last-7-days", "last-30-days", "last-4-weeks"
            - Custom "start|end" range, e.g.
              "2026-06-27 00:00:00|2026-06-28 00:00:00". The window travels in
              the run request itself; no schedule config is written. The
              result carries requested_window.
        timeout: Maximum wait time in seconds (default: 300)

    Returns:
        dict with report result including TID for downloading data.
        ``warnings`` is present when no layout has the given title and one
        whose title contains it ran; it names that title. An error after the
        report was started carries its ``tid``.

    Example:
        >>> result = await run_and_wait_report(
        ...     layout="Secure SD-WAN Report",
        ...     time_range="30-day",
        ...     timeout=600
        ... )
        >>> if result["status"] == "success":
        ...     print(f"Report completed! TID: {result['tid']}")
        ...     # Use get_report_data(tid=result['tid']) to download
    """
    tid: Any = None
    # Every result that echoes ``layout``, and the error that carries the
    # tid, also says which title ran.
    layout_note: dict[str, Any] = {}
    try:
        adom = validate_adom(adom or get_default_adom())
        if not layout.strip():
            return error_response(
                error="validation_error",
                message=_BLANK_LAYOUT,
                operation="run_and_wait_report",
                adom=adom,
            )
        client = _get_client()
        device = strip_device(device)

        # Step 1: Determine layout_id
        layout_id: int | None = None
        layout_warnings: list[str] = []
        if layout.isascii() and layout.isdigit():
            layout_id = int(layout)
            logger.info(f"Using layout-id {layout_id}")
        else:
            layout_id, layout_warnings = await _get_layout_id_by_title(client, adom, layout)
            if layout_id is None:
                return {
                    "status": "error",
                    "message": f"Report layout '{layout}' not found. Use list_report_layouts() to see available reports.",
                }
            logger.info(f"Found layout-id {layout_id} for '{layout}'")
        if layout_warnings:
            layout_note = {"warnings": layout_warnings}

        # Step 2: Look the layout's schedule up; it decides the form of the run.
        # A failed lookup says nothing about the layout, so nothing is started.
        schedule_result = await _check_schedule_exists(client, adom, layout_id)
        if "error" in schedule_result:
            return {
                "status": "error",
                "message": (
                    f"Failed to look up the schedule for layout-id {layout_id}: "
                    f"{redact(schedule_result['error'])}. No report was started."
                ),
            }

        # Step 3: Resolve the time range and device filter. A custom "start|end"
        # range is delivered to the run's nested schedule-param (period-start/
        # period-end); FAZ scopes the report from that alone, so there is no
        # shared schedule to mutate, hold, or restore.
        time_period = _convert_to_api_time_period(time_range)
        period_start = period_end = None
        requested_window: dict[str, str] | None = None
        if time_period == "other":
            period_start, period_end = _custom_window_timedate(time_range)
            requested_window = {"period-start": period_start, "period-end": period_end}

        # Step 4/5: Start the report and poll to completion.
        logger.info(f"Running report with layout-id {layout_id}, time-period: {time_period}")
        run_result = await client.report_run(
            adom=adom,
            layout_id=layout_id,
            device_name=device or None,
            period_start=period_start,
            period_end=period_end,
            **_run_period_args(schedule_result["exists"], time_period),
        )

        tid = run_result.get("tid") if isinstance(run_result, dict) else None
        if not tid:
            return {
                "status": "error",
                "message": "Failed to get TID from report execution",
                "api_response": run_result,
            }

        # Bound the wait so one call can't pin the shared client for hours.
        timeout = max(1, min(timeout, 3600))
        start_time = asyncio.get_running_loop().time()
        poll_interval = 3.0

        while True:
            elapsed = asyncio.get_running_loop().time() - start_time
            if elapsed > timeout:
                return {
                    "status": "timeout",
                    "tid": tid,
                    "layout": layout,
                    "layout_id": layout_id,
                    "message": (
                        f"Report timed out after {timeout}s. Use "
                        f"get_report_data(tid='{tid}') to check if it completed."
                    ),
                    **layout_note,
                }

            # Check running reports to see if our TID is still in progress
            running_result = await client.get_running_reports(adom=adom)
            running_data = (
                running_result.get("data", []) if isinstance(running_result, dict) else []
            )
            if not isinstance(running_data, list):
                running_data = [running_data] if running_data else []

            # Find our report in the running list
            our_report = None
            for report in running_data:
                if report.get("tid") == tid:
                    our_report = report
                    break

            if our_report:
                # Report is still running. FAZ may return the progress field
                # as a string; coerce before comparing (an unusable value
                # counts as not-finished and the loop keeps polling).
                percentage = coerce_num(our_report.get("percent", our_report.get("percentage")))
                logger.info(f"Report {tid} progress: {percentage}%")

                if percentage is not None and percentage >= 100:
                    response = {
                        "status": "success",
                        "tid": tid,
                        "layout": layout,
                        "layout_id": layout_id,
                        "adom": adom,
                        "time_period": time_period,
                        "message": "Report completed. Use get_report_data() to download.",
                        **layout_note,
                    }
                    if requested_window is not None:
                        response["requested_window"] = requested_window
                    return response
            else:
                # Report not in running list - either completed or failed.
                # Verify via report_fetch instead of assuming success
                # (state is "generated" on completion; a vanished tid raises).
                logger.info(f"Report {tid} not in running list, verifying completion")
                fetch_result = await client.report_fetch(adom=adom, tid=tid)
                state = fetch_result.get("state") if isinstance(fetch_result, dict) else None
                if state == "generated":
                    response = {
                        "status": "success",
                        "tid": tid,
                        "layout": layout,
                        "layout_id": layout_id,
                        "adom": adom,
                        "time_period": time_period,
                        "message": "Report completed. Use get_report_data() to download.",
                        **layout_note,
                    }
                    if requested_window is not None:
                        response["requested_window"] = requested_window
                    return response
                if state not in ("pending", "running"):
                    return {
                        "status": "error",
                        "tid": tid,
                        "layout": layout,
                        "layout_id": layout_id,
                        "adom": adom,
                        "time_period": time_period,
                        "message": f"Report ended in state '{state}' without completing.",
                        **layout_note,
                    }
                # pending/running: not yet visible in the running list
                # (startup race); fall through and keep polling.

            await asyncio.sleep(poll_interval)

    except Exception as e:
        logger.error(f"Failed to run and wait for report '{layout}': {e}")
        if tid:
            # The report was started before the error; without its tid a
            # retry starts a second one (#187).
            return {
                "status": "error",
                "tid": tid,
                "message": (
                    f"{redact(str(e))}. The report was started as tid '{tid}' before this "
                    "error: look it up with get_running_reports() or "
                    f"fetch_report(tid='{tid}') before starting another."
                ),
                **layout_note,
            }
        return {"status": "error", "message": redact(str(e))}


def _refuse_and_remove(saved_files: list[str], message: str) -> dict[str, Any]:
    """Remove the files this save_report call wrote, and answer with ``message``."""
    for saved in saved_files:
        os.remove(saved)
    return {"status": "error", "message": f"{message} No files were saved."}


@mcp.tool(annotations=READ_ONLY)
async def save_report(
    tid: str,
    output_dir: str = "~/Downloads",
    output_format: str = "PDF",
    adom: str | None = None,
) -> dict[str, Any]:
    """Download, extract, and save a completed report to disk.

    FortiAnalyzer returns reports as base64-encoded ZIP files.
    This tool downloads the report, decodes it, extracts the contents,
    and saves the report file(s) to the specified directory.

    Args:
        tid: Task ID (UUID string) from run_report
        output_dir: Directory to save the report (default: ~/Downloads)
        output_format: Report format - "PDF", "HTML", "JSON", "CSV", "XML" (default: "PDF")
        adom: ADOM name (default: from config DEFAULT_ADOM)

    Returns:
        dict with saved file paths and status

    Example:
        >>> # After running a report and getting TID
        >>> result = await save_report(
        ...     tid="14fa6624-d12f-11f0-923d-bc2411fc5515",
        ...     output_format="PDF"
        ... )
        >>> print(f"Saved to: {result['files']}")
    """
    try:
        # Validate inputs
        adom = validate_adom(adom or get_default_adom())
        output_path = validate_output_path(output_dir)

        client = _get_client()

        # Create output directory if it doesn't exist
        output_path.mkdir(parents=True, exist_ok=True)

        logger.info(f"Downloading report {tid} in {output_format} format")

        # Get report data from FortiAnalyzer
        result = await client.report_get_data(adom=adom, tid=tid, output_format=output_format)

        if not isinstance(result, dict):
            return {"status": "error", "message": "Unexpected response format"}

        report_name = result.get("name", f"report_{tid}")
        data_b64 = result.get("data")

        if not data_b64:
            return {"status": "error", "message": "No report data received"}

        # No call writes more than MAX_TOTAL_SIZE, so larger data is refused
        # before it is decoded.
        data_size = base64_decoded_size(data_b64)
        if data_size > MAX_TOTAL_SIZE:
            return {
                "status": "error",
                "message": f"Report data too large: {data_size} bytes, max {MAX_TOTAL_SIZE}",
            }

        # Decode base64 data
        logger.info("Decoding base64 data")
        try:
            zip_data = base64.b64decode(data_b64)
        except Exception as e:
            return {"status": "error", "message": f"Failed to decode base64: {e}"}

        # Extract ZIP contents with size limit for security
        saved_files: list[str] = []
        total_extracted = 0

        try:
            with zipfile.ZipFile(io.BytesIO(zip_data), "r") as zf:
                # List contents
                file_list = zf.namelist()
                logger.info(f"ZIP contains {len(file_list)} files: {file_list}")

                # Extract all files
                for filename in file_list:
                    # Skip directories
                    if filename.endswith("/"):
                        continue

                    # Check file size before extraction (ZIP bomb protection).
                    # A refusal removes the members this call already wrote.
                    info = zf.getinfo(filename)
                    if info.file_size > MAX_EXTRACT_SIZE:
                        return _refuse_and_remove(
                            saved_files,
                            f"File too large: {filename} ({info.file_size} bytes, max {MAX_EXTRACT_SIZE}).",
                        )
                    if total_extracted + info.file_size > MAX_TOTAL_SIZE:
                        return _refuse_and_remove(
                            saved_files,
                            f"Total extraction size exceeds limit ({MAX_TOTAL_SIZE} bytes).",
                        )

                    # Read file content. The central-directory file_size above is
                    # untrusted metadata; cap the actual decompressed bytes too.
                    try:
                        with zf.open(filename) as src:
                            content = src.read(MAX_EXTRACT_SIZE + 1)
                    except (zipfile.BadZipFile, zlib.error) as e:
                        # The archive opened, so this is a damaged ZIP and not
                        # raw report data: it must not reach the raw-save
                        # fallback below. Remove what this call already
                        # extracted, so this error does not leave part of the
                        # report next to it.
                        for saved in saved_files:
                            os.remove(saved)
                        return {
                            "status": "error",
                            "message": f"Corrupt report archive: could not extract {filename} ({e}). No files were saved.",
                        }
                    if len(content) > MAX_EXTRACT_SIZE:
                        return _refuse_and_remove(
                            saved_files,
                            f"File too large: {filename} (exceeds {MAX_EXTRACT_SIZE} bytes).",
                        )
                    total_extracted += len(content)
                    if total_extracted > MAX_TOTAL_SIZE:
                        return _refuse_and_remove(
                            saved_files,
                            f"Total extraction size exceeds limit ({MAX_TOTAL_SIZE} bytes).",
                        )

                    # Determine output filename
                    # Use original filename or create based on report name
                    base_filename = os.path.basename(filename)
                    if not base_filename:
                        base_filename = f"{report_name}.{output_format.lower()}"

                    output_file = output_path / base_filename

                    # Handle duplicate filenames
                    counter = 1
                    original_output = output_file
                    while output_file.exists():
                        stem = original_output.stem
                        suffix = original_output.suffix
                        output_file = output_path / f"{stem}_{counter}{suffix}"
                        counter += 1

                    # Defense-in-depth: ensure the resolved path stays inside
                    # the validated output directory.
                    output_file = assert_within_directory(output_file, output_path)

                    # Write file
                    with open(output_file, "wb") as f:
                        f.write(content)

                    saved_files.append(str(output_file))
                    logger.info(f"Saved: {output_file}")

        except zipfile.BadZipFile:
            # Not a ZIP file - save raw data directly
            logger.info("Data is not a ZIP file, saving directly")
            ext = output_format.lower()
            # One file, held to the limit of a file in an archive.
            if len(zip_data) > MAX_EXTRACT_SIZE:
                return {
                    "status": "error",
                    "message": f"File too large: {report_name}.{ext} ({len(zip_data)} bytes, max {MAX_EXTRACT_SIZE})",
                }
            output_file = output_path / f"{report_name}.{ext}"

            counter = 1
            original_output = output_file
            while output_file.exists():
                stem = original_output.stem
                suffix = original_output.suffix
                output_file = output_path / f"{stem}_{counter}{suffix}"
                counter += 1

            # Defense-in-depth: keep the resolved path inside the validated
            # output directory (mirrors the ZIP-extract path above).
            output_file = assert_within_directory(output_file, output_path)

            with open(output_file, "wb") as f:
                f.write(zip_data)

            saved_files.append(str(output_file))
            logger.info(f"Saved: {output_file}")

        return {
            "status": "success",
            "tid": tid,
            "format": output_format,
            "output_dir": str(output_path),
            "files": saved_files,
            "file_count": len(saved_files),
            "message": f"Report saved to {output_path}",
        }

    except ValidationError as e:
        return {"status": "error", "message": f"Validation error: {e}"}
    except Exception as e:
        logger.error(f"Failed to save report: {e}")
        return {"status": "error", "message": redact(str(e))}
