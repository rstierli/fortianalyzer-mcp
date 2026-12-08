"""LogView clock detection for relative time-range alignment.

FortiAnalyzer interprets the naive ``time-range`` timestamps a logview search
sends against its own LogView ingest clock. That clock can drift from the FAZ
*system* timezone "now" — notably after a version upgrade — so a relative window
like ``"1-hour"`` anchored on system-now can land *ahead* of the newest ingested
log and silently return zero rows even though traffic exists.

This module anchors relative windows on the appliance's latest log time instead,
with documented, safe fallbacks:

1. ``logfiles_state`` — newest log end time reported for the log files.
2. ``logstats``       — newest per-device ``last_log_time``.
3. ``faz_tz``         — FAZ system timezone "now" (the previous behavior).
4. ``naive``          — local ``datetime.now()`` when even the FAZ TZ is unknown.

Detection is strictly best-effort: any error or unparseable response degrades to
the next fallback, so a clock probe can never break a query. Custom absolute
ranges skip detection entirely (the caller already supplied explicit bounds).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from fortianalyzer_mcp.utils.time_range import parse_time_range
from fortianalyzer_mcp.utils.validation import build_device_filter

logger = logging.getLogger(__name__)

_TIMESTAMP_FMT = "%Y-%m-%d %H:%M:%S"

# Keys whose values may carry a log end/last time in a logview response. Matched
# case-insensitively after stripping ``-``/``_`` so e.g. ``last-log-time``,
# ``last_log_time`` and ``lastLogTime`` all match. Kept focused to avoid latching
# onto unrelated timestamps (e.g. a search start time).
_ANCHOR_TIME_KEYS = frozenset(
    {"lastlogtime", "etime", "endtime", "end", "ftime", "maxtime", "latesttime"}
)

# Plausibility guard for a detected anchor relative to FAZ "now": reject values
# that are absurdly stale or in the future (a wrong field or a ms-vs-s unit
# mismatch), falling back rather than trusting a bogus clock.
_MAX_ANCHOR_FUTURE = timedelta(days=2)
_MAX_ANCHOR_PAST = timedelta(days=400)

# An anchor ahead of the clock is still accepted, but a window that ends more
# than this past the clock is reported (#204). Clocks kept by NTP agree far
# closer than a minute.
_AHEAD_WARNING_SECONDS = 60

# Names no device: the caller's text can be a masking token or an identifier.
_UNSCOPED_NAME_WARNING = (
    "No serial was found in logstats for the device name, so the relative window is not "
    "anchored on that device's log files and falls back to logstats or the clock. Pass "
    "the device's serial to anchor it on its log files."
)


@dataclass(frozen=True)
class AnchorResult:
    """Outcome of LogView clock detection.

    ``anchor`` is always set (it falls back to FAZ-now / local-now) so callers
    can pass it straight to :func:`parse_time_range`.
    """

    anchor: datetime  # naive, FAZ-local "now" to end relative windows on
    source: str  # logfiles_state | logstats | faz_tz | naive
    timezone: str  # FAZ system tz name, or "unknown"
    clock_skew_seconds: int | None  # anchor - faz_now as instants, when measurable
    zone: ZoneInfo | None = None  # the FAZ system tz itself, when known
    warning: str | None = None  # a device name the probe could not scope (#204)


@dataclass(frozen=True)
class TimeWindow:
    """A resolved query window plus the time-basis audit metadata."""

    time_range: dict[str, str]
    timezone: str
    time_basis_source: str
    clock_skew_seconds: int | None
    warning: str | None = None


def _device_to_devid(device: str | None) -> str | None:
    """Return a serial-style devid for logfiles_state, or None for broad scope."""
    if not device:
        return None
    if device.startswith("All_"):
        return None
    filt = build_device_filter(device)
    return filt[0].get("devid")


def _device_name(device: str | None) -> str | None:
    """The name of a device given by name, without a ``[vdom]`` suffix, else None."""
    devname = build_device_filter(device)[0].get("devname") if device else None
    return devname.split("[", 1)[0] if devname else None


async def _serials_of(client: Any, adom: str, name: str) -> list[str]:
    """The serials a device name logs under.

    Read from ``logstats`` the way ``search_log_file`` reads them:
    ``data.devs[]`` with ``devid`` and ``devname``, measured on 8.0.2 for
    standalone devices. That an HA pair lists one entry per member, so that
    a name has several serials, is assumed.
    """
    stats = await client.get_logstats(adom=adom)
    data = stats.get("data") if isinstance(stats, dict) else None
    devices = data.get("devs") if isinstance(data, dict) else None
    return sorted(
        {
            str(d["devid"])
            for d in devices or []
            if isinstance(d, dict) and d.get("devname") == name and d.get("devid")
        }
    )


def _coerce_anchor_dt(value: Any, faz_tz: ZoneInfo | None) -> datetime | None:
    """Coerce one field value to a naive FAZ-local datetime, or None.

    Accepts epoch seconds (int or ASCII digit string, converted through
    ``faz_tz``) and naive ``"YYYY-MM-DD HH:MM:SS"`` strings (already
    FAZ-local). Anything else, or a non-positive epoch, yields ``None``.
    """
    if isinstance(value, bool):
        return None
    text = value.strip() if isinstance(value, str) else None
    # isdigit() also passes digits int() cannot read, such as a superscript,
    # and int() refuses more than 4300 digits. An epoch is ASCII digits, at
    # most 12 of them before the year 10000 (#204).
    if isinstance(value, int) or (
        text is not None and text.isascii() and text.isdigit() and len(text) <= 12
    ):
        epoch = int(value)
        if epoch <= 0:
            return None
        try:
            aware = datetime.fromtimestamp(epoch, UTC)
        except (OverflowError, OSError, ValueError):
            return None
        if faz_tz is not None:
            aware = aware.astimezone(faz_tz)
        return aware.replace(tzinfo=None)
    if isinstance(value, str):
        try:
            local = datetime.strptime(value.strip(), _TIMESTAMP_FMT)
            # A time the zone cannot place, such as 0001-01-01 east of UTC,
            # names no instant to compare with the others (#204).
            _instant(local, faz_tz)
        except (ValueError, OverflowError):
            return None
        return local
    return None


def _instant(value: datetime, faz_tz: ZoneInfo | None) -> datetime:
    """The instant a naive FAZ-local time names, as UTC; unchanged with no zone.

    Two wall-clock times differ by the shift across a daylight saving change,
    and aware times that share a tzinfo still compare as wall clock, so both
    sides go to UTC (#204). A time from an epoch keeps the fold that marks
    the second pass of a repeated hour. A local time string has fold 0, so in
    the repeated hour it is read as the first pass, the earlier instant.
    """
    if faz_tz is None:
        return value
    return value.replace(tzinfo=faz_tz).astimezone(UTC)


def _extract_latest_anchor(obj: Any, faz_tz: ZoneInfo | None) -> datetime | None:
    """Walk a logview response and return the newest anchorable timestamp."""
    best: datetime | None = None
    stack: list[Any] = [obj]
    seen = 0
    while stack and seen < 10000:
        seen += 1
        cur = stack.pop()
        if isinstance(cur, dict):
            for key, val in cur.items():
                if isinstance(val, dict | list):
                    stack.append(val)
                    continue
                normalized = str(key).replace("-", "").replace("_", "").lower()
                if normalized in _ANCHOR_TIME_KEYS:
                    candidate = _coerce_anchor_dt(val, faz_tz)
                    if candidate is not None and (
                        best is None or _instant(candidate, faz_tz) > _instant(best, faz_tz)
                    ):
                        best = candidate
        elif isinstance(cur, list):
            stack.extend(cur)
    return best


def _is_plausible(anchor: datetime, faz_now: datetime) -> bool:
    """Reject anchors that are implausibly stale or in the future."""
    return (faz_now - _MAX_ANCHOR_PAST) <= anchor <= (faz_now + _MAX_ANCHOR_FUTURE)


def window_ahead_warning(clock_skew_seconds: int | None, timezone: str) -> str | None:
    """The advisory for a relative window that ends ahead of the clock, or None.

    ``clock_skew_seconds`` is the anchor minus this server's clock read in the
    FortiAnalyzer timezone, both as instants; nothing here reads the
    appliance's own clock.
    With the timezone unknown the anchor is naive UTC and the clock is local
    time, so the difference is this server's UTC offset and says nothing.
    """
    if timezone == "unknown":
        return None
    if clock_skew_seconds is None or clock_skew_seconds <= _AHEAD_WARNING_SECONDS:
        return None
    return (
        f"The window ends {clock_skew_seconds} s after this server's clock, read in the "
        "FortiAnalyzer timezone. A relative window ends at the newest log time "
        "FortiAnalyzer reports, and one is that far ahead, as from a device whose clock "
        "is ahead. Logs written on time fall only in the part of the window before the "
        "clock, and outside it when the lead is longer than the window. Pass time_range "
        "as 'start|end' to set the window yourself."
    )


async def detect_logview_anchor(
    client: Any,
    adom: str,
    device: str | None = None,
) -> AnchorResult:
    """Detect the LogView ingest clock to anchor relative windows on.

    Best-effort: each probe is wrapped so a missing method, network error, or
    unparseable shape degrades to the next fallback. Always returns a usable
    anchor (FAZ-now, or local-now if even the FAZ timezone is unknown).
    """
    faz_tz: ZoneInfo | None = None
    try:
        faz_tz = await client.get_system_timezone()
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug(f"FAZ timezone lookup failed during clock detection: {exc}")
    tz_name = str(faz_tz) if faz_tz else "unknown"

    if faz_tz is not None:
        faz_now = datetime.now(UTC).astimezone(faz_tz).replace(tzinfo=None)
    else:
        faz_now = datetime.now()

    # Without a devid, logfiles/state answers for every device (measured on
    # 7.6.8 and 8.0.2, #204), so a device given by name is probed by the
    # serials it logs under, and not at all when none is found.
    name = _device_name(device)
    serials: list[str] = []
    if name is not None:
        try:
            serials = await _serials_of(client, adom, name)
        except Exception as exc:
            logger.debug(f"Device name lookup failed during clock detection: {exc}")
    warning = _UNSCOPED_NAME_WARNING if name is not None and not serials else None

    async def logfiles_state() -> Any:
        if name is None:
            return await client.get_logfiles_state(adom=adom, devid=_device_to_devid(device))
        return [await client.get_logfiles_state(adom=adom, devid=s) for s in serials]

    probes: tuple[tuple[str, Any], ...] = (
        ("logfiles_state", logfiles_state),
        (
            "logstats",
            lambda: client.get_logstats(adom=adom, device=build_device_filter(device)),
        ),
    )
    for source, call in probes:
        # A reply the probe cannot read counts as the probe being unavailable,
        # so a clock probe never fails the query (#204).
        try:
            resp = await call()
            anchor = _extract_latest_anchor(resp, faz_tz)
        except Exception as exc:
            logger.debug(f"Clock probe {source} unavailable: {exc}")
            continue
        if anchor is None:
            continue
        # The bound is real time, like the skew below (#204).
        if not _is_plausible(_instant(anchor, faz_tz), _instant(faz_now, faz_tz)):
            logger.debug(f"Clock probe {source} anchor {anchor} implausible; skipping")
            continue
        skew = int((_instant(anchor, faz_tz) - _instant(faz_now, faz_tz)).total_seconds())
        logger.info(f"LogView clock anchored via {source}: {anchor} (skew {skew}s)")
        return AnchorResult(
            anchor=anchor,
            source=source,
            timezone=tz_name,
            clock_skew_seconds=skew,
            zone=faz_tz,
            warning=warning,
        )

    if faz_tz is not None:
        return AnchorResult(
            anchor=faz_now,
            source="faz_tz",
            timezone=tz_name,
            clock_skew_seconds=0,
            zone=faz_tz,
            warning=warning,
        )
    return AnchorResult(
        anchor=faz_now, source="naive", timezone=tz_name, clock_skew_seconds=None, warning=warning
    )


async def resolve_time_window(
    client: Any,
    adom: str,
    time_range: str,
    device: str | None = None,
    *,
    faz_tz_for_custom: bool = True,
) -> TimeWindow:
    """Resolve a caller time-range string into a window plus time-basis metadata.

    Relative presets are anchored on the detected LogView clock. Custom absolute
    ranges (``"start|end"``) are passed through verbatim; their reported timezone
    is the FAZ system tz when ``faz_tz_for_custom`` (query_logs convention) or
    ``"unknown"`` otherwise (policy-analysis convention).

    Raises:
        ValueError: If ``time_range`` is neither a known preset nor a valid
            custom range (propagated from :func:`parse_time_range`).
    """
    if "|" in time_range:
        window = parse_time_range(time_range)
        tz_name = "unknown"
        if faz_tz_for_custom:
            try:
                faz_tz = await client.get_system_timezone()
            except Exception:  # pragma: no cover - defensive
                faz_tz = None
            tz_name = str(faz_tz) if faz_tz else "unknown"
        return TimeWindow(
            time_range=window,
            timezone=tz_name,
            time_basis_source="custom",
            clock_skew_seconds=None,
        )

    anchor = await detect_logview_anchor(client, adom, device)
    window = parse_time_range(time_range, faz_tz=anchor.zone, anchor=anchor.anchor)
    return TimeWindow(
        time_range=window,
        timezone=anchor.timezone,
        time_basis_source=anchor.source,
        clock_skew_seconds=anchor.clock_skew_seconds,
        warning=anchor.warning,
    )
