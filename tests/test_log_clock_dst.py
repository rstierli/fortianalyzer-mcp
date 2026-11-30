"""The lead of a log window is real time across a clock change (#204).

``clock_skew_seconds`` is the newest log time minus this server's clock.
Both were naive wall-clock times in the FortiAnalyzer timezone, so across a
daylight saving change their difference was off by the shift. In
Europe/Zurich on 2026-10-25 a newest log 5 minutes old read +3300 s and the
window-ahead warning fired; one 30 minutes ahead read -1800 s with no
warning. On 2026-03-29 a 30 minute lead read 5400 s. The newest of several
log files was picked by wall-clock time too, so in the repeated hour a file
that ended before the change could win over one that ended after it.

Now both are compared as instants. A time given as an epoch keeps its
instant. A local time string in the repeated hour names two instants; it is
read as the first, the earlier one, so it never reads as a lead it does not
have, and in the second pass an on-time log reads as an hour old.

The server's clock is frozen on a whole second and the fake answers times
taken from it. Whether ``logfiles/state`` reports epochs or local strings
was not measured; both are tested.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

import pytest

import fortianalyzer_mcp.tools.log_tools as log_tools
import fortianalyzer_mcp.utils.log_clock as log_clock

AHEAD = re.compile(r"^The window ends (\d+) s after this server's clock")


def _utc(*args: int) -> datetime:
    return datetime(*args, tzinfo=UTC)


def _epoch(at: datetime) -> int:
    return int(at.timestamp())


class ZurichFaz:
    """A FortiAnalyzer in Europe/Zurich whose log files end at ``etimes``."""

    def __init__(self, etimes: list[Any]) -> None:
        self.etimes = etimes

    @property
    def is_connected(self) -> bool:
        return True

    async def ensure_connected(self) -> None:
        return None

    async def get_system_timezone(self) -> ZoneInfo:
        return ZoneInfo("Europe/Zurich")

    async def get_logfiles_state(self, adom: str, **_kw: Any) -> dict[str, Any]:
        return {"data": [{"etime": etime} for etime in self.etimes]}

    async def logsearch_start(self, **_kw: Any) -> dict[str, Any]:
        return {"tid": 4242}

    async def logsearch_fetch(self, **_kw: Any) -> dict[str, Any]:
        return {"percentage": 100, "data": [], "total-count": 0}

    async def logsearch_cancel(self, **_kw: Any) -> dict[str, Any]:
        return {"status": {"code": 0, "message": "ok"}}


@pytest.fixture(autouse=True)
def _fast_polls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log_tools, "_INITIAL_POLL_DELAY", 0)
    monkeypatch.setattr(log_tools, "POLL_INTERVAL", 0)


@pytest.fixture(autouse=True)
def _clear_registry():
    log_tools._SEARCH_REGISTRY.clear()
    yield
    log_tools._SEARCH_REGISTRY.clear()


async def _query_any(
    monkeypatch: pytest.MonkeyPatch, now: datetime, etimes: list[Any]
) -> dict[str, Any]:
    class FrozenClock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
            return now.astimezone(tz) if tz is not None else now.astimezone().replace(tzinfo=None)

    monkeypatch.setattr(log_clock, "datetime", FrozenClock)
    monkeypatch.setattr(log_tools, "get_faz_client", lambda: ZurichFaz(etimes))
    result = await log_tools.query_logs(adom="root", time_range="1-hour")
    assert result["status"] == "success", result
    return result


async def _query(
    monkeypatch: pytest.MonkeyPatch, now: datetime, etimes: list[Any]
) -> dict[str, Any]:
    result = await _query_any(monkeypatch, now, etimes)
    assert result["time_basis_source"] == "logfiles_state"
    return result


def _ahead(warnings: list[str]) -> list[int]:
    return [int(m.group(1)) for w in warnings if (m := AHEAD.match(w))]


# now (UTC), lead of the newest log in s, the lead the warning names
EPOCH_CASES = {
    "ordinary day, log 5 min old": (_utc(2026, 10, 20, 12, 0), -300, []),
    "fall back, now 02:02 CET, log 02:57 CEST (5 min old)": (
        _utc(2026, 10, 25, 1, 2),
        -300,
        [],
    ),
    "fall back, now 02:50 CEST, log 02:20 CET (30 min ahead)": (
        _utc(2026, 10, 25, 0, 50),
        1800,
        [1800],
    ),
    "spring forward, now 01:50 CET, log 03:20 CEST (30 min ahead)": (
        _utc(2026, 3, 29, 0, 50),
        1800,
        [1800],
    ),
    "spring forward, now 03:05 CEST, log 01:55 CET (10 min old)": (
        _utc(2026, 3, 29, 1, 5),
        -600,
        [],
    ),
}


@pytest.mark.parametrize(("now", "lead", "warned"), EPOCH_CASES.values(), ids=list(EPOCH_CASES))
async def test_the_lead_of_an_epoch_is_real_time(
    monkeypatch: pytest.MonkeyPatch, now: datetime, lead: int, warned: list[int]
) -> None:
    result = await _query(monkeypatch, now, [_epoch(now) + lead])

    assert result["clock_skew_seconds"] == lead
    assert _ahead(result["warnings"]) == warned


async def test_the_newest_log_file_is_the_latest_instant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """At 02:25 CET a file that ended at 02:57 CEST (00:57 UTC) is older than one
    that ended at 02:20 CET (01:20 UTC), though its wall-clock time is later."""
    now = _utc(2026, 10, 25, 1, 25)
    etimes = [_epoch(_utc(2026, 10, 25, 0, 57)), _epoch(_utc(2026, 10, 25, 1, 20))]

    result = await _query(monkeypatch, now, etimes)

    assert result["clock_skew_seconds"] == -300
    assert _ahead(result["warnings"]) == []


async def test_a_local_time_the_zone_cannot_place_is_skipped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """0001-01-01 00:00:00 in Europe/Zurich lies before the first instant Python
    can hold in UTC. It is skipped, and the other row still anchors the window."""
    now = _utc(2026, 10, 20, 12, 0)

    result = await _query(monkeypatch, now, [_epoch(now) - 300, "0001-01-01 00:00:00"])

    assert result["clock_skew_seconds"] == -300


# The anchor is accepted up to two days ahead. Across a clock change inside
# those two days the bound is real time too, for an epoch and a local string.


@pytest.mark.parametrize(
    "etime",
    [_epoch(_utc(2026, 10, 25, 10, 30)), "2026-10-25 11:30:00"],
    ids=["epoch", "local string"],
)
async def test_a_log_2_days_30_min_ahead_is_rejected_across_the_autumn_change(
    monkeypatch: pytest.MonkeyPatch, etime: Any
) -> None:
    result = await _query_any(monkeypatch, _utc(2026, 10, 23, 10, 0), [etime])

    assert result["time_basis_source"] == "faz_tz"
    assert result["clock_skew_seconds"] == 0


@pytest.mark.parametrize(
    "etime",
    [_epoch(_utc(2026, 3, 29, 10, 30)), "2026-03-29 12:30:00"],
    ids=["epoch", "local string"],
)
async def test_a_log_1_day_23_h_30_min_ahead_is_accepted_across_the_spring_change(
    monkeypatch: pytest.MonkeyPatch, etime: Any
) -> None:
    result = await _query(monkeypatch, _utc(2026, 3, 27, 11, 0), [etime])

    assert result["clock_skew_seconds"] == 171000


# now (UTC), the lead a log stamped "2026-10-25 02:57:00" reads as
STRING_CASES = {
    "first pass, now 02:57 CEST: on time": (_utc(2026, 10, 25, 0, 57), 0),
    "now 02:02 CET: 5 min old": (_utc(2026, 10, 25, 1, 2), -300),
    "second pass, now 02:57 CET: read as the first pass": (_utc(2026, 10, 25, 1, 57), -3600),
}


@pytest.mark.parametrize(("now", "lead"), STRING_CASES.values(), ids=list(STRING_CASES))
async def test_a_local_time_in_the_repeated_hour_is_read_as_its_first_pass(
    monkeypatch: pytest.MonkeyPatch, now: datetime, lead: int
) -> None:
    result = await _query(monkeypatch, now, ["2026-10-25 02:57:00"])

    assert result["clock_skew_seconds"] == lead
    assert _ahead(result["warnings"]) == []
