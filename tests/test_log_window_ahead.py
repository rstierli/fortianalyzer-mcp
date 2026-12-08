"""A relative window that ends ahead of the clock says so (#204 item 12).

A relative window ends at the newest log end time FortiAnalyzer reports,
which may be up to two days ahead of the clock. With one log file ending
36 hours ahead, ``query_logs(time_range="1-hour")`` searched a window that
starts in the future and answered success with 0 rows. The reply carried
``clock_skew_seconds`` and no warning. The anchor rule is unchanged; a
window that ends more than a minute after the clock now carries a warning,
on every path of ``query_logs``, on ``fetch_more_logs`` and on
``analyze_policy_traffic``. With the FortiAnalyzer timezone unknown no lead
is read, because the anchor and the clock are then on different clocks.

Whether an appliance reports a log file ending ahead of its own clock was
not measured. The fake below answers ``logfiles/state`` the way
tests/test_log_clock.py models it.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

import pytest

import fortianalyzer_mcp.tools.log_tools as log_tools
import fortianalyzer_mcp.tools.traffic_tools as traffic_tools
import fortianalyzer_mcp.utils.log_clock as log_clock

_UTC = ZoneInfo("UTC")
AHEAD = re.compile(r"^The window ends (\d+) s after this server's clock")

MODES = {
    "rows": {},
    "count_only": {"count_only": True},
    "sample_by": {"sample_by": ["srcip"]},
    "group_by": {"group_by": "srcip"},
}


@contextmanager
def server_tz(name: str) -> Iterator[None]:
    previous = os.environ.get("TZ")
    os.environ["TZ"] = name
    time.tzset()
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = previous
        time.tzset()


class AheadFaz:
    """Two devices: one logging now, one whose newest log ends ``lead`` s ahead."""

    def __init__(self, lead: int, tz: ZoneInfo | None = _UTC) -> None:
        self.lead = lead
        self.tz = tz

    @property
    def is_connected(self) -> bool:
        return True

    async def ensure_connected(self) -> None:
        return None

    async def get_system_timezone(self) -> ZoneInfo | None:
        return self.tz

    async def get_logfiles_state(self, adom: str, **_kw: Any) -> dict[str, Any]:
        now = int(time.time())
        return {"data": [{"etime": now - 60}, {"etime": now + self.lead}]}

    async def logsearch_start(self, **_kw: Any) -> dict[str, Any]:
        return {"tid": 4242}

    async def logsearch_fetch(self, **_kw: Any) -> dict[str, Any]:
        return {"percentage": 100, "data": [], "total-count": 0}

    async def logsearch_cancel(self, **_kw: Any) -> dict[str, Any]:
        return {"status": {"code": 0, "message": "ok"}}

    async def fortiview_run(self, **_kw: Any) -> dict[str, Any]:
        return {"tid": 7}

    async def fortiview_fetch(self, **_kw: Any) -> dict[str, Any]:
        return {"percentage": 100, "data": []}


@pytest.fixture(autouse=True)
def _fast_polls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log_tools, "_INITIAL_POLL_DELAY", 0)
    monkeypatch.setattr(log_tools, "POLL_INTERVAL", 0)


@pytest.fixture(autouse=True)
def _clear_registry():
    log_tools._SEARCH_REGISTRY.clear()
    yield
    log_tools._SEARCH_REGISTRY.clear()


def _ahead(warnings: list[str]) -> list[int]:
    return [int(m.group(1)) for w in warnings if (m := AHEAD.match(w))]


async def _query(
    monkeypatch: pytest.MonkeyPatch, lead: int, mode: str, tz: ZoneInfo | None = _UTC
) -> dict[str, Any]:
    monkeypatch.setattr(log_tools, "get_faz_client", lambda: AheadFaz(lead, tz))
    result = await log_tools.query_logs(adom="root", time_range="1-hour", **MODES[mode])
    assert result["status"] == "success", result
    return result


@pytest.mark.parametrize("mode", MODES)
async def test_a_window_36_hours_ahead_warns(monkeypatch: pytest.MonkeyPatch, mode: str) -> None:
    result = await _query(monkeypatch, 36 * 3600, mode)

    (seconds,) = _ahead(result["warnings"])
    assert 36 * 3600 - 5 <= seconds <= 36 * 3600


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("lead", [0, 30], ids=["on time", "30 s ahead"])
async def test_a_window_within_a_minute_of_the_clock_does_not_warn(
    monkeypatch: pytest.MonkeyPatch, mode: str, lead: int
) -> None:
    result = await _query(monkeypatch, lead, mode)

    assert _ahead(result["warnings"]) == []


FROZEN = datetime(2026, 1, 15, 12, 0, tzinfo=UTC)


class FrozenAheadFaz(AheadFaz):
    """The newest log ends ``lead`` s after ``FROZEN``."""

    async def get_logfiles_state(self, adom: str, **_kw: Any) -> dict[str, Any]:
        return {"data": [{"etime": int(FROZEN.timestamp()) + self.lead}]}


@pytest.mark.parametrize(("lead", "warned"), [(59, []), (60, []), (61, [61]), (90, [90])])
async def test_the_warning_starts_above_60_seconds(
    monkeypatch: pytest.MonkeyPatch, lead: int, warned: list[int]
) -> None:
    """A log time is a whole second and a live clock is not, so on a live clock
    a 61 s lead reads as 60 s. The clock is frozen on a whole second."""

    class FrozenClock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
            return FROZEN.astimezone(tz) if tz is not None else FROZEN.replace(tzinfo=None)

    monkeypatch.setattr(log_clock, "datetime", FrozenClock)
    monkeypatch.setattr(log_tools, "get_faz_client", lambda: FrozenAheadFaz(lead))

    result = await log_tools.query_logs(adom="root", time_range="1-hour")

    assert result["status"] == "success", result
    assert result["clock_skew_seconds"] == lead
    assert _ahead(result["warnings"]) == warned


@pytest.mark.parametrize("mode", MODES)
async def test_no_lead_is_read_when_the_timezone_is_unknown(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Without a FortiAnalyzer timezone the anchor is naive UTC and the clock is
    this server's local time, so their difference is the server's offset from
    UTC, not a lead. The unknown timezone has its own warning."""
    with server_tz("America/New_York"):
        result = await _query(monkeypatch, 0, mode, tz=None)

    assert _ahead(result["warnings"]) == []
    assert any("timezone could not be detected" in w for w in result["warnings"])


async def test_fetch_more_logs_repeats_it(monkeypatch: pytest.MonkeyPatch) -> None:
    first = await _query(monkeypatch, 36 * 3600, "rows")

    more = await log_tools.fetch_more_logs(tid=first["tid"], adom="root", offset=100)

    assert more["status"] == "success", more
    assert len(_ahead(first["warnings"])) == 1
    assert _ahead(more["warnings"]) == _ahead(first["warnings"])


@pytest.mark.parametrize(("lead", "warned"), [(36 * 3600, 1), (30, 0)])
async def test_analyze_policy_traffic_warns(
    monkeypatch: pytest.MonkeyPatch, lead: int, warned: int
) -> None:
    async def no_rows(*_args: object, **_kwargs: object) -> dict[str, object]:
        return {"logs": [], "total_hits": 0, "total_hits_is_known": True}

    monkeypatch.setattr(traffic_tools, "_get_client", lambda: AheadFaz(lead))
    monkeypatch.setattr(traffic_tools, "_query_policy_log_slice", no_rows)

    result = await traffic_tools.analyze_policy_traffic(
        adom="root", policy_ids=[1], time_range="1-hour"
    )

    assert result["status"] == "success", result
    assert len(_ahead(result["warnings"])) == warned
