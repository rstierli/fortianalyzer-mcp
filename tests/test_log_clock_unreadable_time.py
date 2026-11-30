"""A time value the clock probe cannot read does not fail the query (#204).

The clock probe reads a time from each ``logfiles/state`` row. A value that
``isdigit()`` accepts and ``int()`` refuses, a superscript digit or a digit
string past 4300 characters, raised ``ValueError`` outside the probe's
``try``. ``query_logs`` and ``analyze_policy_traffic`` then answered
``invalid_time_range`` for every relative window, blaming the caller's
argument. A year 9999 epoch with the appliance east of UTC raised
``OverflowError`` the same way, and ``query_logs`` answered
``faz_operation_failed``. The module says a clock probe can never break a
query.

Now a time value counts only when it is ASCII digits of epoch length, so the
other rows of the reply still anchor the window, and a reply the probe
cannot read counts as the probe being unavailable.
"""

from __future__ import annotations

import time
from typing import Any
from zoneinfo import ZoneInfo

import pytest

import fortianalyzer_mcp.tools.log_tools as log_tools
import fortianalyzer_mcp.tools.traffic_tools as traffic_tools

UNREADABLE = {"superscript two": "²", "5000 digits": "9" * 5000}
# 9999-12-31 23:59:59 UTC: in Europe/Zurich that is already the year 10000.
YEAR_9999 = "253402300799"


class StateFaz:
    """``logfiles/state`` answers a row five minutes old and a row with ``etime``.

    ``logstats`` carries no log time, so only ``logfiles/state`` can anchor
    the window.
    """

    def __init__(self, etime: Any, tz: str = "UTC") -> None:
        self.etime = etime
        self.tz = tz
        self.searches = 0

    @property
    def is_connected(self) -> bool:
        return True

    async def ensure_connected(self) -> None:
        return None

    async def get_system_timezone(self) -> ZoneInfo:
        return ZoneInfo(self.tz)

    async def get_logfiles_state(self, adom: str, **_kw: Any) -> dict[str, Any]:
        return {"data": [{"etime": int(time.time()) - 300}, {"etime": self.etime}]}

    async def get_logstats(self, adom: str, **_kw: Any) -> dict[str, Any]:
        return {"data": {"devs": []}}

    async def logsearch_start(self, **_kw: Any) -> dict[str, Any]:
        self.searches += 1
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


async def _analyze(monkeypatch: pytest.MonkeyPatch, faz: StateFaz) -> dict[str, Any]:
    async def no_rows(*_args: object, **_kwargs: object) -> dict[str, object]:
        return {"logs": [], "total_hits": 0, "total_hits_is_known": True}

    monkeypatch.setattr(traffic_tools, "_get_client", lambda: faz)
    monkeypatch.setattr(traffic_tools, "_query_policy_log_slice", no_rows)
    return await traffic_tools.analyze_policy_traffic(
        adom="root", policy_ids=[1], time_range="1-hour"
    )


@pytest.mark.parametrize("etime", UNREADABLE.values(), ids=list(UNREADABLE))
async def test_query_logs_skips_a_time_value_it_cannot_read(
    monkeypatch: pytest.MonkeyPatch, etime: str
) -> None:
    faz = StateFaz(etime)
    monkeypatch.setattr(log_tools, "get_faz_client", lambda: faz)

    result = await log_tools.query_logs(adom="root", time_range="1-hour")

    assert result["status"] == "success", result
    assert faz.searches == 1
    # The other row of the reply still anchors the window.
    assert result["time_basis_source"] == "logfiles_state"


@pytest.mark.parametrize("etime", UNREADABLE.values(), ids=list(UNREADABLE))
async def test_analyze_policy_traffic_skips_it_too(
    monkeypatch: pytest.MonkeyPatch, etime: str
) -> None:
    result = await _analyze(monkeypatch, StateFaz(etime))

    assert result["status"] == "success", result
    assert result["time_basis_source"] == "logfiles_state"


async def test_a_reply_the_probe_cannot_read_counts_as_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    faz = StateFaz(YEAR_9999, tz="Europe/Zurich")
    monkeypatch.setattr(log_tools, "get_faz_client", lambda: faz)

    result = await log_tools.query_logs(adom="root", time_range="1-hour")

    assert result["status"] == "success", result
    assert faz.searches == 1
    # logfiles/state is skipped as unavailable and logstats has no time.
    assert result["time_basis_source"] == "faz_tz"


async def test_analyze_policy_traffic_falls_back_the_same_way(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result = await _analyze(monkeypatch, StateFaz(YEAR_9999, tz="Europe/Zurich"))

    assert result["status"] == "success", result
    assert result["time_basis_source"] == "faz_tz"
