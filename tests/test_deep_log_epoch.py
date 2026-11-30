"""investigate_deep orders a log row by its epoch, ``itime_t`` (#204 item 14).

The root cause orders the subject, related records and triggering-log rows
with ``_sort_key``. Incidents and alerts carry epochs, and a log row carries
``itime`` as a FortiAnalyzer-local datetime string and ``itime_t`` as an
epoch (measured on 7.6.8 and 8.0.2). The chain read ``itime``, and
``_sort_key`` reads a datetime string in the server process's timezone, so
with the appliance in Europe/Zurich and the server in UTC, an alert raised
100 s after its log sorted first and became ``earliest_signal``. The chain
now reads ``itime_t`` where the row carries it, which needs no timezone.

The rows reach the skill through the real ``get_alert_logs``, so the test
also shows that ``itime_t`` survives its projection.
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any
from unittest.mock import patch
from zoneinfo import ZoneInfo

import pytest

import fortianalyzer_mcp.tools.event_tools as event_tools
from tests.conftest import import_dispatcher_isolated

(faz_skill,) = import_dispatcher_isolated("faz_skill")

GET_ALERTS = "fortianalyzer_mcp.tools.event_tools.get_alerts"
GET_ALERT_DETAILS = "fortianalyzer_mcp.tools.event_tools.get_alert_details"
GET_ALERT_INCIDENT_STATS = "fortianalyzer_mcp.tools.event_tools.get_alert_incident_stats"
GET_INCIDENT = "fortianalyzer_mcp.tools.incident_tools.get_incident"
GET_INCIDENTS = "fortianalyzer_mcp.tools.incident_tools.get_incidents"
GET_FORTIVIEW_DATA = "fortianalyzer_mcp.tools.fortiview_tools.get_fortiview_data"
GET_LINKED = "fortianalyzer_mcp.tools.soar_tools.get_linked_indicators"
GET_ENDPOINTS = "fortianalyzer_mcp.tools.ueba_tools.get_endpoints"
GET_ENDUSERS = "fortianalyzer_mcp.tools.ueba_tools.get_endusers"
QUERY_LOGS = "fortianalyzer_mcp.tools.log_tools.query_logs"

# One instant, written the two ways a log row carries it.
LOCAL = "2026-11-13 02:00:14"
EPOCH = int(datetime(2026, 11, 13, 2, 0, 14, tzinfo=ZoneInfo("Europe/Zurich")).timestamp())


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


class FakeClient:
    def __init__(self, row: dict[str, Any]) -> None:
        self.row = row

    async def get_alert_logs(self, **_kw: Any) -> dict[str, Any]:
        return {"percentage": 100, "data": [self.row]}


def _ok(**fields: Any) -> dict[str, Any]:
    return {"status": "success", **fields}


async def _deep(monkeypatch: pytest.MonkeyPatch, row: dict[str, Any]) -> dict[str, Any]:
    monkeypatch.setattr(event_tools, "get_faz_client", lambda: FakeClient(row))
    # Raised 100 s after the log row it was raised on.
    alert = {"alertid": "alert-001", "name": "Example alert", "timestamp": EPOCH + 100}
    with (
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=[alert])),
        patch(GET_ALERT_DETAILS, autospec=True, return_value=_ok(data={"data": []})),
        patch(GET_ALERT_INCIDENT_STATS, autospec=True, return_value=_ok(data={})),
        patch(GET_INCIDENT, autospec=True, return_value=_ok(data={})),
        patch(GET_INCIDENTS, autospec=True, return_value=_ok(data=[])),
        patch(GET_LINKED, autospec=True, return_value=_ok(data=[])),
        patch(GET_FORTIVIEW_DATA, autospec=True, return_value=_ok(data=[])),
        patch(GET_ENDPOINTS, autospec=True, return_value=_ok(data=[])),
        patch(GET_ENDUSERS, autospec=True, return_value=_ok(data=[])),
        patch(QUERY_LOGS, autospec=True, return_value=_ok(tid=1, logs=[], total=0)),
    ):
        reply = await faz_skill(skill="investigate_deep", params={"alert_id": "alert-001"})
    assert reply["status"] == "success", reply
    return reply["result"]


@pytest.mark.parametrize("zone", ["UTC", "Europe/Zurich", "Asia/Tokyo"])
@pytest.mark.parametrize("itime_t", [EPOCH, str(EPOCH)], ids=["int", "digit string"])
async def test_the_log_is_the_earliest_signal_in_any_server_timezone(
    monkeypatch: pytest.MonkeyPatch, zone: str, itime_t: int | str
) -> None:
    row = {"logid": "l-1", "itime": LOCAL, "itime_t": itime_t, "logdesc": "example event"}
    with server_tz(zone):
        result = await _deep(monkeypatch, row)

    root = result["root_cause"]
    assert [e["source"] for e in root["chain"]] == ["log", "alert"]
    assert root["earliest_signal"]["reference"] == "l-1"
    assert root["earliest_signal"]["timestamp"] == itime_t
    assert "earliest log l-1" in result["headline"]


async def test_a_row_without_itime_t_is_placed_by_itime(monkeypatch: pytest.MonkeyPatch) -> None:
    row = {"logid": "l-1", "itime": EPOCH, "logdesc": "example event"}
    result = await _deep(monkeypatch, row)

    assert result["root_cause"]["earliest_signal"]["timestamp"] == EPOCH
