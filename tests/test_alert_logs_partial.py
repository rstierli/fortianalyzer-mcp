"""get_alert_logs warns when alertlogs answers below 100 percent (#204 item 7).

The alertlogs envelope carries ``percentage``. A reply at 40 was passed
through as ``status: success`` with no warning, and ``triage`` presented the
rows as the alert's triggering logs. Whether alertlogs ever answers below
100 was not measured, so this is a warning only: the rows are returned as
before. A missing ``percentage`` reads as complete, as in fetch_fortiview.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

import fortianalyzer_mcp.tools.event_tools as event_tools
from tests.conftest import import_dispatcher_isolated

(faz_skill,) = import_dispatcher_isolated("faz_skill")

GET_ALERTS = "fortianalyzer_mcp.tools.event_tools.get_alerts"
GET_ALERT_DETAILS = "fortianalyzer_mcp.tools.event_tools.get_alert_details"
GET_ALERT_INCIDENT_STATS = "fortianalyzer_mcp.tools.event_tools.get_alert_incident_stats"
GET_INCIDENTS = "fortianalyzer_mcp.tools.incident_tools.get_incidents"

ROWS = [{"logid": f"l-{i}", "itime": 1704067100 + i} for i in range(3)]
PARTIAL = "alertlogs answered at 40 percent; the rows returned may not be all of the alert's logs"


class FakeClient:
    def __init__(self, envelope: dict[str, Any]) -> None:
        self.envelope = envelope

    async def get_alert_logs(
        self,
        adom: str,
        alert_ids: list[str],
        limit: int = 1000,
        offset: int = 0,
        time_order: str = "desc",
    ) -> dict[str, Any]:
        return self.envelope


@pytest.mark.parametrize("percentage", [40, "40"])
async def test_a_partial_reply_warns_and_keeps_its_rows(
    monkeypatch: pytest.MonkeyPatch, percentage: Any
) -> None:
    client = FakeClient({"percentage": percentage, "data": ROWS})
    monkeypatch.setattr(event_tools, "get_faz_client", lambda: client)

    result = await event_tools.get_alert_logs(alert_ids=["alert-001"], adom="root", fields=["*"])

    assert result["status"] == "success"
    assert result["data"]["data"] == ROWS
    assert result["warnings"] == [PARTIAL]


async def test_a_reply_at_99_percent_warns(monkeypatch: pytest.MonkeyPatch) -> None:
    client = FakeClient({"percentage": 99, "data": ROWS})
    monkeypatch.setattr(event_tools, "get_faz_client", lambda: client)

    result = await event_tools.get_alert_logs(alert_ids=["alert-001"], adom="root", fields=["*"])

    assert result["warnings"] == [
        "alertlogs answered at 99 percent; the rows returned may not be all of the alert's logs"
    ]


@pytest.mark.parametrize(
    "envelope",
    [{"percentage": 100, "data": ROWS}, {"data": ROWS}],
    ids=["100 percent", "no percentage"],
)
async def test_a_complete_reply_does_not_warn(
    monkeypatch: pytest.MonkeyPatch, envelope: dict[str, Any]
) -> None:
    monkeypatch.setattr(event_tools, "get_faz_client", lambda: FakeClient(envelope))

    result = await event_tools.get_alert_logs(alert_ids=["alert-001"], adom="root", fields=["*"])

    assert result["warnings"] == []


async def test_triage_names_partial_triggering_logs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        event_tools, "get_faz_client", lambda: FakeClient({"percentage": 40, "data": ROWS})
    )
    alert = {"alertid": "alert-001", "severity": "high", "incids": [], "timestamp": 1704067300}
    ok: dict[str, Any] = {"status": "success", "data": []}
    with (
        patch(GET_ALERTS, autospec=True, return_value={"status": "success", "data": [alert]}),
        patch(GET_ALERT_DETAILS, autospec=True, return_value={"status": "success", "data": {}}),
        patch(
            GET_ALERT_INCIDENT_STATS, autospec=True, return_value={"status": "success", "data": {}}
        ),
        patch(GET_INCIDENTS, autospec=True, return_value=ok),
    ):
        reply = await faz_skill(skill="triage", params={"alert_id": "alert-001"})

    result = reply["result"]
    assert len(result["triggering_logs"]) == 3
    assert f"triggering logs: {PARTIAL}" in result["warnings"]
