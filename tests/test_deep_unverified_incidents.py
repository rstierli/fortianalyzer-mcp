"""investigate_deep keeps unverified incidents off the root-cause chain (#204 item 3).

Same cause as item 2: when every attachment lookup fails, triage lists all
incidents of the context window under ``related``. investigate_deep put them
on the root-cause chain, the oldest became ``earliest_signal`` and the
headline named it ("earliest incident ..."), with no caveat. Now those
incidents stay off the chain and a warning says why. When the lookups
answer, the chain is unchanged.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from tests.conftest import import_dispatcher_isolated

(faz_skill,) = import_dispatcher_isolated("faz_skill")

GET_INCIDENT = "fortianalyzer_mcp.tools.incident_tools.get_incident"
GET_INCIDENTS = "fortianalyzer_mcp.tools.incident_tools.get_incidents"
GET_ALERTS = "fortianalyzer_mcp.tools.event_tools.get_alerts"
GET_ALERT_DETAILS = "fortianalyzer_mcp.tools.event_tools.get_alert_details"
GET_ALERT_LOGS = "fortianalyzer_mcp.tools.event_tools.get_alert_logs"
GET_ALERT_INCIDENT_STATS = "fortianalyzer_mcp.tools.event_tools.get_alert_incident_stats"
GET_FORTIVIEW_DATA = "fortianalyzer_mcp.tools.fortiview_tools.get_fortiview_data"
GET_LINKED = "fortianalyzer_mcp.tools.soar_tools.get_linked_indicators"
QUERY_LOGS = "fortianalyzer_mcp.tools.log_tools.query_logs"

ALERT = {
    "alertid": "alert-002",
    "name": "Login failed",
    "severity": "medium",
    "timestamp": 1704067300,
}
LOG = {"logid": "l-1", "itime": 1704067100, "logdesc": "Admin login failed"}
# Older than the alert and its log, so on the chain they would come first.
CANDIDATES = [
    {"incid": "IN00000101", "name": "Unrelated A", "createtime": 1704050000},
    {"incid": "IN00000102", "name": "Unrelated B", "createtime": 1704060000},
]
LEFT_OFF = (
    "root cause: the 2 context incidents are left off the chain, because their link "
    "to alert alert-002 is unverified (the attachment lookups failed)"
)


def _ok(**fields: Any) -> dict[str, Any]:
    return {"status": "success", **fields}


def _attachments(answer: dict[str, list[dict[str, Any]]] | None) -> Any:
    async def _get(path: str, **kwargs: Any) -> dict[str, Any]:
        if answer is None:
            raise RuntimeError("attachments endpoint unavailable")
        return {"data": answer.get(str(kwargs.get("incid")), [])}

    client = MagicMock()
    client.get = AsyncMock(side_effect=_get)
    return patch("fortianalyzer_mcp.server.get_faz_client", return_value=client)


async def _deep(attachments: dict[str, list[dict[str, Any]]] | None) -> dict[str, Any]:
    with (
        _attachments(attachments),
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=[ALERT])),
        patch(GET_ALERT_DETAILS, autospec=True, return_value=_ok(data={"data": []})),
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[LOG])),
        patch(GET_INCIDENTS, autospec=True, return_value=_ok(data=CANDIDATES)),
        patch(GET_ALERT_INCIDENT_STATS, autospec=True, return_value=_ok(data={})),
        patch(GET_LINKED, autospec=True, return_value=_ok(data=[])),
        patch(GET_FORTIVIEW_DATA, autospec=True, return_value=_ok(data=[])),
        patch(GET_INCIDENT, autospec=True, return_value=_ok(data=CANDIDATES[0])),
        patch(QUERY_LOGS, autospec=True, return_value=_ok(tid=1, logs=[], total=0)),
    ):
        reply = await faz_skill(skill="investigate_deep", params={"alert_id": "alert-002"})
    assert reply["status"] == "success", reply
    return reply["result"]


async def test_unverified_incidents_stay_off_the_chain() -> None:
    result = await _deep(attachments=None)

    root = result["root_cause"]
    assert [e["source"] for e in root["chain"]] == ["log", "alert"]
    assert root["earliest_signal"]["reference"] == "l-1"
    assert "earliest log l-1" in result["headline"]
    assert LEFT_OFF in result["warnings"]


async def test_attachment_answers_keep_the_chain_as_it_was() -> None:
    result = await _deep(attachments={})

    root = result["root_cause"]
    assert [e["source"] for e in root["chain"]] == ["log", "alert"]
    assert not any("left off the chain" in w for w in result["warnings"])
