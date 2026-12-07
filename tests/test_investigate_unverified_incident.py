"""investigate does not summarize an incident whose link is unverified (#204 item 2).

An alert with no incident linkage field is matched to an incident through
the context incidents' attachments. When every attachment lookup fails,
triage keeps its "noisy but honest" fallback: ``related`` lists every
incident of the context window, with a warning (pinned in test_skills.py).
investigate then took the first of them as the alert's incident, summarized
it, and with two or more said "2 incidents linked to alert ...".

Now triage marks such a ``related`` as unverified, and investigate
summarizes none of it: the summary is a gap that says the linkage is
unverified. Attachment lookups that answer are unchanged.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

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

ALERT = {
    "alertid": "alert-002",
    "name": "Login failed",
    "severity": "medium",
    "timestamp": 1704067300,
}
UNVERIFIED = (
    "alert alert-002 has no verified incident: the attachment lookups failed, so "
    "'related' lists the incidents of the context window, not the alert's; none is "
    "summarized"
)


def _ok(**fields: Any) -> dict[str, Any]:
    return {"status": "success", **fields}


def _attachments(answer: dict[str, list[dict[str, Any]]] | None) -> Any:
    """The client the attachment lookups use: failing, or answering per incid."""

    async def _get(path: str, **kwargs: Any) -> dict[str, Any]:
        if answer is None:
            raise RuntimeError("attachments endpoint unavailable")
        return {"data": answer.get(str(kwargs.get("incid")), [])}

    client = MagicMock()
    client.get = AsyncMock(side_effect=_get)
    return patch("fortianalyzer_mcp.server.get_faz_client", return_value=client)


async def _investigate(
    candidates: list[dict[str, Any]], attachments: dict[str, list[dict[str, Any]]] | None
) -> tuple[dict[str, Any], Any]:
    with (
        _attachments(attachments),
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=[ALERT])),
        patch(GET_ALERT_DETAILS, autospec=True, return_value=_ok(data={"data": []})),
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[])),
        patch(GET_INCIDENTS, autospec=True, return_value=_ok(data=candidates)),
        patch(GET_ALERT_INCIDENT_STATS, autospec=True, return_value=_ok(data={})),
        patch(GET_LINKED, autospec=True, return_value=_ok(data=[])),
        patch(GET_FORTIVIEW_DATA, autospec=True, return_value=_ok(data=[])),
        patch(
            GET_INCIDENT,
            autospec=True,
            return_value=_ok(data={"incid": "IN-UNRELATED-1", "name": "Unrelated"}),
        ) as get_incident,
    ):
        reply = await faz_skill(skill="investigate", params={"alert_id": "alert-002"})
    assert reply["status"] == "success", reply
    return reply["result"], get_incident


@pytest.mark.parametrize("count", [1, 2])
async def test_an_unverified_incident_is_not_summarized(count: int) -> None:
    candidates = [{"incid": f"IN-UNRELATED-{i}"} for i in range(1, count + 1)]

    result, get_incident = await _investigate(candidates, attachments=None)

    assert result["summary"] == {"available": False, "reason": UNVERIFIED}
    get_incident.assert_not_called()
    assert not any("incidents linked to alert" in w for w in result["warnings"])
    # The triage fallback itself is unchanged.
    assert [r["incid"] for r in result["triage"]["related"]] == [c["incid"] for c in candidates]


async def test_an_attached_incident_is_still_summarized() -> None:
    candidates = [{"incid": "IN-UNRELATED-1"}, {"incid": "IN-ATTACHED-2"}]
    attached = {
        "IN-ATTACHED-2": [
            {
                "attachtype": "alertevent",
                "attachsrcid": "alert-002",
                "data": '{"alertid": "alert-002"}',
            }
        ]
    }

    result, get_incident = await _investigate(candidates, attachments=attached)

    assert result["summary"]["incident"]["incid"] == "IN-UNRELATED-1"  # the mock's answer
    assert get_incident.call_args.kwargs["incident_id"] == "IN-ATTACHED-2"
