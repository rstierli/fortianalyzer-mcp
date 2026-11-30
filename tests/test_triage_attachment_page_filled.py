"""A full attachment page is not read as the incident's whole membership (#204).

For an alert with no incident linkage field, ``triage`` checks each context
incident's attachments for the alert, one page of 200 per incident. With
the alert as attachment 201 of its incident, ``triage`` said "not attached
to any of the 1 incidents in the context window" and ``investigate``
answered that the alert "is not attached to any incident". Nothing said the
page had filled.

Now an incident whose page filled without the alert on it has unknown
membership. It is not listed under ``related``, which holds the incidents
the alert was found on. ``triage`` sets ``attachments_truncated`` and says
so in the words of the incident-page fix ("the first N ... the rest were not
checked"), and ``investigate`` does not call the alert unattached.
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

ALERT = {
    "alertid": "alert-002",
    "name": "Login failed",
    "severity": "medium",
    "timestamp": 1704067300,
}

UNKNOWN_1_OF_1 = (
    "alert alert-002 is not among the first 200 attachments of 1 of the 1 context "
    "incidents; their attachment pages filled and the rest were not checked, so "
    "membership for those is unknown"
)
GAP = (
    "alert alert-002 is not among the first 200 attachments of the context incidents "
    "whose attachment page filled, and the rest were not checked; nothing to summarize"
)


def _ok(**fields: Any) -> dict[str, Any]:
    return {"status": "success", **fields}


def _row(alertid: str) -> dict[str, Any]:
    return {
        "attachtype": "alertevent",
        "attachsrcid": alertid,
        "data": f'{{"alertid": "{alertid}"}}',
    }


def _attachments(ahead: dict[str, int]) -> Any:
    """Attachment lookups. ``ahead`` maps an incident id to the number of other
    alerts attached before alert-002; a negative number means alert-002 is not
    attached but the incident holds that many other alerts. Pages honour limit."""

    async def _get(path: str, **kwargs: Any) -> dict[str, Any]:
        before = ahead.get(str(kwargs.get("incid")), 0)
        rows = [_row(f"other-{i}") for i in range(abs(before))]
        if before >= 0 and str(kwargs.get("incid")) in ahead:
            rows.append(_row("alert-002"))
        return {"data": rows[: kwargs["limit"]]}

    client = MagicMock()
    client.get = AsyncMock(side_effect=_get)
    return patch("fortianalyzer_mcp.server.get_faz_client", return_value=client)


def _window(total: int) -> Any:
    async def _get_incidents(**kwargs: Any) -> dict[str, Any]:
        page = [{"incid": f"IN{i:08d}"} for i in range(1, total + 1)][: kwargs["limit"]]
        return _ok(count=len(page), data=page)

    return patch(GET_INCIDENTS, autospec=True, side_effect=_get_incidents)


async def _run(skill: str, ahead: dict[str, int], total: int = 1) -> dict[str, Any]:
    with (
        _window(total),
        _attachments(ahead),
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=[ALERT])),
        patch(GET_ALERT_DETAILS, autospec=True, return_value=_ok(data={"data": []})),
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[])),
        patch(GET_ALERT_INCIDENT_STATS, autospec=True, return_value=_ok(data={})),
        patch(GET_LINKED, autospec=True, return_value=_ok(data=[])),
        patch(GET_FORTIVIEW_DATA, autospec=True, return_value=_ok(data=[])),
        patch(GET_INCIDENT, autospec=True, return_value=_ok(data={"incid": "IN00000001"})),
    ):
        reply = await faz_skill(skill=skill, params={"alert_id": "alert-002"})
    assert reply["status"] == "success", reply
    return reply["result"]


async def test_triage_says_the_membership_behind_a_full_page_is_unknown() -> None:
    result = await _run("triage", {"IN00000001": 200})

    assert result["related"] == []
    assert result["attachments_truncated"] is True
    assert UNKNOWN_1_OF_1 in result["warnings"]
    assert not any("is not attached to any" in w for w in result["warnings"])


async def test_investigate_does_not_call_the_alert_unattached() -> None:
    result = await _run("investigate", {"IN00000001": 200})

    assert result["triage"]["related"] == []
    assert f"triage: {UNKNOWN_1_OF_1}" in result["warnings"]
    assert not any("is not attached to any" in w for w in result["warnings"])
    assert result["summary"]["reason"] == GAP


async def test_an_alert_inside_the_page_is_still_found() -> None:
    result = await _run("investigate", {"IN00000001": 150})

    assert [r["incid"] for r in result["triage"]["related"]] == ["IN00000001"]
    assert result["triage"]["attachments_truncated"] is False
    assert result["summary"]["incident"] == {"incid": "IN00000001"}


async def test_related_holds_the_incidents_the_alert_was_found_on() -> None:
    """IN00000002's page filled without the alert: unknown, so not listed, and named."""
    result = await _run("investigate", {"IN00000001": 0, "IN00000002": -200}, total=2)

    assert [r["incid"] for r in result["triage"]["related"]] == ["IN00000001"]
    assert result["triage"]["attachments_truncated"] is True
    assert (
        "triage: alert alert-002 is not among the first 200 attachments of 1 of the 2 "
        "context incidents; their attachment pages filled and the rest were not checked, "
        "so membership for those is unknown"
    ) in result["warnings"]
    assert result["summary"]["incident"] == {"incid": "IN00000001"}


async def test_a_full_incident_page_and_a_full_attachment_page_are_both_named() -> None:
    result = await _run("investigate", {"IN00000001": 200}, total=80)

    assert result["triage"]["related"] == []
    assert result["triage"]["incidents_truncated"] is True
    assert result["triage"]["attachments_truncated"] is True
    assert (
        "triage: alert alert-002 is not among the first 200 attachments of 1 of the 50 "
        "context incidents; their attachment pages filled and the rest were not checked, "
        "so membership for those is unknown"
    ) in result["warnings"]
    assert (
        "triage: the incident page filled at limit 50 and the incidents behind it were not checked"
    ) in result["warnings"]
    assert not any("is not attached to any" in w for w in result["warnings"])
    assert result["summary"]["reason"] == (
        "alert alert-002 is not among the first 200 attachments of the context incidents "
        "whose attachment page filled, and the rest were not checked; the incident page "
        "filled too, and the incidents behind it were not checked; nothing to summarize"
    )
