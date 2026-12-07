"""A full page of incidents is not read as the whole window (#204 item 4).

The incidents endpoint answers one page and says nothing about the rest.

* The ``incidents`` skill returned the page length as ``incident_count``:
  120 incidents in the window gave ``incident_count: 50`` and no warning.
* ``triage`` checks an alert against one page of 50 context incidents. For
  an alert whose incident lies behind that page it said "not attached to
  any of the 50 incidents in the context window", and ``investigate``
  answered that the alert "is not attached to any incident".

The same class was fixed for ``hunt`` in 2.18.0 (#184), and this uses its
mechanism and words: a flag that the page filled, a lower bound on the
count, and "the first N ... returned for the window" in the text.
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


def _ok(**fields: Any) -> dict[str, Any]:
    return {"status": "success", **fields}


def _window(total: int) -> Any:
    """get_incidents over a window of ``total`` incidents: one page, as the endpoint pages."""

    async def _get_incidents(**kwargs: Any) -> dict[str, Any]:
        page = [{"incid": f"IN{i:08d}"} for i in range(1, total + 1)][: kwargs["limit"]]
        return _ok(count=len(page), data=page)

    return patch(GET_INCIDENTS, autospec=True, side_effect=_get_incidents)


def _attached_to(incid: str) -> Any:
    """The attachment lookups: the alert is attached to ``incid`` only."""

    async def _get(path: str, **kwargs: Any) -> dict[str, Any]:
        if str(kwargs.get("incid")) != incid:
            return {"data": []}
        return {
            "data": [
                {
                    "attachtype": "alertevent",
                    "attachsrcid": "alert-002",
                    "data": '{"alertid": "alert-002"}',
                }
            ]
        }

    client = MagicMock()
    client.get = AsyncMock(side_effect=_get)
    return patch("fortianalyzer_mcp.server.get_faz_client", return_value=client)


class TestIncidentsSkill:
    async def test_a_full_page_is_a_lower_bound(self) -> None:
        with _window(120):
            reply = await faz_skill(skill="incidents", params={"include_alerts": False})

        result = reply["result"]
        assert result["incident_count"] == 50
        assert result["incident_count_is_lower_bound"] is True
        assert result["warnings"] == [
            "incident page filled at limit 50; incident_count counts the first 50 "
            "incidents returned for the window and is a lower bound"
        ]

    async def test_a_page_that_did_not_fill_is_the_count(self) -> None:
        with _window(30):
            reply = await faz_skill(skill="incidents", params={"include_alerts": False})

        result = reply["result"]
        assert result["incident_count"] == 30
        assert result["incident_count_is_lower_bound"] is False
        assert result["warnings"] == []


async def _investigate(total: int, attached: str) -> dict[str, Any]:
    with (
        _window(total),
        _attached_to(attached),
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=[ALERT])),
        patch(GET_ALERT_DETAILS, autospec=True, return_value=_ok(data={"data": []})),
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[])),
        patch(GET_ALERT_INCIDENT_STATS, autospec=True, return_value=_ok(data={})),
        patch(GET_LINKED, autospec=True, return_value=_ok(data=[])),
        patch(GET_FORTIVIEW_DATA, autospec=True, return_value=_ok(data=[])),
        patch(GET_INCIDENT, autospec=True, return_value=_ok(data={"incid": attached})),
    ):
        reply = await faz_skill(skill="investigate", params={"alert_id": "alert-002"})
    assert reply["status"] == "success", reply
    return reply["result"]


class TestTriageAndInvestigate:
    async def test_an_incident_behind_the_page_is_not_called_absent(self) -> None:
        result = await _investigate(total=80, attached="IN00000070")

        assert result["triage"]["related"] == []
        assert (
            "triage: alert alert-002 is not attached to any of the first 50 incidents "
            "returned for the window; the incident page filled and the rest were not "
            "checked"
        ) in result["warnings"]
        assert not any("in the context window" in w for w in result["warnings"])
        assert result["summary"]["reason"] == (
            "alert alert-002 is not attached to any of the first 50 incidents returned "
            "for the window; the incident page filled and the rest were not checked; "
            "nothing to summarize"
        )

    async def test_an_incident_inside_the_page_is_still_found(self) -> None:
        result = await _investigate(total=80, attached="IN00000020")

        assert [r["incid"] for r in result["triage"]["related"]] == ["IN00000020"]
        assert result["summary"]["incident"]["incid"] == "IN00000020"

    @pytest.mark.parametrize("total", [30, 49])
    async def test_a_window_inside_the_page_keeps_its_answer(self, total: int) -> None:
        result = await _investigate(total=total, attached="none")

        assert (
            f"triage: alert alert-002 is not attached to any of the {total} incidents "
            "in the context window"
        ) in result["warnings"]
        assert result["summary"]["reason"] == (
            "alert alert-002 is not attached to any incident; nothing to summarize"
        )


async def test_the_unverified_fallback_on_a_full_page_says_it_is_a_page() -> None:
    async def _fail(path: str, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("attachments endpoint unavailable")

    client = MagicMock()
    client.get = AsyncMock(side_effect=_fail)
    with (
        _window(80),
        patch("fortianalyzer_mcp.server.get_faz_client", return_value=client),
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=[ALERT])),
        patch(GET_ALERT_DETAILS, autospec=True, return_value=_ok(data={"data": []})),
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[])),
        patch(GET_ALERT_INCIDENT_STATS, autospec=True, return_value=_ok(data={})),
    ):
        reply = await faz_skill(skill="triage", params={"alert_id": "alert-002"})

    assert (
        "alert carries no incident linkage field and attachment lookups failed; "
        "'related' lists the first 50 incidents returned for the window instead; "
        "the incident page filled"
    ) in reply["result"]["warnings"]


async def test_investigate_names_the_page_when_the_link_is_unverified() -> None:
    async def _fail(path: str, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("attachments endpoint unavailable")

    client = MagicMock()
    client.get = AsyncMock(side_effect=_fail)
    with (
        _window(80),
        patch("fortianalyzer_mcp.server.get_faz_client", return_value=client),
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=[ALERT])),
        patch(GET_ALERT_DETAILS, autospec=True, return_value=_ok(data={"data": []})),
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[])),
        patch(GET_ALERT_INCIDENT_STATS, autospec=True, return_value=_ok(data={})),
        patch(GET_LINKED, autospec=True, return_value=_ok(data=[])),
        patch(GET_FORTIVIEW_DATA, autospec=True, return_value=_ok(data=[])),
        patch(GET_INCIDENT, autospec=True, return_value=_ok(data={"incid": "IN00000001"})),
    ):
        reply = await faz_skill(skill="investigate", params={"alert_id": "alert-002"})

    assert reply["result"]["summary"]["reason"] == (
        "alert alert-002 has no verified incident: the attachment lookups failed, so "
        "'related' lists the first 50 incidents returned for the window, not the "
        "alert's; none is summarized"
    )
