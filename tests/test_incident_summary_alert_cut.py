"""incident_summary says how many linked alerts it left out (#204 item 5).

With more linked alerts than ``max_alerts`` the summary keeps the first
``max_alerts`` (that cut is pinned in test_skills.py) and drops the rest.
The warning read "37 linked alerts found; only the first 10 include evidence
logs", as if all 37 were listed, and ``counts.alerts`` was 10. Now the
warning says the rest are left out, and ``counts.alerts_found`` holds how
many were found; ``counts.alerts`` stays the number listed.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from tests.conftest import import_dispatcher_isolated

(faz_skill,) = import_dispatcher_isolated("faz_skill")

GET_INCIDENT = "fortianalyzer_mcp.tools.incident_tools.get_incident"
GET_ALERTS = "fortianalyzer_mcp.tools.event_tools.get_alerts"
GET_ALERT_LOGS = "fortianalyzer_mcp.tools.event_tools.get_alert_logs"

INCIDENT = {"incid": "inc-001", "name": "Malware Detection", "timestamp": 1704067200}


def _ok(**fields: Any) -> dict[str, Any]:
    return {"status": "success", **fields}


async def _summary(linked: int, max_alerts: int) -> dict[str, Any]:
    alerts = [
        {"alertid": f"alert-{i}", "incids": ["inc-001"], "timestamp": 1704067000 + i}
        for i in range(linked)
    ]
    with (
        # No client for the attachment lookups: the linkage-key fallback runs.
        patch("fortianalyzer_mcp.server.get_faz_client", return_value=None),
        patch(GET_INCIDENT, autospec=True, return_value=_ok(data=INCIDENT)),
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=alerts)),
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[{"logid": "l-1"}])),
    ):
        reply = await faz_skill(
            skill="incident_summary",
            params={
                "incident_id": "inc-001",
                "max_alerts": max_alerts,
                "include_top_threats": False,
            },
        )
    assert reply["status"] == "success", reply
    return reply["result"]


async def test_the_cut_is_named_and_counted() -> None:
    result = await _summary(linked=37, max_alerts=10)

    assert len(result["alerts"]) == 10
    assert result["counts"] == {"alerts": 10, "alerts_found": 37, "evidence_logs": 10}
    assert (
        "37 linked alerts found; only the first 10 are listed, with their evidence "
        "logs; the other 27 are left out of this result (max_alerts=10)"
    ) in result["warnings"]


async def test_no_cut_counts_every_alert() -> None:
    result = await _summary(linked=3, max_alerts=10)

    assert result["counts"] == {"alerts": 3, "alerts_found": 3, "evidence_logs": 3}
    assert not any("left out" in w for w in result["warnings"])


# alerts_found is a lower bound when the page it was read from filled. The
# linkage-key fallback reads one page of 500 alerts, the attachment route one
# page of 200 attachments, and neither endpoint says what lies behind it.

SCAN_FILLED = (
    "alert page filled at limit 500; alerts_found counts the linked alerts among the "
    "first 500 alerts returned for the window and is a lower bound"
)
ATTACHMENTS_FILLED = (
    "incident inc-001: attachment page filled at limit 200; correlated alerts may be incomplete"
)


async def _summary_from_scan(scanned: int, linked: int) -> dict[str, Any]:
    """The fallback route: ``scanned`` alerts read, the first ``linked`` of them linked."""
    alerts = [
        {"alertid": f"alert-{i}", "timestamp": 1704067000 + i}
        | ({"incids": ["inc-001"]} if i < linked else {})
        for i in range(scanned)
    ]
    with (
        patch("fortianalyzer_mcp.server.get_faz_client", return_value=None),
        patch(GET_INCIDENT, autospec=True, return_value=_ok(data=INCIDENT)),
        patch(GET_ALERTS, autospec=True, return_value=_ok(data=alerts)),
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[])),
    ):
        reply = await faz_skill(
            skill="incident_summary",
            params={"incident_id": "inc-001", "include_top_threats": False},
        )
    assert reply["status"] == "success", reply
    return reply["result"]


async def _summary_from_attachments(attached: int, other: int = 0) -> dict[str, Any]:
    """The attachment route: the client's GET answers ``attached`` alertevent rows
    and ``other`` rows that are not alert events."""
    records = [
        {
            "attachtype": "alertevent",
            "attachsrcid": f"alert-{i}",
            "data": json.dumps({"alertid": f"alert-{i}", "timestamp": 1704067000 + i}),
        }
        for i in range(attached)
    ] + [{"attachtype": "note", "attachsrcid": f"note-{i}", "data": "{}"} for i in range(other)]
    client = MagicMock()
    client.get = AsyncMock(return_value={"data": records})
    with (
        patch("fortianalyzer_mcp.server.get_faz_client", return_value=client),
        patch(GET_INCIDENT, autospec=True, return_value=_ok(data=INCIDENT)),
        patch(GET_ALERTS, autospec=True) as get_alerts,
        patch(GET_ALERT_LOGS, autospec=True, return_value=_ok(data=[])),
    ):
        reply = await faz_skill(
            skill="incident_summary",
            params={"incident_id": "inc-001", "include_top_threats": False},
        )
    get_alerts.assert_not_called()
    assert reply["status"] == "success", reply
    return reply["result"]


async def test_a_full_alert_page_makes_alerts_found_a_lower_bound() -> None:
    result = await _summary_from_scan(scanned=500, linked=2)

    assert result["counts"]["alerts_found"] == 2
    assert result["alerts_found_is_lower_bound"] is True
    assert SCAN_FILLED in result["warnings"]


async def test_a_full_attachment_page_makes_alerts_found_a_lower_bound() -> None:
    result = await _summary_from_attachments(attached=200)

    assert result["counts"]["alerts_found"] == 200
    assert result["alerts_found_is_lower_bound"] is True
    assert ATTACHMENTS_FILLED in result["warnings"]


async def test_a_full_attachment_page_is_counted_in_rows_read() -> None:
    """The page fills at 200 rows read, alert events or not. 199 alerts on a full
    page are still a lower bound."""
    result = await _summary_from_attachments(attached=199, other=1)

    assert result["counts"]["alerts_found"] == 199
    assert result["alerts_found_is_lower_bound"] is True
    assert ATTACHMENTS_FILLED in result["warnings"]


async def test_an_alert_page_that_did_not_fill_is_not_a_lower_bound() -> None:
    result = await _summary_from_scan(scanned=499, linked=2)

    assert result["counts"]["alerts_found"] == 2
    assert result["alerts_found_is_lower_bound"] is False
    assert SCAN_FILLED not in result["warnings"]


async def test_an_attachment_page_that_did_not_fill_is_not_a_lower_bound() -> None:
    result = await _summary_from_attachments(attached=199)

    assert result["counts"]["alerts_found"] == 199
    assert result["alerts_found_is_lower_bound"] is False
    assert ATTACHMENTS_FILLED not in result["warnings"]
