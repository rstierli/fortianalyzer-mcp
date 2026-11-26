"""incident_summary says how many linked alerts it left out (#204 item 5).

With more linked alerts than ``max_alerts`` the summary keeps the first
``max_alerts`` (that cut is pinned in test_skills.py) and drops the rest.
The warning read "37 linked alerts found; only the first 10 include evidence
logs", as if all 37 were listed, and ``counts.alerts`` was 10. Now the
warning says the rest are left out, and ``counts.alerts_found`` holds how
many were found; ``counts.alerts`` stays the number listed.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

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
