"""hunt does not call an entity normal when its alerts could not be read (#204 item 6).

The behaviour verdict fires on any of its flags. When the alert read failed,
one basis line said "behavioural detections unavailable; that flag not
applied", but ``behavior.anomalous`` was ``false`` and the headline said
"behavior: normal (... 0 detections)". With no percentile either (an
unscored endpoint, an end-user), that ``false`` rested on nothing that was
read.

Now, when no flag fired and the detections could not be read, ``anomalous``
is ``null`` and the headline says "undetermined" and "detections
unavailable". A flag that fired still makes the verdict anomalous, and a
read that answered is unchanged.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from tests.conftest import import_dispatcher_isolated

(faz_skill,) = import_dispatcher_isolated("faz_skill")

GET_ALERTS = "fortianalyzer_mcp.tools.event_tools.get_alerts"
GET_ENDPOINTS = "fortianalyzer_mcp.tools.ueba_tools.get_endpoints"
GET_ENDUSERS = "fortianalyzer_mcp.tools.ueba_tools.get_endusers"
QUERY_LOGS = "fortianalyzer_mcp.tools.log_tools.query_logs"

ALERTS_FAIL = {"status": "error", "message": "eventmgmt unavailable"}
ALERTS_EMPTY = {"status": "success", "data": []}


def _estate(**target: Any) -> list[dict[str, Any]]:
    """Ten scored endpoints; epid 5 sits at the 50th percentile unless overridden."""
    estate = [
        {"epid": n, "epname": f"host-{n}", "epip": f"192.0.2.{n}", "risk_score": n / 100}
        for n in range(1, 11)
    ]
    estate[4] = {**estate[4], **target}
    return estate


async def _hunt(entity: str, alerts: dict[str, Any], **records: Any) -> dict[str, Any]:
    with (
        patch(GET_ALERTS, autospec=True, return_value=alerts),
        patch(
            GET_ENDPOINTS,
            autospec=True,
            return_value={"status": "success", "data": records.get("endpoints", [])},
        ),
        patch(
            GET_ENDUSERS,
            autospec=True,
            return_value={"status": "success", "data": records.get("endusers", [])},
        ),
        patch(
            QUERY_LOGS,
            autospec=True,
            return_value={"status": "success", "tid": 1, "logs": [], "total": 0},
        ),
    ):
        reply = await faz_skill(
            skill="hunt",
            params={"entity": entity, "sweep_logtypes": ["traffic"], "include_estate_stats": False},
        )
    assert reply["status"] == "success", reply
    return reply["result"]


@pytest.mark.parametrize(
    ("estate", "headline"),
    [
        (
            _estate(),
            "entity epid:5; sweep: 0 matches across 1 searches; "
            "behavior: undetermined (50.0th pct, detections unavailable)",
        ),
        (
            [{"epid": 5, "epname": "host-5", "epip": "192.0.2.5"}],
            "entity epid:5; sweep: 0 matches across 1 searches; "
            "behavior: undetermined (no percentile, detections unavailable)",
        ),
    ],
    ids=["mid-pack endpoint", "unscored endpoint"],
)
async def test_an_endpoint_without_detections_read_is_undetermined(
    estate: list[dict[str, Any]], headline: str
) -> None:
    result = await _hunt("epid:5", ALERTS_FAIL, endpoints=estate)

    assert result["behavior"]["anomalous"] is None
    assert result["headline"] == headline


async def test_an_enduser_without_detections_read_is_undetermined() -> None:
    result = await _hunt("euid:42", ALERTS_FAIL, endusers=[{"euid": 42, "euname": "alice"}])

    assert result["behavior"]["anomalous"] is None
    assert result["headline"].endswith(
        "behavior: undetermined (no percentile, detections unavailable)"
    )


async def test_a_flag_that_fired_still_makes_it_anomalous() -> None:
    estate = _estate(**{"vuln-stats": {"cnt_cri": 1}})

    result = await _hunt("epid:5", ALERTS_FAIL, endpoints=estate)

    assert result["behavior"]["anomalous"] is True
    assert result["headline"].endswith("behavior: ANOMALOUS (50.0th pct, detections unavailable)")


async def test_a_read_that_answered_is_unchanged() -> None:
    result = await _hunt("epid:5", ALERTS_EMPTY, endpoints=_estate())

    assert result["behavior"]["anomalous"] is False
    assert result["headline"].endswith("behavior: normal (50.0th pct, 0 detections)")
