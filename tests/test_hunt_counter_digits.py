"""hunt reads a vulnerability counter only when it is an ASCII number (#204 item 11).

A UEBA record without a ``vuln-stats`` object is read field by field. The
counter check stripped every leading ``-`` and then asked ``isdigit()``, so
``--5`` passed it, and so did a superscript two, which ``isdigit()`` takes
for a digit. ``int()`` reads neither, the handler raised, and the
dispatcher answered ``skill_error``. Such a value is now not a counter, the
way #187 settled the entity id: one leading minus at most, then
``isascii() and isdigit()``.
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


async def _hunt(**target: Any) -> dict[str, Any]:
    estate = [
        {"epid": 11, "epname": "host-a", "risk_score": "0.2", **target},
        {"epid": 12, "epname": "host-b", "risk_score": "0.1"},
    ]
    with (
        patch(GET_ALERTS, autospec=True, return_value={"status": "success", "data": []}),
        patch(GET_ENDPOINTS, autospec=True, return_value={"status": "success", "data": estate}),
        patch(GET_ENDUSERS, autospec=True, return_value={"status": "success", "data": []}),
        patch(
            QUERY_LOGS,
            autospec=True,
            return_value={"status": "success", "tid": 1, "logs": [], "total": 0},
        ),
    ):
        return await faz_skill(
            skill="hunt",
            params={
                "entity": "epid:11",
                "sweep_logtypes": ["traffic"],
                "include_estate_stats": False,
            },
        )


@pytest.mark.parametrize(
    "value",
    ["--5", "²", "-²", "١٢"],
    ids=["two minus signs", "superscript", "minus superscript", "arabic-indic"],
)
async def test_a_value_int_cannot_read_is_not_a_counter(value: str) -> None:
    reply = await _hunt(cnt_cri=value, cnt_hig="3", note=value)

    assert reply["status"] == "success", reply
    assert reply["result"]["behavior"]["vuln_stats"] == {"high": 3}


async def test_digit_strings_and_ints_are_still_read() -> None:
    reply = await _hunt(cnt_cri=" 2 ", cnt_hig=4, cnt_med="-5", cnt_low="0")

    assert reply["status"] == "success", reply
    assert reply["result"]["behavior"]["vuln_stats"] == {"critical": 2, "high": 4}
