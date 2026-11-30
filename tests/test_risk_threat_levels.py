"""risk_assessment reads the threat level top-threats rows carry (#204 item 1).

Measured by the maintainer on 7.6.8 and 8.0.2: FortiView ``top-threats`` rows
carry ``threatlevel`` (1 to 4) and ``level_s`` (Low, Medium, High, Critical)
and no ``severity``. The threat dimension read ``severity`` only, so every
row counted as ``unknown`` and the subscore was 0 with no warning. On 7.6.8
the bare ``srcip==<ip>`` filter is rejected; ``srcip==<ip>/32`` works on both
builds with the counts the bare form gives on 8.0.2.

Now the level is read from ``severity`` when a row has it, else ``level_s``,
else ``threatlevel``; a row with none of them is named in a warning; and the
view is asked with the endpoint address as a one-host network. The rows run
through the real ``get_fortiview_data`` on a fake client, so the filter is
pinned where the appliance would receive it.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

import fortianalyzer_mcp.tools.fortiview_tools as fortiview_tools
from fortianalyzer_mcp.skills import handlers
from tests.conftest import import_dispatcher_isolated

(faz_skill,) = import_dispatcher_isolated("faz_skill")

GET_ENDPOINTS = "fortianalyzer_mcp.tools.ueba_tools.get_endpoints"
GET_ENDPOINT_VULNS = "fortianalyzer_mcp.tools.ueba_tools.get_endpoint_vulnerabilities"
QUERY_LOGS = "fortianalyzer_mcp.tools.log_tools.query_logs"


def _row(**level: Any) -> dict[str, Any]:
    """A top-threats row in the shape of the live capture in test_masking_leak.py."""
    return {
        "logtype": "10",
        "logtype_str": "traffic",
        "threat": "Example.Threat",
        "threattype": "ips",
        "threatweight": "1000",
        "threat_block": "1000",
        "threat_pass": "0",
        "incidents": "10",
        "incident_block": "10",
        "incident_pass": "0",
        "fortigate": "FGVM01TM00000001",
        "devvds": "FGVM01TM00000001[root]",
        "cve_list": "",
        "appid": "0",
        "obf_url": "",
        **level,
    }


class FakeFortiView:
    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows
        self.runs: list[dict[str, Any]] = []

    async def get_system_timezone(self) -> None:
        return None

    async def fortiview_run(self, **kwargs: Any) -> dict[str, Any]:
        self.runs.append(kwargs)
        return {"tid": 4242}

    async def fortiview_fetch(self, **kwargs: Any) -> dict[str, Any]:
        return {"percentage": 100, "data": self.rows}


async def _assess(
    monkeypatch: pytest.MonkeyPatch, rows: list[dict[str, Any]], epip: str = "192.0.2.10"
) -> tuple[dict[str, Any], FakeFortiView, Any]:
    faz = FakeFortiView(rows)
    monkeypatch.setattr(fortiview_tools, "get_faz_client", lambda: faz)
    endpoint = {"epid": 1025, "epname": "ws-01", "epip": epip}
    with (
        patch(GET_ENDPOINTS, autospec=True, return_value={"status": "success", "data": [endpoint]}),
        patch(GET_ENDPOINT_VULNS, autospec=True, return_value={"status": "success", "data": []}),
        patch(
            QUERY_LOGS,
            autospec=True,
            return_value={
                "status": "success",
                "logs": [],
                "total": 0,
                "total_is_known": True,
                "has_more": False,
            },
        ) as logs,
    ):
        reply = await faz_skill(skill="risk_assessment", params={"epid": 1025})
    assert reply["status"] == "success", reply
    return reply["result"], faz, logs


async def test_level_s_and_threatlevel_are_scored(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [_row(threatlevel="4", level_s="Critical"), _row(threatlevel="3", level_s="High")]

    result, _, _ = await _assess(monkeypatch, rows)

    assert result["threat"]["raw_counts"] == {"critical": 1, "high": 1}
    assert result["threat"]["subscore"] == 35


@pytest.mark.parametrize(
    ("threatlevel", "label"),
    [("3", "high"), (3, "high"), ("4", "critical"), ("2", "medium"), ("1", "low")],
)
async def test_threatlevel_alone_is_mapped(
    monkeypatch: pytest.MonkeyPatch, threatlevel: Any, label: str
) -> None:
    result, _, _ = await _assess(monkeypatch, [_row(threatlevel=threatlevel)])

    assert result["threat"]["raw_counts"] == {label: 1}


async def test_severity_is_still_read(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _, _ = await _assess(monkeypatch, [_row(severity="Critical", level_s="Low")])

    assert result["threat"]["raw_counts"] == {"critical": 1}
    assert result["threat"]["subscore"] == 25


async def test_a_row_without_a_level_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _, _ = await _assess(monkeypatch, [_row(), _row(level_s="High")])

    assert result["threat"]["raw_counts"] == {"unknown": 1, "high": 1}
    assert (
        "threat dimension: 1 of 2 top-threats rows carry no threat level (severity, "
        "level_s or threatlevel); they count as 'unknown' and add nothing to the score"
    ) in result["warnings"]


async def test_the_view_is_asked_with_a_one_host_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, faz, logs = await _assess(monkeypatch, [_row(level_s="High")])

    (run,) = faz.runs
    assert run["filter"] == "srcip==192.0.2.10/32"
    # The auth-failure search is a logview search and keeps the bare address.
    assert logs.call_args.kwargs["filter"] == (
        f"{handlers._FAILED_LOGIN_CLAUSE} and srcip==192.0.2.10"
    )


async def test_an_ipv6_endpoint_is_asked_as_128(monkeypatch: pytest.MonkeyPatch) -> None:
    _, faz, _ = await _assess(monkeypatch, [_row(level_s="High")], epip="2001:db8::10")

    (run,) = faz.runs
    assert run["filter"] == "srcip==2001:db8::10/128"


async def test_an_address_with_a_scope_id_is_not_written_as_a_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``%eth0`` is not part of the address, so no ``/128`` clause is written.
    The view is asked with the value as the auth-failure search writes it."""
    _, faz, _ = await _assess(monkeypatch, [_row(level_s="High")], epip="fe80::1%eth0")

    (run,) = faz.runs
    assert run["filter"] == 'srcip=="fe80::1%eth0"'
