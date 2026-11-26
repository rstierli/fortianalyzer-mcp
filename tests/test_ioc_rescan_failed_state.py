"""run_and_wait_ioc_rescan reads a failed state before the percentage (#204 item 8).

The poll checked ``percentage >= 100`` before the failed states, so
``{"state": "failed", "percentage": 100}`` returned ``status: success``. A
state spelled ``Failed`` was not recognised and was polled until the
timeout. The failed states are now tested first and compared in lower case.
What the appliance sends for a failed rescan was not measured: the
maintainer found no failed rescan on 7.6.8 or 8.0.2.
"""

from __future__ import annotations

from typing import Any

import pytest

import fortianalyzer_mcp.tools.ioc_tools as ioc_tools

CUSTOM_RANGE = "2024-01-01 00:00:00|2024-01-02 00:00:00"


class FakeClient:
    def __init__(self, status: dict[str, Any]) -> None:
        self.status = status
        self.polls = 0

    async def ioc_rescan_run(
        self, adom: str, device: list[dict[str, str]], time_range: dict[str, str]
    ) -> dict[str, Any]:
        return {"tid": 4711}

    async def ioc_rescan_status(self, adom: str, tid: int) -> dict[str, Any]:
        self.polls += 1
        return self.status


async def _wait(monkeypatch: pytest.MonkeyPatch, status: dict[str, Any]) -> tuple[dict, int]:
    async def no_sleep(_seconds: float) -> None:
        return None

    client = FakeClient(status)
    monkeypatch.setattr(ioc_tools, "get_faz_client", lambda: client)
    monkeypatch.setattr(ioc_tools.asyncio, "sleep", no_sleep)
    result = await ioc_tools.run_and_wait_ioc_rescan(
        adom="root", time_range=CUSTOM_RANGE, timeout=1
    )
    return result, client.polls


@pytest.mark.parametrize(
    ("status", "state"),
    [
        ({"state": "failed", "percentage": 100}, "failed"),
        ({"state": "error", "percentage": 100}, "error"),
        ({"status": "failed", "percent": 100}, "failed"),
        ({"state": "Failed", "percentage": 100}, "Failed"),
        ({"state": "Failed", "percentage": 40}, "Failed"),
        ({"state": "ERROR"}, "ERROR"),
    ],
)
async def test_a_failed_state_is_an_error_on_the_first_poll(
    monkeypatch: pytest.MonkeyPatch, status: dict[str, Any], state: str
) -> None:
    result, polls = await _wait(monkeypatch, status)

    assert result["status"] == "error"
    assert result["tid"] == 4711
    assert result["message"] == f"IOC rescan failed with state: {state}"
    assert polls == 1


@pytest.mark.parametrize(
    "status",
    [
        {"state": "done", "percentage": 100},
        {"state": "Done"},
        {"state": None, "percentage": 100},
        {"percentage": 100},
    ],
)
async def test_a_finished_rescan_is_still_a_success(
    monkeypatch: pytest.MonkeyPatch, status: dict[str, Any]
) -> None:
    result, polls = await _wait(monkeypatch, status)

    assert result["status"] == "success"
    assert polls == 1
