"""wait_for_task never sleeps past its timeout (#204 item 9).

``poll_interval`` is clamped at the low end only (that clamp is pinned in
test_validation_consistency.py). With ``timeout=10, poll_interval=86400`` the
tool polled once, slept a day and answered "timed out" without polling
again, also for a task that had finished meanwhile. Now it never sleeps
longer than the time left, and polls once more at the deadline.

The loop clock is faked, so the times below are what the tool asked for.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

import fortianalyzer_mcp.tools.system_tools as system_tools


class FakeClient:
    def __init__(self, done_on_poll: int | None) -> None:
        self.done_on_poll = done_on_poll
        self.polls = 0

    async def get_task(self, task_id: int) -> dict[str, Any]:
        self.polls += 1
        done = self.done_on_poll is not None and self.polls >= self.done_on_poll
        return {"id": task_id, "state": "done" if done else "running"}


async def _wait(
    monkeypatch: pytest.MonkeyPatch,
    timeout: int,
    poll_interval: int,
    done_on_poll: int | None,
    woken: float = 1.0,
) -> tuple[dict[str, Any], FakeClient, list[float], float]:
    """``woken`` is the share of each sleep that passes on the clock."""
    clock = [0.0]
    sleeps: list[float] = []
    real_sleep = asyncio.sleep

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock[0] += seconds * woken
        await real_sleep(0)

    client = FakeClient(done_on_poll)
    monkeypatch.setattr(system_tools, "get_faz_client", lambda: client)
    monkeypatch.setattr("asyncio.sleep", fake_sleep)
    monkeypatch.setattr(asyncio.get_running_loop(), "time", lambda: clock[0])

    result = await system_tools.wait_for_task(7, timeout=timeout, poll_interval=poll_interval)
    return result, client, sleeps, clock[0]


async def test_a_long_interval_is_cut_at_the_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    result, client, sleeps, ended = await _wait(monkeypatch, 10, 86400, None)

    assert result == {
        "status": "error",
        "completed": False,
        "message": "Task 7 timed out after 10 seconds",
    }
    assert sleeps == [10]
    assert client.polls == 2
    assert ended == 10


async def test_a_task_done_by_the_deadline_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    result, client, sleeps, ended = await _wait(monkeypatch, 10, 86400, done_on_poll=2)

    assert result["status"] == "success"
    assert result["completed"] is True
    assert client.polls == 2
    assert ended == 10


async def test_the_defaults_answer_at_the_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    result, client, sleeps, ended = await _wait(monkeypatch, 300, 5, None)

    assert result["completed"] is False
    assert sleeps == [5] * 60
    assert client.polls == 61
    assert ended == 300


async def test_the_last_sleep_is_the_time_left(monkeypatch: pytest.MonkeyPatch) -> None:
    result, client, sleeps, ended = await _wait(monkeypatch, 10, 3, None)

    assert result["completed"] is False
    assert sleeps == [3, 3, 3, 1]
    assert client.polls == 5
    assert ended == 10


async def test_a_sleep_that_ends_early_still_gives_one_last_poll(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """asyncio may run a timer up to its clock resolution early.

    The last poll is the one after the sleep to the deadline, whatever the
    clock reads then; a remainder left by an early wake-up is not slept off.
    """
    result, client, sleeps, _ = await _wait(monkeypatch, 10, 86400, None, woken=0.9999)

    assert result["completed"] is False
    assert sleeps == [10]
    assert client.polls == 2
