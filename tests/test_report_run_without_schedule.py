"""run_report and run_and_wait_report never create a report schedule (#181).

Both tools are annotated READ_ONLY. They used to call
client.create_report_schedule, a ``set`` on
/report/adom/<adom>/config/schedule/<layout-id>, whenever the layout had no
schedule. That is a stored configuration write. They now only look the
schedule up: a layout that has one runs exactly as before, and a layout that
has none runs through the nested ``schedule-param`` object of the run request.

The expected requests come from the maintainer's measurement on 7.6.7 recorded
in issue #181, not from the code under test:

* ``schedule-param`` with layout-id, device "all", filter-logic "all" and
  time-period ran to ``generated`` on a layout without a schedule, and no
  schedule was created.
* ``schedule-param`` rejects ``last-1-hours``. It wants the time-period enum of
  the reference, so an hour window is ``last-n-hours`` plus ``period-last-n``.
* ``last-7-days`` and ``last-30-days`` are enum members as they are;
  ``last-n-days`` and ``last-n-weeks`` need ``period-last-n`` too.

Every test calls the registered tool function against a real
FortiAnalyzerClient whose pyfmg session is replaced by a recorder, so the
assertions are about the JSON-RPC requests that would reach the appliance.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any
from unittest.mock import MagicMock

import pytest

import fortianalyzer_mcp.tools.report_tools as report_tools
from fortianalyzer_mcp.api.client import FortiAnalyzerClient

LAYOUT_ID = 10002
TID = "tid-181"
SCHEDULE_LIST_URL = "/config/adom/root/sql-report/schedule"
SCHEDULE_SET_URL = f"/report/adom/root/config/schedule/{LAYOUT_ID}"
RUN_URL = "/report/adom/root/run"

HAS_SCHEDULE: dict[str, Any] = {"data": [{"name": str(LAYOUT_ID)}]}
NO_SCHEDULE: dict[str, Any] = {"data": []}

CUSTOM_RANGE = "2026-06-27 00:00:00|2026-06-28 00:00:00"

BOTH_TOOLS = pytest.mark.parametrize(
    "tool",
    [report_tools.run_report, report_tools.run_and_wait_report],
    ids=["run_report", "run_and_wait_report"],
)


class _Appliance:
    """Answers a real FortiAnalyzerClient and records every request it sends.

    The report endpoints are raw JSON-RPC posts on the pyfmg session. Each one
    is recorded as (method, params, posted body). The pyfmg verbs are MagicMock
    attributes of ``fmg``, so ``writes`` sees a request made through one of
    those as well.

    A ``set`` on the schedule config path is answered with success, as the
    appliance answers it (issue #181: the schedule was created and was still
    there after the run). Only the recorded requests can show that none was
    sent.
    """

    def __init__(self, fmg: MagicMock, schedule_lookup: dict[str, Any] | Exception) -> None:
        self.fmg = fmg
        self.schedule_lookup = schedule_lookup
        self.posts: list[tuple[str, dict[str, Any], str]] = []
        fmg.sess.post.side_effect = self._post

    def _post(self, url: str, **kwargs: Any) -> MagicMock:
        body = kwargs["data"]
        request = json.loads(body)
        method = request["method"]
        params = request["params"][0]
        self.posts.append((method, params, body))
        response = MagicMock()
        # A real reply has a status, and the raw request path reads it first.
        response.status_code = 200
        response.json.return_value = {"result": self._answer(method, params["url"])}
        return response

    def _answer(self, method: str, url: str) -> dict[str, Any]:
        if (method, url) == ("get", SCHEDULE_LIST_URL):
            if isinstance(self.schedule_lookup, Exception):
                raise self.schedule_lookup
            return self.schedule_lookup
        if (method, url) == ("set", SCHEDULE_SET_URL):
            return {"status": {"code": 0, "message": "OK"}}
        if (method, url) == ("add", RUN_URL):
            return {"tid": TID}
        if (method, url) == ("get", RUN_URL):
            return {"data": []}  # not in the running list: the tool asks for the state
        if (method, url) == ("get", f"{RUN_URL}/{TID}"):
            return {"state": "generated"}
        raise AssertionError(f"unexpected request: {method} {url}")

    def writes(self) -> list[tuple[str, str]]:
        """Every request that is not a get, raw or through a pyfmg verb."""
        raw = [(method, params["url"]) for method, params, _ in self.posts if method != "get"]
        verbs = [
            (verb, call.args[0])
            for verb in ("add", "set", "update", "delete", "execute")
            for call in getattr(self.fmg, verb).call_args_list
        ]
        return raw + verbs

    def urls(self) -> list[str]:
        return [params["url"] for _, params, _ in self.posts]

    def _the_run(self) -> tuple[dict[str, Any], str]:
        runs = [
            (params, body)
            for method, params, body in self.posts
            if (method, params["url"]) == ("add", RUN_URL)
        ]
        assert len(runs) == 1, f"expected one run request, got {self.posts}"
        return runs[0]

    def run_params(self) -> dict[str, Any]:
        """The params of the one request that started the report."""
        return self._the_run()[0]

    def run_body(self) -> str:
        """The posted body of the one request that started the report."""
        return self._the_run()[1]


@pytest.fixture
def appliance(
    monkeypatch: pytest.MonkeyPatch,
    mock_client: FortiAnalyzerClient,
    mock_fmg_instance: MagicMock,
) -> Callable[[dict[str, Any] | Exception], _Appliance]:
    """Put a recording appliance behind the client the report tools use."""

    def _make(schedule_lookup: dict[str, Any] | Exception) -> _Appliance:
        monkeypatch.setattr(report_tools, "get_faz_client", lambda: mock_client)
        return _Appliance(mock_fmg_instance, schedule_lookup)

    return _make


def _schedule_param(**period: Any) -> dict[str, Any]:
    """The schedule-param object of issue #181 with the given period fields."""
    return {"layout-id": LAYOUT_ID, "device": "all", "filter-logic": "all", **period}


class TestLayoutWithoutSchedule:
    """No schedule for the layout: nothing is created, the run uses schedule-param."""

    @BOTH_TOOLS
    async def test_the_only_write_is_the_run_itself(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(NO_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range="7-day")

        assert result["status"] == "success"
        assert result["tid"] == TID
        # No set on the schedule path, and no other write either.
        assert faz.writes() == [("add", RUN_URL)]

    async def test_run_report_says_no_schedule_was_created(
        self, appliance: Callable[..., _Appliance]
    ) -> None:
        appliance(NO_SCHEDULE)

        result = await report_tools.run_report(
            layout=str(LAYOUT_ID), adom="root", time_range="7-day"
        )

        assert result["status"] == "success"
        assert result["schedule_created"] is False

    @BOTH_TOOLS
    @pytest.mark.parametrize(
        ("time_range", "period"),
        [
            pytest.param(
                "1-hour",
                {"time-period": "last-n-hours", "period-last-n": 1},
                id="hour preset",
            ),
            pytest.param(
                "last-1-hours",
                {"time-period": "last-n-hours", "period-last-n": 1},
                id="hour preset in the spelling schedule-param rejects",
            ),
            pytest.param(
                "24-hour",
                {"time-period": "last-n-hours", "period-last-n": 24},
                id="24 hours",
            ),
            pytest.param("7-day", {"time-period": "last-7-days"}, id="day preset in the enum"),
            pytest.param(
                "last-30-days", {"time-period": "last-30-days"}, id="30 days, in the enum"
            ),
            pytest.param(
                "90-day",
                {"time-period": "last-n-days", "period-last-n": 90},
                id="day preset not in the enum",
            ),
            pytest.param("1-day", {"time-period": "last-n-days", "period-last-n": 1}, id="1 day"),
            pytest.param(
                "last-4-weeks",
                {"time-period": "last-n-weeks", "period-last-n": 4},
                id="week preset",
            ),
        ],
    )
    async def test_preset_runs_through_schedule_param(
        self,
        tool: Any,
        time_range: str,
        period: dict[str, Any],
        appliance: Callable[..., _Appliance],
    ) -> None:
        faz = appliance(NO_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range=time_range)

        assert result["status"] == "success"
        # The whole request: nothing names a schedule, and neither the period
        # nor the device is repeated in the flat form.
        assert faz.run_params() == {
            "url": RUN_URL,
            "apiver": 3,
            "runfrom": "GUI",
            "schedule-param": _schedule_param(**period),
        }

    @BOTH_TOOLS
    async def test_custom_window_runs_through_schedule_param(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(NO_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range=CUSTOM_RANGE)

        assert result["status"] == "success"
        params = faz.run_params()
        assert params["schedule-param"] == _schedule_param(
            **{
                "time-period": "other",
                "period-start": "00:00:00 2026/06/27",
                "period-end": "00:00:00 2026/06/28",
            }
        )
        assert "schedule" not in params
        assert faz.writes() == [("add", RUN_URL)]

    @BOTH_TOOLS
    async def test_response_keeps_the_period_the_caller_asked_for(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        """The reply names the window as before, not its schedule-param spelling."""
        appliance(NO_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range="1-hour")

        assert result["time_period"] == "last-1-hours"

    @BOTH_TOOLS
    async def test_a_device_goes_into_schedule_param_as_its_name(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        """``device`` inside ``schedule-param`` is a string.

        Measured on 7.6.7 (#189): the list form the flat run takes,
        ``[{"devname": ...}]``, is rejected there with "parse object 'device'
        error" and no run starts. A plain device name is accepted.
        """
        faz = appliance(NO_SCHEDULE)

        result = await tool(
            layout=str(LAYOUT_ID), adom="root", device="fw-branch-01", time_range="7-day"
        )

        assert result["status"] == "success"
        assert faz.run_params()["schedule-param"]["device"] == "fw-branch-01"

    @BOTH_TOOLS
    async def test_a_custom_window_with_a_device_sends_the_name_too(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(NO_SCHEDULE)

        result = await tool(
            layout=str(LAYOUT_ID), adom="root", device="fw-branch-01", time_range=CUSTOM_RANGE
        )

        assert result["status"] == "success"
        assert faz.run_params()["schedule-param"]["device"] == "fw-branch-01"

    @BOTH_TOOLS
    async def test_a_device_is_sent_without_its_surrounding_whitespace(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        """It was sent as typed, the spaces with it (#187)."""
        faz = appliance(NO_SCHEDULE)

        result = await tool(
            layout=str(LAYOUT_ID), adom="root", device=" fw-branch-01\n", time_range="7-day"
        )

        assert result["status"] == "success"
        assert faz.run_params()["schedule-param"]["device"] == "fw-branch-01"

    @BOTH_TOOLS
    async def test_an_empty_device_runs_on_all_devices_as_before(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(NO_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", device="", time_range="7-day")

        assert result["status"] == "success"
        assert faz.run_params()["schedule-param"]["device"] == "all"

    @BOTH_TOOLS
    @pytest.mark.parametrize("time_range", ["last-1-months", "last-12-months"])
    async def test_a_month_period_is_refused_and_no_run_is_sent(
        self, tool: Any, time_range: str, appliance: Callable[..., _Appliance]
    ) -> None:
        """``schedule-param`` has no month period.

        Measured on 7.6.7 (#189): "last-1-months" is rejected there with
        "parse object 'time-period' error". It is refused here, with the
        periods that do run, before a run request is made.
        """
        faz = appliance(NO_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range=time_range)

        assert result["status"] == "error"
        for alternative in ("last-N-days", "last-N-weeks", "start|end"):
            assert alternative in result["message"]
        assert faz.writes() == []
        assert RUN_URL not in faz.urls()

    @BOTH_TOOLS
    @pytest.mark.parametrize("time_range", ["last-0-hours", "last-0-days", "last-0-weeks"])
    async def test_a_count_of_zero_is_refused_and_no_run_is_sent(
        self, tool: Any, time_range: str, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(NO_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range=time_range)

        assert result["status"] == "error"
        assert faz.writes() == []


class TestLayoutWithSchedule:
    """A layout that has a schedule names it and carries the period in
    ``schedule-param`` (#198).

    Measured on 7.6.8: beside ``schedule``, a top-level ``time-period`` and
    ``device`` are ignored and the schedule's stored period and devices run
    (layout 3, schedule "last 30 days", asked ``last-7-days`` and one device:
    30 days on three devices). ``schedule`` plus ``schedule-param`` ran the
    requested ``last-7-days``, ``last-n-days`` 3, ``last-n-hours`` 6 with one
    device, and a custom window; the schedule's stored period was unchanged.
    The reference documents only ``schedule`` and ``schedule-param`` at the
    top level of the run, and says the parameters override the schedule's.
    """

    @BOTH_TOOLS
    async def test_preset_period_goes_into_schedule_param(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(HAS_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range="1-hour")

        assert result["status"] == "success"
        assert faz.run_body() == (
            '{"method": "add", "params": [{"url": "/report/adom/root/run", "apiver": 3, '
            '"runfrom": "GUI", "schedule": "10002", '
            '"schedule-param": {"layout-id": 10002, "time-period": "last-n-hours", '
            '"period-last-n": 1}}], '
            '"id": 1, "jsonrpc": "2.0", "session": "mock-session-id"}'
        )
        assert faz.writes() == [("add", RUN_URL)]

    @BOTH_TOOLS
    async def test_an_enum_period_goes_as_it_is(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(HAS_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range="30-day")

        assert result["status"] == "success"
        params = faz.run_params()
        assert params["schedule"] == str(LAYOUT_ID)
        assert params["schedule-param"] == {"layout-id": LAYOUT_ID, "time-period": "last-30-days"}
        assert "time-period" not in params

    @BOTH_TOOLS
    async def test_a_device_goes_into_schedule_param_as_its_name(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(HAS_SCHEDULE)

        result = await tool(
            layout=str(LAYOUT_ID), adom="root", device="fw-branch-01", time_range="7-day"
        )

        assert result["status"] == "success"
        assert faz.run_body() == (
            '{"method": "add", "params": [{"url": "/report/adom/root/run", "apiver": 3, '
            '"runfrom": "GUI", "schedule": "10002", '
            '"schedule-param": {"layout-id": 10002, "time-period": "last-7-days", '
            '"device": "fw-branch-01"}}], '
            '"id": 1, "jsonrpc": "2.0", "session": "mock-session-id"}'
        )

    @BOTH_TOOLS
    async def test_no_device_leaves_the_schedules_devices(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        """Without a device the schedule's own devices run, so none is sent:
        "all" would widen a schedule that names one device group. layout-id
        is sent: the reference marks it required."""
        faz = appliance(HAS_SCHEDULE)

        await tool(layout=str(LAYOUT_ID), adom="root", time_range="7-day")

        sp = faz.run_params()["schedule-param"]
        assert "device" not in sp
        assert sp["layout-id"] == LAYOUT_ID

    @BOTH_TOOLS
    async def test_custom_window_names_the_schedule(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(HAS_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range=CUSTOM_RANGE)

        assert result["status"] == "success"
        assert faz.run_body() == (
            '{"method": "add", "params": [{"url": "/report/adom/root/run", "apiver": 3, '
            '"runfrom": "GUI", "schedule": "10002", '
            '"schedule-param": {"layout-id": 10002, "time-period": "other", '
            '"period-start": "00:00:00 2026/06/27", "period-end": "00:00:00 2026/06/28"}}], '
            '"id": 1, "jsonrpc": "2.0", "session": "mock-session-id"}'
        )

    @BOTH_TOOLS
    async def test_a_custom_window_with_a_device_sends_the_name(
        self, tool: Any, appliance: Callable[..., _Appliance]
    ) -> None:
        faz = appliance(HAS_SCHEDULE)

        result = await tool(
            layout=str(LAYOUT_ID), adom="root", device="fw-branch-01", time_range=CUSTOM_RANGE
        )

        assert result["status"] == "success"
        assert faz.run_params()["schedule-param"]["device"] == "fw-branch-01"
        assert "device" not in {k for k in faz.run_params() if k != "schedule-param"}

    @BOTH_TOOLS
    @pytest.mark.parametrize("time_range", ["last-1-months", "last-12-months"])
    async def test_a_month_period_is_refused_and_no_run_is_sent(
        self, tool: Any, time_range: str, appliance: Callable[..., _Appliance]
    ) -> None:
        """The flat form took a month period and then ran the schedule's own
        period, so it never ran one. ``schedule-param`` has no month period."""
        faz = appliance(HAS_SCHEDULE)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range=time_range)

        assert result["status"] == "error"
        for alternative in ("last-N-days", "last-N-weeks", "start|end"):
            assert alternative in result["message"]
        assert faz.writes() == []

    async def test_run_report_says_no_schedule_was_created(
        self, appliance: Callable[..., _Appliance]
    ) -> None:
        appliance(HAS_SCHEDULE)

        result = await report_tools.run_report(
            layout=str(LAYOUT_ID), adom="root", time_range="7-day"
        )

        assert result["schedule_created"] is False


class TestScheduleLookupFails:
    """A failed lookup says nothing about the layout, so no report is started.

    Running through schedule-param would ignore the devices of a schedule that
    may exist; running the flat form would name a schedule that may not.
    """

    @BOTH_TOOLS
    @pytest.mark.parametrize(
        "failure",
        [
            pytest.param(
                {"status": {"code": -3, "message": "Permission denied"}},
                id="the appliance answers with an error",
            ),
            pytest.param(TimeoutError(), id="a failure that carries no text"),
        ],
    )
    async def test_no_report_is_started(
        self,
        tool: Any,
        failure: dict[str, Any] | Exception,
        appliance: Callable[..., _Appliance],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def no_sleep(_seconds: float) -> None:
            return None

        # The client retries a transport error with a backoff; do not wait it out.
        monkeypatch.setattr(asyncio, "sleep", no_sleep)
        faz = appliance(failure)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range="7-day")

        assert result["status"] == "error"
        assert "tid" not in result
        assert RUN_URL not in faz.urls()
        assert faz.writes() == []

    @BOTH_TOOLS
    @pytest.mark.parametrize(
        ("failure", "reason"),
        [
            pytest.param(
                {"status": {"code": -3, "message": "Permission denied"}},
                f"Permission denied (url: GET {SCHEDULE_LIST_URL})",
                id="the appliance answers with an error",
            ),
            pytest.param(TimeoutError(), "TimeoutError", id="a failure that carries no text"),
            pytest.param(
                ConnectionError("login failed: password=not-a-real-secret"),
                "login failed: password=***REDACTED***",
                id="a failure whose text carries a secret",
            ),
        ],
    )
    async def test_the_reply_names_the_failure_and_says_nothing_started(
        self,
        tool: Any,
        failure: dict[str, Any] | Exception,
        reason: str,
        appliance: Callable[..., _Appliance],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def no_sleep(_seconds: float) -> None:
            return None

        monkeypatch.setattr(asyncio, "sleep", no_sleep)
        appliance(failure)

        result = await tool(layout=str(LAYOUT_ID), adom="root", time_range="7-day")

        assert result["message"] == (
            f"Failed to look up the schedule for layout-id {LAYOUT_ID}: {reason}. "
            "No report was started."
        )
