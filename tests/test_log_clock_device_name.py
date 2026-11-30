"""A device given by name anchors its window on its own logs (#204 item 13).

The clock probe asks ``logfiles/state`` for the device's ``devid``. A name
has none, so it was sent with no ``devid``, and without one the endpoint
answers for the whole fleet (measured on 7.6.8 and 8.0.2). The window then
ended at the newest log of any device: by serial 1 row, by name 0. Now the
name is looked up in ``logstats`` the way ``search_log_file`` looks it up
(``data.devs[]``, ``devname`` to ``devid``, measured on 8.0.2 for
standalone devices), and ``logfiles/state`` is asked for each serial found.
An HA pair is assumed to list one serial per member. A name that matches no
serial is not probed there, so the window falls back as it does when the
probe fails, and a warning on every path says so without naming the device.

The fake answers ``logfiles/state`` scoped to a ``devid`` and fleet-wide
without one, as measured. Its ``logstats`` carries no log time, so only
``logfiles/state`` can anchor the window.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

import pytest

import fortianalyzer_mcp.tools.log_tools as log_tools
import fortianalyzer_mcp.tools.traffic_tools as traffic_tools

_FMT = "%Y-%m-%d %H:%M:%S"
_NOW = int(datetime.now(UTC).timestamp())

UNSCOPED = (
    "No serial was found in logstats for the device name, so the relative window is not "
    "anchored on that device's log files and falls back to logstats or the clock. Pass "
    "the device's serial to anchor it on its log files."
)

MODES = {
    "rows": {},
    "count_only": {"count_only": True},
    "sample_by": {"sample_by": ["srcip"]},
    "group_by": {"group_by": "srcip"},
}

TARGET = "FG100FTK00000001"
OTHER = "FG100FTK00000002"
HA_A = "FG100FTK00000003"
HA_B = "FG100FTK00000004"

# The target last logged six hours ago, the other device five minutes ago.
FLEET = {
    TARGET: {"name": "edge-fw-a", "newest": _NOW - 6 * 3600},
    OTHER: {"name": "edge-fw-b", "newest": _NOW - 5 * 60},
    HA_A: {"name": "branch-ha", "newest": _NOW - 3 * 3600},
    HA_B: {"name": "branch-ha", "newest": _NOW - 2 * 3600},
}


def _naive_utc(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).replace(tzinfo=None).strftime(_FMT)


class FleetFaz:
    def __init__(self, *, logstats_error: Exception | None = None) -> None:
        self.logstats_error = logstats_error
        self.logfiles_state_calls: list[str | None] = []
        self.logstats_calls: list[Any] = []
        self.windows: list[dict[str, str]] = []

    @property
    def is_connected(self) -> bool:
        return True

    async def ensure_connected(self) -> None:
        return None

    async def get_system_timezone(self) -> ZoneInfo:
        return ZoneInfo("UTC")

    async def get_logfiles_state(
        self, adom: str, devid: str | None = None, **_kw: Any
    ) -> dict[str, Any]:
        self.logfiles_state_calls.append(devid)
        return {
            "data": [
                {"devid": serial, "etime": dev["newest"]}
                for serial, dev in FLEET.items()
                if devid is None or devid == serial
            ]
        }

    async def get_logstats(self, adom: str, device: Any = None) -> dict[str, Any]:
        self.logstats_calls.append(device)
        if self.logstats_error is not None:
            raise self.logstats_error
        return {"data": {"devs": [{"devid": s, "devname": d["name"]} for s, d in FLEET.items()]}}

    async def logsearch_start(self, time_range: dict[str, str], **_kw: Any) -> dict[str, Any]:
        self.windows.append(time_range)
        return {"tid": 4242}

    async def logsearch_fetch(self, **_kw: Any) -> dict[str, Any]:
        return {"percentage": 100, "data": [], "total-count": 0}

    async def logsearch_cancel(self, **_kw: Any) -> dict[str, Any]:
        return {"status": {"code": 0, "message": "ok"}}

    async def fortiview_run(self, time_range: dict[str, str], **_kw: Any) -> dict[str, Any]:
        self.windows.append(time_range)
        return {"tid": 7}

    async def fortiview_fetch(self, **_kw: Any) -> dict[str, Any]:
        return {"percentage": 100, "data": []}


@pytest.fixture(autouse=True)
def _fast_polls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log_tools, "_INITIAL_POLL_DELAY", 0)
    monkeypatch.setattr(log_tools, "POLL_INTERVAL", 0)


@pytest.fixture(autouse=True)
def _clear_registry():
    log_tools._SEARCH_REGISTRY.clear()
    yield
    log_tools._SEARCH_REGISTRY.clear()


async def _query(
    monkeypatch: pytest.MonkeyPatch,
    device: str | None,
    fake: FleetFaz | None = None,
    mode: str = "rows",
) -> tuple[FleetFaz, dict[str, Any]]:
    fake = fake or FleetFaz()
    monkeypatch.setattr(log_tools, "get_faz_client", lambda: fake)
    result = await log_tools.query_logs(
        adom="root", device=device, time_range="1-hour", **MODES[mode]
    )
    assert result["status"] == "success", result
    assert fake.windows == [result["time_range"]]
    return fake, result


@pytest.mark.parametrize("device", ["edge-fw-a", "edge-fw-a[root]"])
async def test_a_name_anchors_on_its_own_logs_as_the_serial_does(
    monkeypatch: pytest.MonkeyPatch, device: str
) -> None:
    by_serial_fake, by_serial = await _query(monkeypatch, TARGET)
    by_name_fake, by_name = await _query(monkeypatch, device)

    assert by_name_fake.logfiles_state_calls == by_serial_fake.logfiles_state_calls == [TARGET]
    assert by_name["time_basis_source"] == "logfiles_state"
    assert by_name["time_range"] == by_serial["time_range"]
    assert by_name["time_range"]["end"] == _naive_utc(FLEET[TARGET]["newest"])
    assert UNSCOPED not in by_name["warnings"]


async def test_an_ha_name_anchors_on_the_newest_of_its_members(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake, result = await _query(monkeypatch, "branch-ha")

    assert fake.logfiles_state_calls == [HA_A, HA_B]
    assert result["time_range"]["end"] == _naive_utc(FLEET[HA_B]["newest"])


@pytest.mark.parametrize("mode", MODES)
async def test_a_name_logstats_does_not_list_is_not_anchored_on_the_fleet(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    fake, result = await _query(monkeypatch, "edge-fw-z", mode=mode)

    assert fake.logfiles_state_calls == []
    assert result["time_range"]["end"] != _naive_utc(FLEET[OTHER]["newest"])
    assert result["warnings"].count(UNSCOPED) == 1
    assert not any("edge-fw-z" in w for w in result["warnings"])


async def test_a_failed_name_lookup_is_not_anchored_on_the_fleet(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake, result = await _query(
        monkeypatch, "edge-fw-a", FleetFaz(logstats_error=RuntimeError("logstats unavailable"))
    )

    assert fake.logfiles_state_calls == []
    assert result["time_basis_source"] == "faz_tz"
    assert result["warnings"].count(UNSCOPED) == 1


@pytest.mark.parametrize(
    ("device", "probed"),
    [(TARGET, [TARGET]), (None, [None]), ("All_FortiGate", [None])],
    ids=["serial", "no device", "device group"],
)
async def test_a_serial_or_the_fleet_is_probed_as_before(
    monkeypatch: pytest.MonkeyPatch, device: str | None, probed: list[str | None]
) -> None:
    fake, result = await _query(monkeypatch, device)

    assert fake.logfiles_state_calls == probed
    assert fake.logstats_calls == []
    assert result["time_basis_source"] == "logfiles_state"
    assert UNSCOPED not in result["warnings"]


@pytest.mark.parametrize(("device", "warned"), [("edge-fw-z", 1), ("edge-fw-a", 0)])
async def test_analyze_policy_traffic_says_so_too(
    monkeypatch: pytest.MonkeyPatch, device: str, warned: int
) -> None:
    async def no_rows(*_args: object, **_kwargs: object) -> dict[str, object]:
        return {"logs": [], "total_hits": 0, "total_hits_is_known": True}

    fake = FleetFaz()
    monkeypatch.setattr(traffic_tools, "_get_client", lambda: fake)
    monkeypatch.setattr(traffic_tools, "_query_policy_log_slice", no_rows)

    result = await traffic_tools.analyze_policy_traffic(
        adom="root", device=device, policy_ids=[1], time_range="1-hour"
    )

    assert result["status"] == "success", result
    assert result["warnings"].count(UNSCOPED) == warned
