"""update_incident refuses an update with nothing in it, and an incident severity (#204 item 10).

With no field to change, update_incident sent an ``update`` with no fields
and answered success. It also took ``critical`` and ``info`` as severities,
which create_incident refuses: the incident enum is ``high``, ``medium`` and
``low``. Both are now validation errors, and nothing is sent.
"""

from __future__ import annotations

from typing import Any

import pytest

import fortianalyzer_mcp.tools.incident_tools as incident_tools


class FakeClient:
    """Succeeds on every update, so only the tool's own check can refuse."""

    def __init__(self) -> None:
        self.updates: list[dict[str, Any]] = []

    async def update_incident(
        self,
        adom: str,
        incident_id: str,
        status: str | None = None,
        severity: str | None = None,
        last_user: str | None = None,
    ) -> dict[str, Any]:
        self.updates.append({"status": status, "severity": severity, "last_user": last_user})
        return {"status": {"code": 0, "message": "OK"}}


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> FakeClient:
    fake = FakeClient()
    monkeypatch.setattr(incident_tools, "get_faz_client", lambda: fake)
    return fake


@pytest.mark.parametrize(
    "fields",
    [{}, {"last_user": ""}],
    ids=["no field", "empty last_user"],
)
async def test_an_update_with_nothing_to_change_is_refused(
    client: FakeClient, fields: dict[str, Any]
) -> None:
    result = await incident_tools.update_incident(incident_id="IN00000001", adom="root", **fields)

    assert result == {
        "status": "error",
        "message": "Validation error: Nothing to update: pass status, severity or last_user.",
    }
    assert client.updates == []


@pytest.mark.parametrize("severity", ["critical", "info", "Critical"])
async def test_a_severity_the_incident_enum_lacks_is_refused(
    client: FakeClient, severity: str
) -> None:
    result = await incident_tools.update_incident(
        incident_id="IN00000001", adom="root", severity=severity
    )

    assert result == {
        "status": "error",
        "message": f"Validation error: Invalid severity '{severity.lower()}' for an "
        "incident. Must be one of: high, low, medium",
    }
    assert client.updates == []


@pytest.mark.parametrize("severity", ["high", "Medium", " low "])
async def test_an_incident_severity_is_sent(client: FakeClient, severity: str) -> None:
    result = await incident_tools.update_incident(
        incident_id="IN00000001", adom="root", severity=severity
    )

    assert result["status"] == "success"
    assert client.updates == [
        {"status": None, "severity": severity.strip().lower(), "last_user": None}
    ]


async def test_create_and_update_refuse_the_same_severity(client: FakeClient) -> None:
    created = await incident_tools.create_incident(
        endpoint="192.0.2.10", category="1", adom="root", severity="critical"
    )
    updated = await incident_tools.update_incident(
        incident_id="IN00000001", adom="root", severity="critical"
    )

    assert created["status"] == updated["status"] == "error"
    assert created["message"] == updated["message"]
