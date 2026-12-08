"""The debug line for a raw reply is built only when debug logging is on.

The raw request path logs each reply at DEBUG, with the values of secret
keys masked, cut to 2,000 characters. The text was built before the logger
was asked for its level: on every raw request the parsed reply was copied
and written out as indented JSON, and all but 2,000 characters of that were
dropped, with debug logging off as well. On a synthetic log page that took
five to eleven times as long as parsing the page.
"""

import json
import logging
from typing import Any

import pytest

import fortianalyzer_mcp.api.client as client_module
from fortianalyzer_mcp.api.client import FortiAnalyzerClient
from fortianalyzer_mcp.utils.validation import sanitize_json_for_logging
from tests.appliance_wire import Wire, new_client

ALERTS = "/eventmgmt/adom/root/alerts"
WINDOW = {"start": "2024-01-01 00:00:00", "end": "2024-01-02 00:00:00"}
LOGGER = "fortianalyzer_mcp.api.client"
START = "API Response: "


@pytest.fixture
async def client(wire: Wire) -> FortiAnalyzerClient:
    connected = new_client("token")
    await connected.connect()
    return connected


def _reply_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith(START)]


async def test_with_debug_off_the_reply_is_not_written_out(
    client: FortiAnalyzerClient,
    wire: Wire,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    written: list[Any] = []

    def recording(data: Any, indent: int | None = None) -> str:
        written.append(data)
        return sanitize_json_for_logging(data, indent=indent)

    monkeypatch.setattr(client_module, "sanitize_json_for_logging", recording)
    caplog.set_level(logging.INFO, logger=LOGGER)
    wire.replies[ALERTS] = (200, b'{"result": {"data": [{"alertid": "7"}]}}')

    answer = await client.get_alerts(adom="root", time_range=WINDOW)

    assert answer["data"] == [{"alertid": "7"}]
    assert [data for data in written if isinstance(data, dict) and "result" in data] == []
    assert _reply_lines(caplog) == []


async def test_with_debug_on_the_line_holds_the_reply_with_secret_keys_masked(
    client: FortiAnalyzerClient, wire: Wire, caplog: pytest.LogCaptureFixture
) -> None:
    """A control: the line is what it was."""
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    wire.replies[ALERTS] = (200, b'{"result": {"data": [{"alertid": "7", "session": "abc"}]}}')

    await client.get_alerts(adom="root", time_range=WINDOW)

    assert _reply_lines(caplog) == [
        START + '{\n  "result": {\n    "data": [\n      {\n        "alertid": "7",\n'
        '        "session": "***REDACTED***"\n      }\n    ]\n  }\n}'
    ]


async def test_with_debug_on_a_long_reply_is_cut_at_2000_characters(
    client: FortiAnalyzerClient, wire: Wire, caplog: pytest.LogCaptureFixture
) -> None:
    """A control: the cut is where it was."""
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    rows = [{"alertid": str(n), "subject": "an alert of some length"} for n in range(300)]
    wire.replies[ALERTS] = (200, json.dumps({"result": {"data": rows}}).encode())

    answer = await client.get_alerts(adom="root", time_range=WINDOW)

    assert len(answer["data"]) == 300
    (line,) = _reply_lines(caplog)
    assert len(line) == len(START) + 2000
    assert line.startswith(
        START + '{\n  "result": {\n    "data": [\n      {\n        "alertid": "0",'
    )
