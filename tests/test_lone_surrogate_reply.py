"""A lone surrogate in a reply no longer fails the whole tool result (#187).

``json.loads`` makes a lone surrogate of an escape such as ``"\\ud800"`` that
has no partner, and UTF-8 has no form for one. The tool returned ``status:
success`` and the MCP encoder then raised on its result, so no row reached the
caller. With masking on, a value under a masked key got its placeholder; under
a text key or a key masking does not type, and under any key with masking off,
the reply failed.

The reply goes over the wire here: a real ``FortiAnalyzerClient`` on a real
pyFMG instance whose session answers with bytes, so pyFMG's own parse (``get``)
and the client's raw one (LogView) both run as shipped, and every call goes
through ``call_tool`` and its encoder. Whether FortiAnalyzer ever sends such an
escape is not measured.
"""

import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from mcp.server.mcpserver import MCPServer
from pyFMG.fortimgr import FortiManager

import fortianalyzer_mcp.api.client as client_module
import fortianalyzer_mcp.server as server_module
import fortianalyzer_mcp.tools.log_tools as log_tools
import fortianalyzer_mcp.tools.system_tools as system_tools
from fortianalyzer_mcp.api.client import FortiAnalyzerClient
from fortianalyzer_mcp.tool_annotations import READ_ONLY

WINDOW = "2024-01-01 00:00:00|2024-01-02 00:00:00"
CLEAN_STATUS = b'{"Version": "v7.6.5", "Platform Type": "FAZVM64"}'
CLEAN_ROW = b'{"srcip": "192.0.2.10", "action": "accept"}'


def _client(
    status: bytes = CLEAN_STATUS,
    row: bytes = CLEAN_ROW,
    replace: dict[str, bytes] | None = None,
    headers: dict[str, str] | None = None,
) -> FortiAnalyzerClient:
    """A client whose appliance answers ``/sys/status`` with ``status`` and a
    log search with one page holding ``row``, each as raw JSON text. A whole
    reply in ``replace`` stands in for the one to its URL, and ``headers`` are
    those of every reply."""
    replies = {
        "/sys/status": b'{"result": [{"status": {"code": 0, "message": "OK"}, '
        b'"url": "/sys/status", "data": ' + status + b"}]}",
        "/logview/adom/root/logsearch": b'{"result": {"tid": 4242}}',
        "/logview/adom/root/logsearch/4242": b'{"result": {"percentage": 100, '
        b'"return-lines": 1, "total-count": 1, "data": [' + row + b"]}}",
    }
    replies.update(replace or {})

    def post(url: str, data: str, **kwargs: Any) -> requests.Response:
        reply = requests.Response()
        reply.status_code = 200
        reply._content = replies[json.loads(data)["params"][0]["url"]]
        reply.headers.update(headers or {})
        return reply

    fmg = FortiManager("faz.example.com", "admin", "password")
    fmg.sid = "session-id"
    fmg._url = "https://faz.example.com/jsonrpc"
    fmg._session = MagicMock()
    fmg._session.post.side_effect = post
    client = FortiAnalyzerClient(
        host="faz.example.com", username="admin", password="password", verify_ssl=False
    )
    client._fmg = fmg
    client._connected = True
    return client


async def _call(server: MCPServer, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """The tool's result as the caller receives it, after the encoder."""
    result = await server.call_tool(tool, args)
    return json.loads(result.content[0].text)


@pytest.fixture
def unmasked() -> MCPServer:
    """The two tools on a server without masking, as a default deployment runs them."""
    server = MCPServer("masking-off")
    for tool in (log_tools.query_logs, system_tools.get_system_status):
        server.tool(annotations=READ_ONLY)(getattr(tool, "__wrapped__", tool))
    return server


@pytest.fixture
def masked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> MCPServer:
    from tests.test_masking_argument_echo import _masked_server

    if os.environ.get("FAZ_TOOL_MODE") == "dynamic":
        pytest.skip("reads the full-mode tool set off the shared server")
    server, _ = _masked_server(monkeypatch, tmp_path, mask_device_identity=False)
    return server


class TestMaskingOff:
    async def test_a_log_row_comes_back_with_the_surrogate_replaced(
        self, monkeypatch: pytest.MonkeyPatch, unmasked: MCPServer
    ) -> None:
        """The raw LogView path. ``/sys/status`` is clean, so the row is
        the only string that holds one."""
        client = _client(row=b'{"srcip": "192.0.2.10", "action": "deny\\ud800"}')
        monkeypatch.setattr(server_module, "faz_client", client)

        out = await _call(unmasked, "query_logs", {"time_range": WINDOW})

        assert out["status"] == "success", out
        assert out["logs"] == [{"srcip": "192.0.2.10", "action": "deny\ufffd"}]

    async def test_the_system_status_comes_back_with_the_surrogate_replaced(
        self, monkeypatch: pytest.MonkeyPatch, unmasked: MCPServer
    ) -> None:
        """The pyFMG path."""
        client = _client(status=b'{"Version": "v7.6.5", "Platform Type": "FAZVM64\\ud800"}')
        monkeypatch.setattr(server_module, "faz_client", client)

        out = await _call(unmasked, "get_system_status", {})

        assert out["status"] == "success", out
        assert out["data"] == {"Version": "v7.6.5", "Platform Type": "FAZVM64\ufffd"}

    async def test_a_key_with_a_lone_surrogate_is_replaced_too(
        self, monkeypatch: pytest.MonkeyPatch, unmasked: MCPServer
    ) -> None:
        client = _client(status=b'{"Version": "v7.6.5", "Note\\udc00": "a"}')
        monkeypatch.setattr(server_module, "faz_client", client)

        out = await _call(unmasked, "get_system_status", {})

        assert out["data"] == {"Version": "v7.6.5", "Note\ufffd": "a"}

    async def test_a_well_formed_pair_stays_its_character(
        self, monkeypatch: pytest.MonkeyPatch, unmasked: MCPServer
    ) -> None:
        """The parser joins an escaped pair into one character, which is not
        a surrogate and is left alone beside a lone one."""
        client = _client(
            status=b'{"Version": "v7.6.5", "Platform Type": "FAZVM64\\ud800 \\ud83d\\ude00"}'
        )
        monkeypatch.setattr(server_module, "faz_client", client)

        out = await _call(unmasked, "get_system_status", {})

        assert out["data"]["Platform Type"] == "FAZVM64\ufffd \U0001f600"

    async def test_an_error_status_message_comes_back_with_the_surrogate_replaced(
        self, monkeypatch: pytest.MonkeyPatch, unmasked: MCPServer
    ) -> None:
        """The pyFMG path, read before the error is raised from it."""
        error = b'{"result": [{"status": {"code": -10, "message": "invalid value\\ud800"}, '
        error += b'"url": "/sys/status"}]}'
        monkeypatch.setattr(server_module, "faz_client", _client(replace={"/sys/status": error}))

        out = await _call(unmasked, "get_system_status", {})

        assert out["status"] == "error", out
        assert out["message"].startswith("invalid value\ufffd ")

    async def test_a_json_rpc_error_message_comes_back_with_the_surrogate_replaced(
        self, monkeypatch: pytest.MonkeyPatch, unmasked: MCPServer
    ) -> None:
        """The raw LogView path, read before the error is raised from it."""
        error = b'{"error": {"code": -10, "message": "invalid value\\ud800"}}'
        client = _client(replace={"/logview/adom/root/logsearch/4242": error})
        monkeypatch.setattr(server_module, "faz_client", client)

        out = await _call(unmasked, "query_logs", {"time_range": WINDOW})

        assert out["status"] == "error", out
        assert out["message"].startswith("invalid value\ufffd ")


class TestMaskingOn:
    @pytest.mark.parametrize(
        ("key", "sent", "expected"),
        [
            ("msg", b"login failed\\ud800", "login failed\ufffd"),
            ("action", b"deny\\ud800", "deny\ufffd"),
        ],
        ids=["text-key", "untyped-key"],
    )
    async def test_a_log_row_comes_back_with_the_surrogate_replaced(
        self,
        monkeypatch: pytest.MonkeyPatch,
        masked: MCPServer,
        key: str,
        sent: bytes,
        expected: str,
    ) -> None:
        """Masking scans a text key and leaves an untyped one as it is, so
        neither gave the surrogate a placeholder. ``msg`` is not among the
        fields a search returns by default, so both are asked for."""
        row = b'{"srcip": "192.0.2.10", "' + key.encode() + b'": "' + sent + b'"}'
        monkeypatch.setattr(server_module, "faz_client", _client(row=row))

        out = await _call(masked, "query_logs", {"time_range": WINDOW, "fields": ["srcip", key]})

        assert out["status"] == "success", out
        (logged,) = out["logs"]
        assert logged[key] == expected
        assert logged["srcip"] != "192.0.2.10" and "192.0.2.10" not in json.dumps(out)

    async def test_the_system_status_comes_back_with_the_surrogate_replaced(
        self, monkeypatch: pytest.MonkeyPatch, masked: MCPServer
    ) -> None:
        client = _client(status=b'{"Version": "v7.6.5", "Platform Type": "FAZVM64\\ud800"}')
        monkeypatch.setattr(server_module, "faz_client", client)

        out = await _call(masked, "get_system_status", {})

        assert out["status"] == "success", out
        assert out["data"]["Platform Type"] == "FAZVM64\ufffd"

    async def test_a_typed_value_still_gets_its_placeholder(
        self, monkeypatch: pytest.MonkeyPatch, masked: MCPServer
    ) -> None:
        """With the surrogate replaced, ``j\\ufffddoe`` is still no user name
        masking can encrypt, so it gets a placeholder as before."""
        row = b'{"srcip": "192.0.2.10", "user": "j\\ud800doe"}'
        monkeypatch.setattr(server_module, "faz_client", _client(row=row))

        out = await _call(masked, "query_logs", {"time_range": WINDOW})

        assert out["status"] == "success", out
        assert out["logs"][0]["user"].startswith("masked-unrepresentable-")
        assert "doe" not in json.dumps(out)


class TestWhereTheSurrogateStands:
    """The raw LogView path, which carries the log pages: every place a lone
    surrogate can stand in a row, and what is not one."""

    @pytest.mark.parametrize(
        ("row", "expected"),
        [
            (b'{"action": "deny\\uD800"}', {"action": "deny\ufffd"}),
            (b'{"action": "deny\\udc00"}', {"action": "deny\ufffd"}),
            (b'{"action": "deny\\udfff"}', {"action": "deny\ufffd"}),
            (b'{"action": "\\udbff"}', {"action": "\ufffd"}),
            (b'{"act\\ud800ion": "deny"}', {"act\ufffdion": "deny"}),
            (b'{"tags": ["a", {"note": "b\\ud800"}]}', {"tags": ["a", {"note": "b\ufffd"}]}),
            (
                b'{"action": "Z\xc3\xbcrich \\ud800 \xe6\x97\xa5"}',
                {"action": "Z\u00fcrich \ufffd \u65e5"},
            ),
            (b'{"action": "\\ud83d\\ude00"}', {"action": "\U0001f600"}),
            (b'{"action": "Z\xc3\xbcrich \xe6\x97\xa5"}', {"action": "Z\u00fcrich \u65e5"}),
            (b'{"action": "a\\\\ud800"}', {"action": "a\\ud800"}),
        ],
        ids=[
            "upper-case-escape",
            "low-surrogate",
            "last-surrogate",
            "last-high-surrogate-alone",
            "in-a-key",
            "nested",
            "beside-other-non-ascii",
            "pair-only",
            "non-ascii-only",
            "escaped-backslash-only",
        ],
    )
    async def test_a_log_row(
        self,
        monkeypatch: pytest.MonkeyPatch,
        unmasked: MCPServer,
        row: bytes,
        expected: dict[str, Any],
    ) -> None:
        monkeypatch.setattr(server_module, "faz_client", _client(row=row))

        out = await _call(unmasked, "query_logs", {"time_range": WINDOW, "fields": ["*"]})

        assert out["status"] == "success", out
        assert out["logs"] == [expected]

    @pytest.mark.parametrize(
        ("encoding", "headers"),
        [
            ("utf-16", {}),
            ("utf-16-le", {"content-type": "application/json; charset=utf-16-le"}),
            ("utf-8", {"content-type": "application/json"}),
            ("utf-8", {"content-type": "application/json; charset=utf-8"}),
        ],
        ids=["utf-16-by-its-bytes", "utf-16-declared", "json-content-type", "utf-8-declared"],
    )
    async def test_a_reply_in_each_encoding_requests_reads(
        self,
        monkeypatch: pytest.MonkeyPatch,
        unmasked: MCPServer,
        encoding: str,
        headers: dict[str, str],
    ) -> None:
        """``requests`` picks the decoding: the declared charset, or UTF-8,
        UTF-16 or UTF-32 by the first bytes. The escape is found in what was
        parsed, so in a UTF-16 reply too, whose bytes do not hold the escape
        as ASCII."""
        page = '{"result": {"percentage": 100, "return-lines": 1, "total-count": 1, '
        page += '"data": [{"action": "deny\\ud800"}]}}'
        sent = page.encode(encoding)
        assert (b"\\ud800" in sent) == (encoding == "utf-8")
        client = _client(replace={"/logview/adom/root/logsearch/4242": sent}, headers=headers)
        monkeypatch.setattr(server_module, "faz_client", client)

        out = await _call(unmasked, "query_logs", {"time_range": WINDOW, "fields": ["action"]})

        assert out["status"] == "success", out
        assert out["logs"] == [{"action": "deny\ufffd"}]


class _JsonThatRecordsDumps:
    """The ``json`` module as the client sees it, keeping what it writes out."""

    def __init__(self) -> None:
        self.written: list[Any] = []

    def dumps(self, obj: Any, **kwargs: Any) -> str:
        self.written.append(obj)
        return json.dumps(obj, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(json, name)


class TestTheReplyIsNotWrittenOutToBeChecked:
    """The check wrote the whole parsed reply out as JSON text and searched
    that, on every reply: a second pass over each log page, which on a
    synthetic page took two to three times the parse. It now reads the keys
    and strings where they are."""

    @pytest.mark.parametrize(
        ("tool", "args"),
        [
            ("query_logs", {"time_range": WINDOW}),
            ("get_system_status", {}),
        ],
        ids=["raw-path", "pyfmg-path"],
    )
    @pytest.mark.parametrize("dirty", [False, True], ids=["clean", "lone-surrogate"])
    async def test_the_client_writes_out_only_its_requests(
        self,
        monkeypatch: pytest.MonkeyPatch,
        unmasked: MCPServer,
        tool: str,
        args: dict[str, Any],
        dirty: bool,
    ) -> None:
        tail = b"\\ud800" if dirty else b""
        client = _client(
            status=b'{"Version": "v7.6.5", "Platform Type": "FAZVM64' + tail + b'"}',
            row=b'{"srcip": "192.0.2.10", "action": "deny' + tail + b'"}',
        )
        monkeypatch.setattr(server_module, "faz_client", client)
        recorder = _JsonThatRecordsDumps()
        monkeypatch.setattr(client_module, "json", recorder)

        out = await _call(unmasked, tool, args)

        assert out["status"] == "success", out
        assert ("\ufffd" in json.dumps(out, ensure_ascii=False)) == dirty
        assert [obj for obj in recorder.written if "jsonrpc" not in obj] == []
