"""Masking tokens that do not open are refused in more positions (#213).

A domain or email token carries no tag. A filter value was taken for one only
when it ended in the mask suffix, so the same token with a character cut from
its end, or one added after it, went out as typed: FortiAnalyzer was asked about
the token text and not about the value.

A ``device`` argument that is a token and does not open went out as the device
name, while the same value in a filter was refused.

A domain or email token inside a longer filter value was not resolved, since
nothing tells where such a token starts in a text, and FortiAnalyzer was asked
about the token text.
"""

import json
import os
from collections.abc import Iterator
from typing import Any

import pytest

from fortianalyzer_mcp.masking.fpe_engine import FPEEngine
from fortianalyzer_mcp.masking.unmask import ArgUnmasker
from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.utils.errors import ValidationError

KEY = "2DE79D232DF5585D68CE47882AE256D6"
RANGE = "2024-01-01 00:00:00|2024-01-02 00:00:00"

#: ``bad.example.com`` and ``alice@example.org`` as KEY masks them.
DOMAIN = "ud0plamd40y6sln.2a85.masked.invalid"
EMAIL = "xbnx.@fnsi569_5.0.2a85.masked.invalid"
#: ``bad.example.com`` as another key masks it; it does not open here.
OTHER_KEY_DOMAIN = "cvrc3.scrpog9o4.25d8.masked.invalid"
#: Tokens under KEY whose real value itself holds the shape a domain token
#: ends in: ``foo.beef.masked.invalid`` as a domain, ``x.beef.masked.invalid``
#: as a host name, ``/x.beef.masked.invalid/a`` as the tail of a URL, and
#: ``x.beef.masked`` as a host name, which a typed ``.invalid`` completes.
DOMAIN_HOLDING_THE_SHAPE = "~_91f3zkvpc4on8aje0f-83.2a85.masked.invalid"
HOST_HOLDING_THE_SHAPE = "host-2a85-tc1qm9_~next9iba5m_82-ba53bf2d"
URL_TAIL_HOLDING_THE_SHAPE = "url-2a85-n~nca.cyo3pn_x_ffwrgegrn_j0gsj9z4i5rqn.7-0394d810"
HOST_HOLDING_PART_OF_IT = "host-2a85-tuohotmr50xnk-7a1c872e"
#: A token of each suffix kind, with the log field that carries it.
SUFFIX_TOKENS = pytest.mark.parametrize(
    ("field", "token"), [("qname", DOMAIN), ("sender", EMAIL)], ids=["domain", "email"]
)
#: What a token's end can lose or gain when it is copied.
END_DAMAGE = {
    "last character cut": lambda t: t[:-1],
    "x appended": lambda t: t + "x",
    "0 appended": lambda t: t + "0",
    "- appended": lambda t: t + "-",
    "_ appended": lambda t: t + "_",
    "~ appended": lambda t: t + "~",
    "upper-cased, last character cut": lambda t: t.upper()[:-1],
}
END_DAMAGED = pytest.mark.parametrize("damage", END_DAMAGE.values(), ids=END_DAMAGE.keys())

#: ``fw-core-01`` as a host token under KEY, and three ways a token does not open.
HOST = "host-2a85-c869x3h-5l-9d536b79"
NOT_OPENING = {
    "minted under another key": "host-25d8-s8w_wu3-ba-f3255a34",
    "a payload character changed": "host-2a85-c869x3h-5m-9d536b79",
    "the tag cut off": "host-2a85-c869x3h-5l",
}
NOT_OPENING_VALUES = pytest.mark.parametrize("value", NOT_OPENING.values(), ids=NOT_OPENING.keys())
DEVICE_REFUSAL = "the device argument has the shape of a masking token and did not resolve"
FILTER_REFUSAL = "a filter value has the shape of a masking token and did not resolve"
INSIDE_VALUE_REFUSAL = "a domain or email masking token stands inside a longer filter value"
#: Other tools that take a raw ``filter`` or structured ``filters``, each
#: with arguments that reach the client on a fake one.
FILTER_TOOLS = (
    "get_alerts",
    "get_alert_count",
    "get_incidents",
    "get_incident_count",
    "get_endpoint_stats",
    "get_linked_indicators",
    "run_fortiview",
    "get_fortiview_data",
    "search_log_file",
    "list_tasks",
)

skip_if_dynamic_mode = pytest.mark.skipif(
    os.environ.get("FAZ_TOOL_MODE") == "dynamic",
    reason="reads the full-mode tools off the shared server",
)


@pytest.fixture
def unmasker() -> ArgUnmasker:
    return ArgUnmasker(FPEEngine(KEY, accept_v1_tokens=False))


class Recorder:
    """A client that answers every call with an empty success and keeps it."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)

        async def call(*args: Any, **kwargs: Any) -> Any:
            self.calls.append((name, kwargs))
            if name == "get_system_timezone":
                return None
            if name == "get_logstats":
                # One device with logs, so a raw log file search goes on.
                return {"data": {"devs": [{"devid": "FGT60F0000000001", "devname": "fw-edge-02"}]}}
            return {
                "data": [],
                "status": {"code": 0, "message": "OK"},
                "tid": 4242,
                "percentage": 100,
                "total-count": 0,
            }

        return call


def _serve(monkeypatch: pytest.MonkeyPatch, *, v1_open: bool) -> dict[str, Any]:
    """Real read-only tools behind ``install_masking``, on a fake client."""
    from mcp.server.mcpserver import MCPServer

    import fortianalyzer_mcp.server as server_module
    import fortianalyzer_mcp.utils.config as config
    from fortianalyzer_mcp.masking.wrapper import install_masking

    monkeypatch.setenv("FAZ_MASKING_KEY", KEY)
    monkeypatch.setenv("FAZ_MASKING_ACCEPT_V1_TOKENS", "true" if v1_open else "false")
    config.get_settings.cache_clear()
    mcp = MCPServer("token-positions")
    install_masking(mcp)
    tools = {}
    for tool in server_module.mcp._tool_manager.list_tools():
        if tool.name in ("query_logs", "get_device_info", *FILTER_TOOLS):
            tools[tool.name] = mcp.tool(annotations=tool.annotations)(tool.fn)
    client = Recorder()
    monkeypatch.setattr(server_module, "faz_client", client)
    return {"tools": tools, "client": client}


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    import fortianalyzer_mcp.utils.config as config

    yield _serve(monkeypatch, v1_open=False)
    config.get_settings.cache_clear()


@pytest.fixture
def served_v1_open(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, Any]]:
    """The same with ``FAZ_MASKING_ACCEPT_V1_TOKENS`` on."""
    import fortianalyzer_mcp.utils.config as config

    yield _serve(monkeypatch, v1_open=True)
    config.get_settings.cache_clear()


def _devices_sent(client: Recorder) -> list[Any]:
    """The ``device`` of every log search the tool started."""
    return [kwargs.get("device") for name, kwargs in client.calls if name == "logsearch_start"]


def _filters_sent(client: Recorder) -> list[Any]:
    """The ``filter`` of every log search the tool started."""
    return [kwargs.get("filter") for name, kwargs in client.calls if name == "logsearch_start"]


def _is_refusal(result: dict[str, Any], message: str, value: str) -> bool:
    return (
        result["status"] == "error"
        and result["error"] == "validation_error"
        and message in result["message"]
        and value not in json.dumps(result)
    )


def _refused(unmasker: ArgUnmasker, field: str, value: str) -> list[str]:
    """Which of the two filter forms refuse ``field`` not equal to ``value``."""
    refused = []
    try:
        unmasker.unmask_filter(f'{field}!="{value}"')
    except ValidationError as error:
        assert "did not resolve" in str(error)
        refused.append("raw")
    try:
        unmasker.unmask_filter_conditions(FilterCondition(field=field, op="ne", value=value))
    except ValidationError as error:
        assert "did not resolve" in str(error)
        refused.append("structured")
    return refused


def test_the_tokens_these_tests_use() -> None:
    engine = FPEEngine(KEY, accept_v1_tokens=False)
    assert engine.mask_domain("bad.example.com") == DOMAIN
    assert engine.mask_email("alice@example.org") == EMAIL


class TestADomainOrEmailTokenWithItsEndChanged:
    @SUFFIX_TOKENS
    @END_DAMAGED
    def test_the_filter_is_refused(
        self, unmasker: ArgUnmasker, field: str, token: str, damage: Any
    ) -> None:
        assert _refused(unmasker, field, damage(token)) == ["raw", "structured"]

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("qname", "ud0plamd40y6sln.2a85.masked.invali"),
            ("qname", "ud0plamd40y6sln.2a85.masked.i"),
            ("qname", "ud0plamd40y6sln.2a85.masked."),
            ("qname", "ud0plamd40y6sln.2a85.masked"),
            ("sender", "xbnx.@fnsi569_5.0.2a85.masked"),
        ],
    )
    def test_a_cut_is_refused_while_the_first_label_of_the_suffix_is_whole(
        self, unmasker: ArgUnmasker, field: str, value: str
    ) -> None:
        assert _refused(unmasker, field, value) == ["raw", "structured"]

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("qname", "ud0plamd40y6sln.2a85.maske"),
            ("sender", "xbnx.@fnsi569_5.0.2a85.maske"),
        ],
    )
    def test_a_cut_into_the_first_label_of_the_suffix_is_sent_as_typed(
        self, unmasker: ArgUnmasker, field: str, value: str
    ) -> None:
        """The edge of the rule: a real name can end in a short label too."""
        assert _refused(unmasker, field, value) == []
        assert unmasker.unmask_filter(f'{field}!="{value}"') == f'{field}!="{value}"'

    @SUFFIX_TOKENS
    @pytest.mark.parametrize("tail", [".beef.x", ".1234.example"])
    def test_labels_appended_are_refused_when_one_is_four_hex_digits(
        self, unmasker: ArgUnmasker, field: str, token: str, tail: str
    ) -> None:
        """The key id is the label before the suffix, which need not be the
        last label of four hex digits in the value."""
        assert _refused(unmasker, field, token + tail) == ["raw", "structured"]

    def test_the_refusal_says_a_real_value_of_that_shape_is_refused_too(
        self, unmasker: ArgUnmasker
    ) -> None:
        with pytest.raises(ValidationError, match="a real value of that shape"):
            unmasker.unmask_filter('qname!="cdn.cafe.masked"')

    @skip_if_dynamic_mode
    async def test_nothing_reaches_the_appliance(self, served: dict[str, Any]) -> None:
        query_logs = served["tools"]["query_logs"]

        raw = await query_logs(time_range=RANGE, filter=f'qname!="{DOMAIN[:-1]}"')
        structured = await query_logs(
            time_range=RANGE, filters=[FilterCondition(field="sender", op="ne", value=EMAIL + "x")]
        )

        for result in (raw, structured):
            assert result["status"] == "error"
            assert result["error"] == "validation_error"
            assert "did not resolve" in result["message"]
        assert served["client"].calls == []


class TestWhatStaysAsItWas:
    @pytest.mark.parametrize(
        ("field", "token", "plain"),
        [("qname", DOMAIN, "bad.example.com"), ("sender", EMAIL, "alice@example.org")],
        ids=["domain", "email"],
    )
    def test_the_intact_token_resolves(
        self, unmasker: ArgUnmasker, field: str, token: str, plain: str
    ) -> None:
        assert unmasker.unmask_filter(f'{field}!="{token}"') == f'{field}!="{plain}"'
        condition = FilterCondition(field=field, op="ne", value=token)
        assert unmasker.unmask_filter_conditions(condition).value == plain

    def test_a_real_name_whose_last_label_starts_the_suffix_is_sent(
        self, unmasker: ArgUnmasker
    ) -> None:
        assert _refused(unmasker, "qname", "mail.cafe.mask") == []
        assert unmasker.unmask_filter('qname=="mail.cafe.mask"') == 'qname=="mail.cafe.mask"'

    @pytest.mark.parametrize(
        "value",
        ["ud0plamd40y6sln.2a85.masked.invalix", "ud0plamd40y6sln.2a85.masked.xnvalid"],
        ids=["last character changed", "inner character changed"],
    )
    def test_a_changed_character_in_the_suffix_is_sent_as_typed(
        self, unmasker: ArgUnmasker, value: str
    ) -> None:
        """A limit: the form is known by a cut or an addition, not by a change."""
        assert _refused(unmasker, "qname", value) == []
        assert unmasker.unmask_filter(f'qname!="{value}"') == f'qname!="{value}"'

    @pytest.mark.parametrize(
        ("field", "value", "opened"),
        [
            ("qname", DOMAIN[1:], "m3dsoid96gbtez"),
            ("sender", EMAIL[1:], "eiot@example.org"),
            ("qname", "ud0plbmd40y6sln.2a85.masked.invalid", "8tq71tltat3y1~r"),
            ("sender", "xbnx.@fnsj569_5.0.2a85.masked.invalid", "alice@yak93q3v91q"),
        ],
        ids=[
            "domain, first character cut",
            "email, first character cut",
            "domain, inner character changed",
            "email, inner character changed",
        ],
    )
    def test_damage_before_the_key_id_opens_to_another_value(
        self, unmasker: ArgUnmasker, field: str, value: str, opened: str
    ) -> None:
        """No tag, so nothing tells this damage from another token."""
        assert unmasker.unmask_filter(f'{field}!="{value}"') == f'{field}!="{opened}"'

    @pytest.mark.parametrize("damage", ["last character cut", "x appended"])
    def test_a_user_token_with_the_same_damage_is_refused(
        self, unmasker: ArgUnmasker, damage: str
    ) -> None:
        value = END_DAMAGE[damage]("user-2a85-H8~3c.-99a37f46")
        assert _refused(unmasker, "user", value) == ["raw", "structured"]

    def test_a_domain_token_with_a_trailing_dot_is_refused(self, unmasker: ArgUnmasker) -> None:
        assert _refused(unmasker, "qname", DOMAIN + ".") == ["raw", "structured"]


@skip_if_dynamic_mode
class TestADeviceArgumentThatDoesNotOpen:
    @NOT_OPENING_VALUES
    async def test_query_logs_refuses_it_and_sends_nothing(
        self, served: dict[str, Any], value: str
    ) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, device=value)

        assert _is_refusal(result, DEVICE_REFUSAL, value), result
        assert served["client"].calls == []

    @NOT_OPENING_VALUES
    @pytest.mark.parametrize("tool", ["get_device_info", "run_fortiview"])
    async def test_other_tools_that_take_a_device_refuse_it_too(
        self, served: dict[str, Any], value: str, tool: str
    ) -> None:
        """A device lookup and a FortiView query, two other tool families."""
        arguments = {"view_name": "top-sources"} if tool == "run_fortiview" else {}

        result = await served["tools"][tool](device=value, **arguments)

        assert _is_refusal(result, DEVICE_REFUSAL, value), result
        assert served["client"].calls == []

    async def test_a_real_name_of_token_shape_is_refused_too(self, served: dict[str, Any]) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, device="host-dc01-core")

        assert _is_refusal(result, "a real device name of that shape", "host-dc01-core"), result
        assert served["client"].calls == []

    async def test_the_servers_own_host_token_resolves(self, served: dict[str, Any]) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, device=HOST)

        assert result["status"] == "success"
        assert _devices_sent(served["client"]) == [[{"devname": "fw-core-01"}]]

    async def test_a_plain_name_is_sent_as_written(self, served: dict[str, Any]) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, device="fw-edge-02")

        assert result["status"] == "success"
        assert _devices_sent(served["client"]) == [[{"devname": "fw-edge-02"}]]

    async def test_a_serial_number_is_sent_as_written(self, served: dict[str, Any]) -> None:
        """The way to name a device whose real name has the shape of a token."""
        query_logs = served["tools"]["query_logs"]

        result = await query_logs(time_range=RANGE, device="FGT60F0000000001")

        assert result["status"] == "success"
        assert _devices_sent(served["client"]) == [[{"devid": "FGT60F0000000001"}]]

    async def test_the_tag_cut_off_opens_while_the_v1_window_is_open(
        self, served_v1_open: dict[str, Any]
    ) -> None:
        """Without its tag a host token is a v1 token, and the window reads it."""
        query_logs = served_v1_open["tools"]["query_logs"]

        result = await query_logs(time_range=RANGE, device=NOT_OPENING["the tag cut off"])

        assert result["status"] == "success"
        assert _devices_sent(served_v1_open["client"]) == [[{"devname": "fw-core-01"}]]

    @NOT_OPENING_VALUES
    async def test_the_same_value_in_a_devname_filter_keeps_the_filter_message(
        self, served: dict[str, Any], value: str
    ) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, filter=f'devname!="{value}"')

        assert _is_refusal(result, FILTER_REFUSAL, value), result
        assert served["client"].calls == []

    @NOT_OPENING_VALUES
    async def test_a_condition_on_the_log_field_device_keeps_the_filter_message(
        self, served: dict[str, Any], value: str
    ) -> None:
        result = await served["tools"]["query_logs"](
            time_range=RANGE, filters=[FilterCondition(field="device", op="ne", value=value)]
        )

        assert _is_refusal(result, FILTER_REFUSAL, value), result
        assert served["client"].calls == []


#: Raw filters, each with a domain or email token in a longer value.
INSIDE_VALUE_FILTERS = {
    "like, in the middle": f'msg like "%query {DOMAIN} blocked%"',
    "==, in the middle": f'msg=="query {DOMAIN} blocked"',
    "!=, in the middle": f'msg!="query {DOMAIN} blocked"',
    "like, at the start": f'msg like "%{DOMAIN} blocked%"',
    "==, at the start": f'msg=="{DOMAIN} blocked"',
    "!=, at the start": f'msg!="{DOMAIN} blocked"',
    "email, like, in the middle": f'msg like "%mail from {EMAIL} rejected%"',
    "email, ==, in the middle": f'msg=="mail from {EMAIL} rejected"',
    "email, !=, at the start": f'msg!="{EMAIL} rejected"',
    "upper-cased, in the middle": f'msg!="query {DOMAIN.upper()} blocked"',
    "a segment of a URL path": f'url=="https://www.example.net/{DOMAIN}/a"',
    "a segment of a URL path, like": f'url like "%www.example.net/{DOMAIN}/a%"',
    "another key's token, like": f'msg like "%query {OTHER_KEY_DOMAIN} blocked%"',
    "another key's token, ==": f'msg=="query {OTHER_KEY_DOMAIN} blocked"',
    "another key's token, !=": f'msg!="query {OTHER_KEY_DOMAIN} blocked"',
    "text of that shape with another four-hex label": 'msg=="see abc.beef.masked.invalid now"',
}
#: The same as structured conditions.
INSIDE_VALUE_CONDITIONS = {
    "contains": ("msg", "contains", f"query {DOMAIN} blocked"),
    "eq": ("msg", "eq", f"query {DOMAIN} blocked"),
    "ne": ("msg", "ne", f"query {DOMAIN} blocked"),
    "email, ne, at the start": ("msg", "ne", f"{EMAIL} rejected"),
    "eq, a segment of a URL path": ("url", "eq", f"https://www.example.net/{DOMAIN}/a"),
    "another key's token, contains": ("msg", "contains", f"query {OTHER_KEY_DOMAIN} blocked"),
    "another key's token, ne": ("msg", "ne", f"query {OTHER_KEY_DOMAIN} blocked"),
    "another key's token, in": ("msg", "in", [f"query {OTHER_KEY_DOMAIN} blocked", "other text"]),
    "not_contains": ("msg", "not_contains", f"query {DOMAIN} blocked"),
    "in, the second member": ("msg", "in", ["other text", f"query {DOMAIN} blocked"]),
}
#: Each other tool that takes a filter, with that value in it.
FILTER_TOOL_ARGUMENTS: dict[str, dict[str, Any]] = {
    "get_alerts": {"filter": f'subject!="query {DOMAIN} blocked"'},
    "get_alert_count": {"filter": f'subject!="query {DOMAIN} blocked"'},
    "get_incidents": {"filter": f'name!="query {DOMAIN} blocked"'},
    "get_incident_count": {"filter": f'name!="query {DOMAIN} blocked"'},
    "get_endpoint_stats": {"filter": f'category!="query {DOMAIN} blocked"'},
    "get_linked_indicators": {"alert_id": "1", "filter": f'value!="query {DOMAIN} blocked"'},
    "run_fortiview": {"view_name": "top-sources", "filter": f'msg!="query {DOMAIN} blocked"'},
    "get_fortiview_data": {
        "view_name": "top-sources",
        "filter": f'msg!="query {DOMAIN} blocked"',
    },
    "search_log_file": {
        "device": "fw-edge-02",
        "filters": [FilterCondition(field="msg", op="ne", value=f"query {DOMAIN} blocked")],
    },
    "list_tasks": {
        "filters": [FilterCondition(field="title", op="eq", value=f"query {DOMAIN} blocked")]
    },
}


@skip_if_dynamic_mode
class TestADomainOrEmailTokenInsideALongerValue:
    @pytest.mark.parametrize(
        "expression", INSIDE_VALUE_FILTERS.values(), ids=INSIDE_VALUE_FILTERS.keys()
    )
    async def test_a_raw_filter_is_refused_and_nothing_is_sent(
        self, served: dict[str, Any], expression: str
    ) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, filter=expression)

        assert _is_refusal(result, INSIDE_VALUE_REFUSAL, "masked.invalid"), result
        assert "masked.invalid" not in json.dumps(result).lower()
        assert served["client"].calls == []

    @pytest.mark.parametrize(
        ("field", "op", "value"),
        INSIDE_VALUE_CONDITIONS.values(),
        ids=INSIDE_VALUE_CONDITIONS.keys(),
    )
    async def test_a_structured_condition_is_refused_and_nothing_is_sent(
        self, served: dict[str, Any], field: str, op: str, value: Any
    ) -> None:
        result = await served["tools"]["query_logs"](
            time_range=RANGE, filters=[FilterCondition(field=field, op=op, value=value)]
        )

        assert _is_refusal(result, INSIDE_VALUE_REFUSAL, "masked.invalid"), result
        assert "masked.invalid" not in json.dumps(result).lower()
        assert served["client"].calls == []

    @pytest.mark.parametrize(
        "expression",
        [
            f'msg!="{HOST} asked for {DOMAIN} today"',
            f'url!="https://{DOMAIN}/{DOMAIN}/a"',
        ],
        ids=["a host token opens beside it", "the URL host opens, the path keeps one"],
    )
    async def test_it_is_refused_when_another_token_in_the_value_opens(
        self, served: dict[str, Any], expression: str
    ) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, filter=expression)

        assert _is_refusal(result, INSIDE_VALUE_REFUSAL, DOMAIN), result
        assert "fw-core-01" not in json.dumps(result)
        assert "bad.example.com" not in json.dumps(result)
        assert served["client"].calls == []

    @pytest.mark.parametrize("tool", FILTER_TOOLS)
    async def test_the_other_tools_that_take_a_filter_refuse_it(
        self, served: dict[str, Any], tool: str
    ) -> None:
        result = await served["tools"][tool](**FILTER_TOOL_ARGUMENTS[tool])

        assert _is_refusal(result, INSIDE_VALUE_REFUSAL, DOMAIN), result
        assert served["client"].calls == []

    async def test_the_refusal_says_how_to_write_the_filter(self, served: dict[str, Any]) -> None:
        result = await served["tools"]["query_logs"](
            time_range=RANGE, filter=f'msg!="query {DOMAIN} blocked"'
        )

        assert (
            "give the token on its own as the value, or as the only thing between the outer % "
            "of a like pattern" in result["message"]
        )

    async def test_at_the_end_of_the_text_it_keeps_the_refusal_it_had(
        self, served: dict[str, Any]
    ) -> None:
        result = await served["tools"]["query_logs"](
            time_range=RANGE, filter=f'msg!="query for {DOMAIN}"'
        )

        assert _is_refusal(result, FILTER_REFUSAL, DOMAIN), result
        assert served["client"].calls == []


@skip_if_dynamic_mode
class TestWhereADomainOrEmailTokenStillOpens:
    @pytest.mark.parametrize(
        ("arguments", "sent"),
        [
            ({"filter": f'qname=="{DOMAIN}"'}, 'qname=="bad.example.com"'),
            ({"filter": f'sender=="{EMAIL}"'}, 'sender=="alice@example.org"'),
            ({"filter": f'msg=="{DOMAIN}"'}, 'msg=="bad.example.com"'),
            ({"filter": f'msg like "%{DOMAIN}%"'}, 'msg like "%bad.example.com%"'),
            ({"filter": f'msg like "%{EMAIL}%"'}, 'msg like "%alice@example.org%"'),
            (
                {"filters": [FilterCondition(field="msg", op="contains", value=DOMAIN)]},
                'msg like "%bad.example.com%"',
            ),
            ({"filter": f'qname=="{DOMAIN}:443"'}, 'qname=="bad.example.com:443"'),
            ({"filter": f'msg=="{DOMAIN}:443"'}, 'msg=="bad.example.com:443"'),
            ({"filter": f'url!="https://{DOMAIN}/a"'}, 'url!="https://bad.example.com/a"'),
            ({"filter": f'msg!="query {HOST} blocked"'}, 'msg!="query fw-core-01 blocked"'),
        ],
        ids=[
            "domain, the whole value",
            "email, the whole value",
            "domain, all of a text field",
            "domain, alone between the % of like",
            "email, alone between the % of like",
            "domain, alone in a contains condition",
            "domain with a port",
            "domain with a port, in a text field",
            "domain as the host of a URL",
            "a host token inside a text",
        ],
    )
    async def test_it_opens_as_before(
        self, served: dict[str, Any], arguments: dict[str, Any], sent: str
    ) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, **arguments)

        assert result["status"] == "success", result
        assert _filters_sent(served["client"]) == [sent]

    @pytest.mark.parametrize(
        "expression",
        [
            'msg=="query www.example.com blocked"',
            'msg=="mail from alice@example.org rejected"',
            'msg=="see host.example.invalid"',
            'msg=="see abc.2a85.example.com now"',
            'msg=="see abc.2a85.masked now"',
            'msg=="see 2a85.masked.invalid now"',
            'msg=="see abc.2a85f.masked.invalid now"',
            'msg=="see abc.2a85.maskedxinvalid now"',
            'url=="https://www.example.net/a/b?x=1"',
        ],
        ids=[
            "a host name",
            "an email address",
            "a name under .invalid",
            "the key id as a label, another suffix",
            "the key id, then masked without invalid",
            "the key id and the suffix with no dot before them",
            "a label of five hex digits before the suffix",
            "the suffix with another character in place of its dot",
            "a URL",
        ],
    )
    async def test_text_with_no_token_in_it_is_sent_as_written(
        self, served: dict[str, Any], expression: str
    ) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, filter=expression)

        assert result["status"] == "success", result
        assert _filters_sent(served["client"]) == [expression]


@skip_if_dynamic_mode
class TestATokenThatOpensIsNotJudgedByWhatItOpensTo:
    """Only what the caller typed and resolution left in place is checked."""

    @pytest.mark.parametrize(
        ("arguments", "sent"),
        [
            (
                {"filter": f'qname=="{DOMAIN_HOLDING_THE_SHAPE}"'},
                'qname=="foo.beef.masked.invalid"',
            ),
            (
                {"filter": f'qname!="{DOMAIN_HOLDING_THE_SHAPE}"'},
                'qname!="foo.beef.masked.invalid"',
            ),
            (
                {"filter": f'msg like "%{DOMAIN_HOLDING_THE_SHAPE}%"'},
                'msg like "%foo.beef.masked.invalid%"',
            ),
            (
                {
                    "filters": [
                        FilterCondition(field="qname", op="eq", value=DOMAIN_HOLDING_THE_SHAPE)
                    ]
                },
                "qname==foo.beef.masked.invalid",
            ),
            (
                {
                    "filters": [
                        FilterCondition(field="msg", op="contains", value=DOMAIN_HOLDING_THE_SHAPE)
                    ]
                },
                'msg like "%foo.beef.masked.invalid%"',
            ),
            (
                {"filter": f'msg!="query {HOST_HOLDING_THE_SHAPE} blocked"'},
                'msg!="query x.beef.masked.invalid blocked"',
            ),
            (
                {"filter": f'url!="https://{DOMAIN_HOLDING_THE_SHAPE}/a"'},
                'url!="https://foo.beef.masked.invalid/a"',
            ),
            (
                {"filter": f'url!="https://www.example.net/{URL_TAIL_HOLDING_THE_SHAPE}"'},
                'url!="https://www.example.net/x.beef.masked.invalid/a"',
            ),
        ],
        ids=[
            "domain, raw ==",
            "domain, raw !=",
            "domain, alone between the % of like",
            "domain, structured eq",
            "domain, structured contains",
            "host token inside a text",
            "domain as the host of a URL",
            "the tail of a URL",
        ],
    )
    async def test_it_is_sent_with_the_value_it_stands_for(
        self, served: dict[str, Any], arguments: dict[str, Any], sent: str
    ) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, **arguments)

        assert result["status"] == "success", result
        assert _filters_sent(served["client"]) == [sent]

    @pytest.mark.parametrize(
        "arguments",
        [
            {"filter": f'url!="https://{DOMAIN_HOLDING_THE_SHAPE}/{DOMAIN}/a"'},
            {"filter": f'msg!="{HOST_HOLDING_THE_SHAPE} asked for {DOMAIN} today"'},
            {
                "filters": [
                    FilterCondition(
                        field="msg",
                        op="in",
                        value=[DOMAIN_HOLDING_THE_SHAPE, f"query {DOMAIN} blocked"],
                    )
                ]
            },
            {"filter": f'msg=="see {HOST_HOLDING_PART_OF_IT}.invalid now"'},
            {
                "filter": (
                    f'url!="https://see.beef.masked.invalid.example.com/{URL_TAIL_HOLDING_THE_SHAPE}"'
                )
            },
        ],
        ids=[
            "as the URL host, a domain token left in the path",
            "a host token inside a text, a domain token left beside it",
            "one in member, a domain token left in the other",
            "the shape completed by the text after the value",
            "typed in the URL host, the URL tail opens",
        ],
    )
    async def test_a_token_left_beside_it_is_still_refused(
        self, served: dict[str, Any], arguments: dict[str, Any]
    ) -> None:
        result = await served["tools"]["query_logs"](time_range=RANGE, **arguments)

        assert _is_refusal(result, INSIDE_VALUE_REFUSAL, "masked.invalid"), result
        assert "beef" not in json.dumps(result)
        assert served["client"].calls == []
