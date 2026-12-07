"""Tests for Phase 2 tool-argument unmasking (RFC #40)."""

import logging
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from fortianalyzer_mcp.masking.fields import IP, NAMING_ARGS, TEXT
from fortianalyzer_mcp.masking.fpe_engine import FPEEngine, begin_v2_verification_budget
from fortianalyzer_mcp.masking.unmask import ArgUnmasker, recording_resolved_values
from fortianalyzer_mcp.masking.wrapper import OutputMasker, install_masking
from fortianalyzer_mcp.query.filters import FilterCondition
from fortianalyzer_mcp.utils.errors import ValidationError

KEY = "2DE79D232DF5585D68CE47882AE256D6"


@pytest.fixture
def engine() -> FPEEngine:
    return FPEEngine(KEY)


@pytest.fixture
def unmasker(engine: FPEEngine) -> ArgUnmasker:
    return ArgUnmasker(engine)


@pytest.fixture
def masker(engine: FPEEngine, monkeypatch: pytest.MonkeyPatch) -> OutputMasker:
    monkeypatch.setenv("FAZ_MASKING_KEY", KEY)
    return OutputMasker(engine)


class TestScalarResolution:
    def test_marked_tokens_resolve_without_field_context(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        for real, token in [
            ("edge-fw-01", engine.mask_hostname("edge-fw-01")),
            ("jdoe", engine.mask_username("jdoe")),
            ("example.com", engine.mask_domain("example.com")),
            ("alice@example.com", engine.mask_email("alice@example.com")),
        ]:
            assert unmasker.resolve_scalar(token) == real

    def test_unmarked_ip_resolves_only_with_field_type(self):
        # Only while the v1 window is open (#180): an unmarked address is
        # what a v1 IP token looked like, so that is the one state that
        # still reads it as a token.
        engine = FPEEngine(KEY, accept_v1_tokens=True)
        unmasker = ArgUnmasker(engine)
        token = engine.mask_ip("192.0.2.102")
        assert unmasker.resolve_scalar(token) == token  # no context: untouched
        assert unmasker.resolve_scalar(token, "ip") == "192.0.2.102"

    def test_unmarked_address_passes_through_with_the_window_closed(self):
        # The other side of the test above (#180): with the window closed an
        # unmarked value in an address field is the caller's own address.
        engine = FPEEngine(KEY, accept_v1_tokens=False)
        unmasker = ArgUnmasker(engine)
        token = engine.mask_ip("192.0.2.102")
        assert unmasker.resolve_scalar(token) == token  # no context: untouched
        assert unmasker.resolve_scalar(token, "ip") == token
        assert unmasker.resolve_scalar("198.51.100.7", "ip") == "198.51.100.7"
        assert unmasker.resolve_scalar("00:00:5e:00:53:07", "mac") == "00:00:5e:00:53:07"

    def test_unmarked_mac_resolves_with_field_type(self, unmasker: ArgUnmasker, engine: FPEEngine):
        token = engine.mask_mac("00:1a:2b:3c:4d:5e")
        assert unmasker.resolve_scalar(token, "mac") == "00:1a:2b:3c:4d:5e"

    def test_plain_values_pass_through(self, unmasker: ArgUnmasker):
        assert unmasker.resolve_scalar("traffic") == "traffic"
        assert unmasker.resolve_scalar("24-hour") == "24-hour"
        assert unmasker.resolve_scalar("") == ""

    def test_corrupt_marked_token_passes_through_for_validator(self, unmasker: ArgUnmasker):
        # Marker present, payload undecryptable: leave it so the downstream
        # validator rejects it loudly instead of us guessing a real value.
        assert unmasker.resolve_scalar("host-###") == "host-###"

    def test_embedded_token_resolves_mid_string(self, unmasker: ArgUnmasker, engine: FPEEngine):
        # #73 item 8: a TEXT-typed value (e.g. `srcuuid_name`) masks an
        # embedded IOC in place outbound (`OutputMasker.mask_text`), so the
        # inbound side must find it the same way -- not only check whether
        # the WHOLE value is a token, which it never is for a label.
        token = engine.mint("hostname", "edge-fw-01")
        assert unmasker.resolve_scalar(f"host {token}") == "host edge-fw-01"
        assert unmasker.resolve_scalar(f"unreachable: {token}") == "unreachable: edge-fw-01"
        # A label with no token at all is untouched, same as always.
        assert unmasker.resolve_scalar("Printer Floor 3") == "Printer Floor 3"

    def test_embedded_token_at_the_very_start_of_a_bare_scalar_is_a_documented_residual(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        # Same shape ambiguity as ``TestRoundTripDocumentedLimits``'s devvds
        # residual, one step upstream of it: a candidate that STARTS WITH a
        # recognised marker prefix is dispatched by ``unmask_token`` to the
        # legacy v1 decoder for the WHOLE remaining string before this fix's
        # embedded scan ever runs, and that decode fails closed -- by design,
        # the same guard that keeps a devvds ``"<token>[<vdom>]"`` from being
        # half-resolved into "the caller probably meant the device half".
        #
        # That guard has to stay for a BARE scalar (no ``vtype``, as here):
        # nothing distinguishes this call from one resolving a devvds/HOSTNAME
        # value on this string alone. See the next test for the TEXT-typed
        # field case, where the field name supplies exactly that context and
        # the fix does apply.
        token = engine.mint("hostname", "edge-fw-01")
        text = f"{token} is unreachable"
        assert unmasker.resolve_scalar(text) == text

    def test_embedded_token_at_the_very_start_resolves_for_a_text_typed_field(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        # #73 item 8 follow-up: a TEXT field (`srcuuid_name` and friends)
        # carries the context a bare scalar lacks, so ``resolve_scalar`` can
        # tell this apart from a devvds/HOSTNAME value and run the embedded
        # scan even when the token opens the string -- without loosening
        # ``unmask_token``'s legacy-prefix guard itself, which stays exactly
        # as strict as it was for every other caller.
        token = engine.mint("hostname", "edge-fw-01")
        text = f"{token} is unreachable"
        assert unmasker.resolve_scalar(text, "text") == "edge-fw-01 is unreachable"

    def test_embedded_shape_that_is_not_really_a_token_is_left_alone(self, unmasker: ArgUnmasker):
        # Looks v2-shaped (marker, 4-hex kid, 8-hex tag) but was never
        # minted by this engine: the tag will not verify, and a shape match
        # over free text is far more likely to be coincidental than a real
        # token, so it must not raise or corrupt the surrounding text.
        text = "host host-dead-notreallyatoken-deadbeef needs review"
        assert unmasker.resolve_scalar(text) == text


class TestJoinedEmbeddedTokens:
    """Two tokens joined by a hyphen, as an address-range label masks.

    ``OutputMasker.mask_text`` replaces each address in
    ``"192.0.2.10-192.0.2.20"`` in place, so the label comes back as two v2
    tokens with a hyphen between them. The payload alphabet contains the
    hyphen, so a scan that reads one greedy span over both tokens finds a
    single candidate whose tag is the second token's and opens neither.
    """

    LABEL = "192.0.2.10-192.0.2.20"

    def test_masked_range_label_round_trips(self, masker: OutputMasker, unmasker: ArgUnmasker):
        masked = masker.mask_result({"logs": [{"srcuuid_name": self.LABEL}]})
        label = masked["logs"][0]["srcuuid_name"]
        assert "192.0.2" not in label

        assert unmasker.unmask_args({"srcuuid_name": label})["srcuuid_name"] == self.LABEL

    @pytest.mark.parametrize("sep", [".", "~", "--"])
    def test_other_joins_resolve(self, engine: FPEEngine, unmasker: ArgUnmasker, sep: str):
        a = engine.mint("ip", "192.0.2.10")
        b = engine.mint("ip", "192.0.2.20")
        assert unmasker.resolve_scalar(f"{a}{sep}{b}", TEXT) == f"192.0.2.10{sep}192.0.2.20"

    def test_four_range_labels_in_one_call_raise_no_forgery_alarm(
        self,
        masker: OutputMasker,
        unmasker: ArgUnmasker,
        caplog: pytest.LogCaptureFixture,
    ):
        labels = [f"192.0.2.{n}-192.0.2.{n + 1}" for n in (10, 20, 30, 40)]
        masked = [masker.mask_result({"srcuuid_name": label})["srcuuid_name"] for label in labels]
        begin_v2_verification_budget()

        with caplog.at_level(logging.WARNING, logger="fortianalyzer_mcp.masking.fpe_engine"):
            resolved = [unmasker.resolve_scalar(m, TEXT) for m in masked]

        assert resolved == labels
        assert caplog.records == []

    def test_a_corrupted_half_stays_as_written(
        self, engine: FPEEngine, unmasker: ArgUnmasker, caplog: pytest.LogCaptureFixture
    ):
        good = engine.mint("ip", "192.0.2.10")
        bad = engine.mint("ip", "192.0.2.20")
        bad = bad[:-1] + ("0" if bad[-1] != "0" else "1")
        begin_v2_verification_budget()

        with caplog.at_level(logging.WARNING, logger="fortianalyzer_mcp.masking.fpe_engine"):
            resolved = unmasker.resolve_scalar(f"{good}-{bad}", TEXT)

        assert resolved == f"192.0.2.10-{bad}"
        assert [r.getMessage() for r in caplog.records] == [
            "v2 token failed tag verification (type=ipv4); refused"
        ]

    def test_forged_text_tokens_count_one_failure_each_and_still_alarm(
        self, engine: FPEEngine, unmasker: ArgUnmasker, caplog: pytest.LogCaptureFixture
    ):
        token = engine.mint("ip", "192.0.2.10")
        forged = [token[:-8] + f"{n:08x}" for n in range(8)]
        assert token not in forged
        begin_v2_verification_budget()

        with caplog.at_level(logging.WARNING, logger="fortianalyzer_mcp.masking.fpe_engine"):
            resolved = [unmasker.resolve_scalar(f, TEXT) for f in forged]

        assert resolved == forged
        # One failure per forged token: seven warnings, then the alarm on the
        # eighth. Checking each token twice would alarm on the fourth.
        assert [r.getMessage() for r in caplog.records] == [
            "v2 token failed tag verification (type=ipv4); refused"
        ] * 7 + ["v2 tag verification failed 8 times in one call; possible forgery attempt"]

    def test_a_hyphen_suffix_on_one_token_still_resolves(
        self, engine: FPEEngine, unmasker: ArgUnmasker
    ):
        token = engine.mint("ip", "192.0.2.10")
        assert unmasker.resolve_scalar(f"{token}-dmz", TEXT) == "192.0.2.10-dmz"


class TestPrefixedGroupBy:
    """``groupby1``/``groupby2`` are ``"<field>:<value>"``; the output side
    masks the inner value by the inner field's type, so the inverse must
    resolve by that type too, not by the untyped outer key."""

    @pytest.mark.parametrize("outer", ["groupby1", "groupby2"])
    @pytest.mark.parametrize(
        ("inner", "raw"),
        [
            ("srcip", "192.0.2.102"),  # IP: unmarked token, needs the inner type
            ("srcip", "2001:db8::1"),  # IPv6: value keeps its own colons
            ("dstip", "203.0.113.9"),
            ("qname", "bad.example.com"),  # DOMAIN: marked token
            ("endpoint", "workstation-14"),  # IP_OR_HOST: hostname form
        ],
    )
    def test_round_trips_through_filter_and_arg(
        self,
        masker: OutputMasker,
        unmasker: ArgUnmasker,
        outer: str,
        inner: str,
        raw: str,
    ):
        masked = masker.mask_result({outer: f"{inner}:{raw}"})[outer]
        assert raw not in masked  # the value half really was masked on output

        assert unmasker.unmask_filter(f'{outer}=="{masked}"') == f'{outer}=="{inner}:{raw}"'
        assert unmasker.unmask_args({outer: masked})[outer] == f"{inner}:{raw}"

    def test_comma_joined_inner_values_each_resolve(
        self, masker: OutputMasker, unmasker: ArgUnmasker
    ):
        original = "srcip:192.0.2.102,192.0.2.103"
        masked = masker.mask_result({"groupby1": original})["groupby1"]

        assert unmasker.unmask_args({"groupby1": masked})["groupby1"] == original

    def test_untyped_inner_field_is_left_alone(self, unmasker: ArgUnmasker):
        # The output side does not mask an untyped inner field, so the
        # inverse must not transform it either.
        assert unmasker.resolve_prefixed("action:deny") == "action:deny"
        assert unmasker.unmask_args({"groupby1": "action:deny"})["groupby1"] == "action:deny"

    def test_a_string_with_no_colon_passes_through(self, unmasker: ArgUnmasker):
        assert unmasker.resolve_prefixed("no-colon-here") == "no-colon-here"


class TestFilterExpressions:
    @pytest.mark.parametrize("op", ["==", "!=", "<=", ">=", "=~", "!~", "~", "="])
    def test_all_operators_resolve_masked_ip(
        self, unmasker: ArgUnmasker, engine: FPEEngine, op: str
    ):
        token = engine.mask_ip("192.0.2.102")

        assert unmasker.unmask_filter(f'srcip{op}"{token}"') == f'srcip{op}"192.0.2.102"'
        assert unmasker.unmask_filter(f"srcip{op}{token}") == f"srcip{op}192.0.2.102"

    def test_bang_contain_with_space_resolves(self, unmasker: ArgUnmasker, engine: FPEEngine):
        token = engine.mask_ip("192.0.2.102")

        assert unmasker.unmask_filter(f'srcip !contain "{token}"') == 'srcip !contain "192.0.2.102"'

    def test_like_operator_resolves_token_inside_wildcards(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        # `like` is the substring operator the server now emits; the masked
        # token sits between % wildcards and must round-trip with them kept.
        token = engine.mask_ip("192.0.2.102")

        assert unmasker.unmask_filter(f'srcip like "%{token}%"') == 'srcip like "%192.0.2.102%"'
        assert unmasker.unmask_filter(f'srcip like "{token}%"') == 'srcip like "192.0.2.102%"'

    def test_uppercase_like_resolves_token(self, unmasker: ArgUnmasker, engine: FPEEngine):
        # FortiAnalyzer accepts uppercase LIKE (live-confirmed on 7.6.7 + 8.0.0);
        # the operator match is case-insensitive so a caller-authored LIKE still
        # resolves, and the caller's casing is preserved in the output.
        token = engine.mask_ip("192.0.2.102")

        assert unmasker.unmask_filter(f'srcip LIKE "%{token}%"') == 'srcip LIKE "%192.0.2.102%"'

    def test_like_complement_form_resolves_token(self, unmasker: ArgUnmasker, engine: FPEEngine):
        # `!(field like "%x%")` is the negation FAZ actually accepts (not like
        # is rejected), so it is the shape callers send; the parens survive.
        token = engine.mask_ip("192.0.2.102")

        assert (
            unmasker.unmask_filter(f'!(srcip like "%{token}%")') == '!(srcip like "%192.0.2.102%")'
        )

    @pytest.mark.parametrize(
        "fragment",
        [
            "note a-srcip=192.0.2.7 tail",
            "x /srcip==192.0.2.7",
            "x :srcip==192.0.2.7",
            "x @srcip==192.0.2.7",
            "x *srcip==192.0.2.7",
        ],
    )
    def test_field_must_start_where_a_clause_can(self, unmasker: ArgUnmasker, fragment: str):
        # #73 item 7a: the field group could start mid-string, so a
        # non-clause fragment was read as a srcip clause and the address
        # silently transformed to a different one. The lookbehind is an
        # allowlist, so every separator is closed at once.
        assert unmasker.unmask_filter(fragment) == fragment

    def test_ampersand_join_resolves_both_clauses(self, unmasker: ArgUnmasker, engine: FPEEngine):
        # "a&&b" is a working join on live 7.6.7 and 8.0.0 (identical row
        # counts to "a and b"), so a clause legitimately begins after "&"
        # and the second token must still resolve.
        t1 = engine.mask_ip("192.0.2.102")
        t2 = engine.mask_ip("198.51.100.7")

        out = unmasker.unmask_filter(f'srcip=="{t1}"&&dstip=="{t2}"')

        assert out == 'srcip=="192.0.2.102"&&dstip=="198.51.100.7"'

    def test_clause_after_close_paren_resolves(self, unmasker: ArgUnmasker, engine: FPEEngine):
        # "(a==b)c==d" is a working filter on live 7.6.7 and 8.0.0, with the
        # same row count as "a==b and c==d", so a clause legitimately begins
        # after ")". Without ")" in the class the second token reached the
        # appliance unresolved and the query silently matched nothing.
        t1 = engine.mask_ip("192.0.2.102")
        t2 = engine.mask_ip("198.51.100.7")

        out = unmasker.unmask_filter(f'(srcip=="{t1}")dstip=="{t2}"')

        assert out == '(srcip=="192.0.2.102")dstip=="198.51.100.7"'

    def test_bare_negation_resolves(self, unmasker: ArgUnmasker, engine: FPEEngine):
        # "!f==v" (no parens) is served by the appliance, so a clause
        # legitimately begins after "!".
        token = engine.mask_ip("192.0.2.102")

        assert unmasker.unmask_filter(f'!srcip=="{token}"') == '!srcip=="192.0.2.102"'

    def test_dotted_field_is_left_untouched(self, unmasker: ArgUnmasker, engine: FPEEngine):
        # The documented cost of the anchor: "foo.srcip" no longer resolves
        # as srcip. Priced at zero against the appliance: on live 7.6.7 and
        # 8.0.0 a dotted spelling matches nothing (srcmac==<present mac>
        # returns thousands of rows, foo.srcmac==<same> returns zero), so a
        # dotted clause only ever produced zero rows anyway.
        token = engine.mask_ip("192.0.2.102")
        expression = f'foo.srcip=="{token}"'

        assert unmasker.unmask_filter(expression) == expression

    @pytest.mark.parametrize(
        "expression",
        [
            'srcip==""',
            'srcip=~""',
            'pcapurl!=""',
            "dstport>=443",
            "attack=*Remote.Code.Execution*",
        ],
    )
    def test_operator_alternation_does_not_missplit(
        self,
        unmasker: ArgUnmasker,
        expression: str,
        monkeypatch: pytest.MonkeyPatch,
    ):
        resolved_values: list[str] = []
        original_resolve = unmasker.resolve_scalar

        def recording_resolve(value: str, vtype: str | None = None) -> str:
            resolved_values.append(value)
            return original_resolve(value, vtype)

        monkeypatch.setattr(unmasker, "resolve_scalar", recording_resolve)

        assert unmasker.unmask_filter(expression) == expression
        if expression in ('srcip==""', 'srcip=~""'):
            assert resolved_values == []

    def test_single_equals_filter_round_trips(self, masker: OutputMasker, unmasker: ArgUnmasker):
        original = 'srcip="192.0.2.102" and dstport==443'
        masked = masker.mask_result({"filter_applied": original})["filter_applied"]

        assert unmasker.unmask_args({"filter_applied": masked})["filter_applied"] == original

    def test_ip_clause_resolved_by_field_name(self, unmasker: ArgUnmasker, engine: FPEEngine):
        token = engine.mask_ip("192.0.2.102")
        out = unmasker.unmask_filter(f'srcip=="{token}"')
        assert out == 'srcip=="192.0.2.102"'

    def test_marked_token_resolved_in_any_clause(self, unmasker: ArgUnmasker, engine: FPEEngine):
        token = engine.mask_username("jdoe")
        assert unmasker.unmask_filter(f'user=="{token}"') == 'user=="jdoe"'

    def test_multi_clause_expression(self, unmasker: ArgUnmasker, engine: FPEEngine):
        ip = engine.mask_ip("192.0.2.102")
        user = engine.mask_username("jdoe")
        out = unmasker.unmask_filter(f'srcip=="{ip}" and user=="{user}" and action=="deny"')
        assert out == 'srcip=="192.0.2.102" and user=="jdoe" and action=="deny"'

    @pytest.mark.parametrize(
        "template",
        [
            "srcip=={a} and dstip=={b}",
            "(srcip=={a}) or (dstip=={b})",
        ],
    )
    def test_unquoted_multi_clause_resolves_every_clause(
        self, unmasker: ArgUnmasker, engine: FPEEngine, template: str
    ):
        # An unquoted value ends at whitespace or a paren. If it ran on, the
        # first clause would swallow the rest of the expression and no later
        # clause would resolve: the appliance would get tokens, silently.
        a = engine.mask_ip("192.0.2.102")
        b = engine.mask_ip("198.51.100.7")

        out = unmasker.unmask_filter(template.format(a=a, b=b))

        assert out == template.format(a="192.0.2.102", b="198.51.100.7")

    def test_unquoted_and_operators_preserved(self, unmasker: ArgUnmasker, engine: FPEEngine):
        ip = engine.mask_ip("192.0.2.102")
        assert unmasker.unmask_filter(f"srcip=={ip}") == "srcip==192.0.2.102"
        assert unmasker.unmask_filter("dstport>=443") == "dstport>=443"

    def test_non_ioc_clauses_untouched(self, unmasker: ArgUnmasker):
        expr = 'action=="deny" and dstport==443'
        assert unmasker.unmask_filter(expr) == expr


class TestArgumentWalk:
    def test_flat_args(self, unmasker: ArgUnmasker, engine: FPEEngine):
        args = {
            "srcip": engine.mask_ip("192.0.2.102"),
            "logtype": "traffic",
            "limit": 100,
        }
        out = unmasker.unmask_args(args)
        assert out == {"srcip": "192.0.2.102", "logtype": "traffic", "limit": 100}

    def test_filter_argument(self, unmasker: ArgUnmasker, engine: FPEEngine):
        token = engine.mask_ip("192.0.2.102")
        out = unmasker.unmask_args({"filter": f'srcip=="{token}"'})
        assert out["filter"] == 'srcip=="192.0.2.102"'

    def test_nested_dispatcher_params(self, unmasker: ArgUnmasker, engine: FPEEngine):
        # RFC #44's faz_skill(skill, params) nests everything one level down.
        ip = engine.mask_ip("192.0.2.102")
        args = {
            "skill": "log_search",
            "params": {"logtype": "traffic", "filter": f'srcip=="{ip}"', "limit": 10},
        }
        out = unmasker.unmask_args(args)
        assert out["params"]["filter"] == 'srcip=="192.0.2.102"'
        assert out["skill"] == "log_search"
        assert out["params"]["limit"] == 10

    def test_list_of_marked_tokens(self, unmasker: ArgUnmasker, engine: FPEEngine):
        tokens = [engine.mask_hostname("edge-fw-01"), engine.mask_hostname("core-sw-02")]
        out = unmasker.unmask_args({"devices": tokens})
        assert out["devices"] == ["edge-fw-01", "core-sw-02"]

    def test_comma_joined_ip_argument(self, unmasker: ArgUnmasker, engine: FPEEngine):
        joined = ",".join(engine.mask_ip(ip) for ip in ("192.0.2.1", "192.0.2.2"))
        out = unmasker.unmask_args({"ipaddr": joined})
        assert out["ipaddr"] == "192.0.2.1,192.0.2.2"

    def test_non_string_values_untouched(self, unmasker: ArgUnmasker):
        args = {"limit": 50, "include_alerts": True, "adom": None}
        assert unmasker.unmask_args(args) == args


class TestArgumentsThatNameAThing:
    """A token under an argument that names a thing stays the caller's text.

    An ADOM, a log type, a report id, a file, a time range: masking never
    produces a value that belongs in one, so there is nothing to restore
    there, and a tool echoes these arguments under keys the output side does
    not scan. Resolved, each echo would hand back the plaintext of whatever
    token the caller put in.
    """

    def test_the_list_is_exactly_these_names(self):
        """``NAMING_ARGS`` is a security boundary in both directions, so a
        change to it has to be made here as well, on purpose.

        Take a name out and a token under it is resolved again: every tool
        that echoes that argument under a key the output side does not scan
        returns the plaintext of whatever token the caller sends. The sweep
        in tests/test_masking_argument_echo.py does not catch every such
        removal, because some of those echoes need a found record or a
        written file that its fake appliance does not produce.

        Put a name in and a token under it stops resolving in every tool
        that spells an argument that way. If one of them takes a value
        masking produces there, a search for a masked value comes back empty
        with a success status.
        """
        assert set(NAMING_ARGS) == {
            "adom",
            "vdom",
            "logtype",
            "devtype",
            "sweep_logtypes",
            "impact_logtypes",
            "time_range",
            "context_time_range",
            "vpn_time_range",
            "timescale",
            "tid",
            "incident_id",
            "alert_id",
            "alert_ids",
            "enrichment_uuid",
            "filename",
            "filename_prefix",
            "output_dir",
            "output_format",
            "layout",
            "title",
            "skill",
            "operation",
            "action",
            "severity",
            "connection_status",
            "filter_state",
            "handler_type",
            "detail_level",
            "detectby",
            "indicator_type",
            "key_type",
            "type",
            "sort_order",
            "stats_item",
            "stats_items",
            "attack_contains",
            "attack_exact",
            "cve",
            "ttp",
            "platform_filter",
            "os_version_filter",
        }
        assert len(NAMING_ARGS) == len(set(NAMING_ARGS))

    @pytest.mark.parametrize("key", sorted(NAMING_ARGS))
    def test_a_token_of_any_kind_is_not_resolved(
        self, unmasker: ArgUnmasker, engine: FPEEngine, key: str
    ):
        for vtype, real in [
            ("hostname", "edge-fw-01"),
            ("username", "jdoe"),
            ("ip", "192.0.2.102"),
            ("ip", "2001:db8::102"),
            ("mac", "00:00:5e:00:53:01"),
            ("domain", "portal.example.com"),
            ("email_local", "alice@example.com"),
        ]:
            token = engine.mint(vtype, real)
            assert token != real

            assert unmasker.unmask_args({key: token}) == {key: token}

    def test_a_token_inside_a_longer_value_is_not_resolved(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        phrase = f"devices {engine.mint('hostname', 'edge-fw-01')}"

        assert unmasker.unmask_args({"operation": phrase}) == {"operation": phrase}

    def test_the_rule_holds_inside_the_dispatchers_params(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """Skill parameters arrive one level down, and nest further."""
        host = engine.mint("hostname", "edge-fw-01")
        domain = engine.mint("domain", "portal.example.com")
        args = {
            "skill": "hunt",
            "params": {
                "adom": host,
                "time_range": host,
                "indicator": {"type": host, "value": domain},
            },
        }

        out = unmasker.unmask_args(args)

        assert out["params"]["adom"] == host
        assert out["params"]["time_range"] == host
        assert out["params"]["indicator"] == {"type": host, "value": "portal.example.com"}

    def test_every_item_of_a_list_stays_as_sent(self, unmasker: ArgUnmasker, engine: FPEEngine):
        host = engine.mint("hostname", "edge-fw-01")
        args = {"skill": "hunt", "params": {"sweep_logtypes": ["traffic", host]}}

        assert unmasker.unmask_args(args) == args

    @pytest.mark.parametrize("field", ["action", "filename", "severity"])
    def test_a_filter_condition_on_a_log_field_of_the_same_name_still_resolves(
        self, unmasker: ArgUnmasker, engine: FPEEngine, field: str
    ):
        """The rule is about argument names. A condition's field is a log
        field, and its value is a filter value whatever the field is called."""
        from fortianalyzer_mcp.query.filters import FilterCondition

        host = engine.mint("hostname", "edge-fw-01")

        as_dict = unmasker.unmask_args({"filters": [{"field": field, "op": "eq", "value": host}]})
        as_model = unmasker.unmask_args(
            {"filters": [FilterCondition(field=field, op="eq", value=host)]}
        )
        as_clause = unmasker.unmask_args({"filter": f'{field}=="{host}"'})

        assert as_dict["filters"][0]["value"] == "edge-fw-01"
        assert as_model["filters"][0].value == "edge-fw-01"
        assert as_clause["filter"] == f'{field}=="edge-fw-01"'

    def test_a_name_in_another_letter_case_is_the_same_argument(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        host = engine.mint("hostname", "edge-fw-01")
        args = {"ADOM": host, "Time_Range": host}

        assert unmasker.unmask_args(args) == args

    def test_the_rule_holds_for_a_dict_inside_a_list(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        host = engine.mint("hostname", "edge-fw-01")
        domain = engine.mint("domain", "portal.example.com")
        args = {
            "skill": "threat_intel",
            "params": {"indicators": [{"type": host, "value": domain}]},
        }

        out = unmasker.unmask_args(args)

        assert out["params"]["indicators"] == [{"type": host, "value": "portal.example.com"}]

    def test_a_substring_of_a_name_is_a_value_and_resolves(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """``name_filter`` narrows a list of field names in one tool and a
        list of DEVICE names in another, and a device name is a value masking
        produces. Left unresolved, a device search for a masked name returned
        nothing with a success status. So it resolves like any value, and the
        key that echoes it is typed instead (``FIELD_TYPES``)."""
        host = engine.mint("hostname", "edge-fw-01")

        assert unmasker.unmask_args({"name_filter": host}) == {"name_filter": "edge-fw-01"}
        assert unmasker.unmask_args({"name_filter": f"lab {host}"}) == {
            "name_filter": "lab edge-fw-01"
        }

    def test_no_argument_both_names_a_thing_and_holds_a_typed_value(self):
        """A key the masker types holds a value by definition; listing it as
        a name would stop its tokens resolving."""
        from fortianalyzer_mcp.masking import fields

        typed = (
            set(fields.FIELD_TYPES)
            | set(fields.DEVICE_IDENTITY_TYPES)
            | set(fields.COMPOSITE_URL_FULL)
            | set(fields.COMPOSITE_PREFIXED)
        )

        assert not typed & set(fields.NAMING_ARGS)
        assert not set(fields.FIELD_NAME_ARGS) & set(fields.NAMING_ARGS)


class TestRoundTrip:
    def test_masked_output_token_resolves_as_argument(
        self, masker: OutputMasker, unmasker: ArgUnmasker
    ):
        # The exact loop the RFC needs: mask an IP into a result, feed the
        # token back as a tool argument, get the real IP at the API boundary.
        masked = masker.mask_result({"logs": [{"srcip": "192.0.2.102", "user": "jdoe"}]})
        token_ip = masked["logs"][0]["srcip"]
        token_user = masked["logs"][0]["user"]
        args = unmasker.unmask_args({"srcip": token_ip, "filter": f'user=="{token_user}"'})
        assert args["srcip"] == "192.0.2.102"
        assert args["filter"] == 'user=="jdoe"'

    async def test_wrapped_tool_unmasks_args_and_masks_output(
        self, monkeypatch: pytest.MonkeyPatch, engine: FPEEngine
    ):
        from mcp.server.mcpserver import MCPServer

        from fortianalyzer_mcp.tool_annotations import READ_ONLY

        monkeypatch.setenv("FAZ_MASKING_KEY", KEY)
        mcp = MCPServer("test")
        install_masking(mcp)
        seen: dict[str, str] = {}

        # Restoration is gated on the read-only annotation (#106), so the
        # fixture models a reader the way every real reader is annotated.
        @mcp.tool(annotations=READ_ONLY)
        async def fake_search(srcip: str) -> dict:
            seen["srcip"] = srcip  # what the tool body (and validators) observe
            return {"logs": [{"srcip": srcip}]}

        # Minted the way the server mints, so the assertion below is a real
        # round trip rather than a comparison against a format nothing
        # emits. A v1 bare address still resolves inbound, by field
        # context, but it is not what comes back out any more.
        token = engine.mint("ip", "192.0.2.102")
        result = await fake_search(srcip=token)
        assert seen["srcip"] == "192.0.2.102"  # unmasked before the body ran
        assert result["logs"][0]["srcip"] == token  # re-masked on the way out

    async def test_nested_wrapped_tool_masks_exactly_once(
        self, monkeypatch: pytest.MonkeyPatch, engine: FPEEngine
    ):
        """Tools call other registered tools through their module-level
        names, which are the WRAPPED functions. The boundary guard must
        keep masking at the outermost call only: without it the inner
        result masks twice, no token round-trips (unmask yields another
        token) and a second pass over a first-pass token can fail closed
        into a placeholder. Found by the flag-on live round: 8 of 8
        fortiview threat rows arrived double-masked, 2 as placeholders."""
        from mcp.server.mcpserver import MCPServer

        monkeypatch.setenv("FAZ_MASKING_KEY", KEY)
        mcp = MCPServer("test")
        install_masking(mcp)

        @mcp.tool()
        async def inner_search() -> dict:
            return {"logs": [{"srcip": "192.0.2.102", "qname": "threat.example.net"}]}

        @mcp.tool()
        async def outer_report() -> dict:
            return {"data": (await inner_search())["logs"]}

        row = (await outer_report())["data"][0]
        unmasker = ArgUnmasker(engine)
        assert row["qname"].endswith(".masked.invalid")
        assert "masked-unrepresentable-" not in row["qname"]
        # One unmask step must yield the raw value, not another token.
        assert unmasker.resolve_scalar(row["qname"]) == "threat.example.net"
        assert unmasker.unmask_args({"srcip": row["srcip"]})["srcip"] == "192.0.2.102"


@pytest.fixture
def full_masker(engine: FPEEngine, monkeypatch: pytest.MonkeyPatch) -> OutputMasker:
    monkeypatch.setenv("FAZ_MASKING_KEY", KEY)
    return OutputMasker(engine, mask_device_identity=True)


# (field, real value) for every masking type the wrapper can emit, including
# the shapes live FAZ actually returns: epname holds an address on some
# records and a name on others, and euname holds an address on ueba rows.
ROUND_TRIP_FIELDS = [
    ("srcip", "192.0.2.19"),
    ("srcmac", "00:1a:2b:3c:4d:5e"),
    ("srcname", "workstation-14"),
    ("user", "jdoe"),
    ("qname", "suspicious.example.com"),
    ("sender", "soc@example.org"),
    ("epname", "192.0.2.19"),
    ("epname", "tablet-a3"),
    ("euname", "192.0.2.19"),
    ("device", "fgt-branch-01"),
    ("endpoint", "192.0.2.19"),
    ("reporter", "jdoe"),
]


class TestRoundTripEveryType:
    """Masking is only useful if the token survives the trip back.

    The output tests prove a value leaves masked. These prove the model can
    hand that token to a tool and the API sees the real value again. A type
    that masks but does not unmask is worse than one that does neither: the
    model gets a token it can never use.
    """

    @pytest.mark.parametrize(
        "field,raw", ROUND_TRIP_FIELDS, ids=[f"{f}-{r}" for f, r in ROUND_TRIP_FIELDS]
    )
    def test_token_from_output_resolves_as_an_argument(
        self, masker: OutputMasker, unmasker: ArgUnmasker, field: str, raw: str
    ):
        token = masker.mask_result({field: raw})[field]
        assert token != raw, f"{field} was never masked, so this proves nothing"
        assert unmasker.unmask_args({field: token})[field] == raw

    def test_device_identity_token_resolves_under_any_argument_name(
        self, full_masker: OutputMasker, unmasker: ArgUnmasker
    ):
        """``fortigate`` is not an argument name the unmasker knows, but a
        hostname token carries its own ``host-`` marker, so it resolves
        wherever the model puts it."""
        token = full_masker.mask_result({"fortigate": "fgt-branch-01"})["fortigate"]
        assert unmasker.unmask_args({"device": token})["device"] == "fgt-branch-01"
        assert unmasker.unmask_args({"fortigate": token})["fortigate"] == "fgt-branch-01"


class TestRoundTripDocumentedLimits:
    def test_devvds_token_does_not_resolve_as_an_argument(
        self, full_masker: OutputMasker, unmasker: ArgUnmasker
    ):
        """``"<token>[<vdom>]"`` is a fortiview display string, not a device
        argument. It carries a marker but will not decrypt as a whole, so it
        passes through untouched and the tool's validator rejects it. Failing
        closed here beats guessing that the caller meant the device half."""
        token = full_masker.mask_result({"devvds": "fgt-branch-01[root]"})["devvds"]
        assert token.startswith("host-") and token.endswith("[root]")
        assert unmasker.unmask_args({"device": token})["device"] == token

    def test_hostname_case_is_not_preserved(self, masker: OutputMasker, unmasker: ArgUnmasker):
        """The hostname alphabet is lowercase, so case is lost at mask time,
        not at unmask time. Harmless for DNS names, which are case
        insensitive; worth knowing for device names that are not."""
        token = masker.mask_result({"srcname": "FGT-BRANCH-01"})["srcname"]
        assert unmasker.unmask_args({"srcname": token})["srcname"] == "fgt-branch-01"


class TestUrlRoundTrip:
    """The load-bearing unmask path (#40 decision): a masked URL handed
    back whole — as a url argument or inside a filter — must decompose,
    resolve host and tail, and reassemble the exact original before FAZ
    sees it. A miss here is the silent-zero-rows failure class."""

    RAW = "https://intranet.example.com/portal/login.aspx?returnUrl=/dashboard&sid=8471#top"

    def _masked(self, masker: OutputMasker) -> str:
        return masker.mask_result({"url": self.RAW})["url"]

    def test_whole_masked_url_argument_resolves(self, masker: OutputMasker, unmasker: ArgUnmasker):
        masked = self._masked(masker)
        assert masked != self.RAW
        out = unmasker.unmask_args({"url": masked})
        assert out["url"] == self.RAW

    def test_referralurl_argument_resolves(self, masker: OutputMasker, unmasker: ArgUnmasker):
        masked = masker.mask_result({"referralurl": self.RAW})["referralurl"]
        assert unmasker.unmask_args({"referralurl": masked})["referralurl"] == self.RAW

    def test_masked_url_inside_filter_resolves(self, masker: OutputMasker, unmasker: ArgUnmasker):
        raw = "https://intranet.example.com/a/b?c=d"
        masked = masker.mask_result({"url": raw})["url"]
        resolved = unmasker.unmask_filter(f'url=="{masked}"')
        assert resolved == f'url=="{raw}"'

    def test_ip_literal_host_round_trips(self, masker: OutputMasker, unmasker: ArgUnmasker):
        raw = "http://192.0.2.19:8080/admin?x=1"
        masked = masker.mask_result({"url": raw})["url"]
        assert "192.0.2.19" not in masked
        assert unmasker.unmask_args({"url": masked})["url"] == raw

    def test_bare_host_and_bare_slash_round_trip_distinctly(
        self, masker: OutputMasker, unmasker: ArgUnmasker
    ):
        for raw in ("https://intranet.example.com", "https://intranet.example.com/"):
            masked = masker.mask_result({"url": raw})["url"]
            assert unmasker.unmask_args({"url": masked})["url"] == raw

    def test_remask_of_unmasked_url_reproduces_token(
        self, masker: OutputMasker, unmasker: ArgUnmasker
    ):
        masked = self._masked(masker)
        raw = unmasker.unmask_args({"url": masked})["url"]
        assert masker.mask_result({"url": raw})["url"] == masked

    def test_real_url_passes_through(self, unmasker: ArgUnmasker):
        assert unmasker.unmask_args({"url": self.RAW})["url"] == self.RAW

    def test_percent_encoded_url_round_trips(self, masker: OutputMasker, unmasker: ArgUnmasker):
        # The live webfilter shape: whole URL percent-encoded, masks to a
        # bare url token; handing that token back as a url argument must
        # restore the exact encoded original.
        encoded = "https%3A%2F%2Fintranet.example.com%2Fportal%2Flogin%3Fuser%3Djdoe"
        masked = masker.mask_result({"url": encoded})["url"]
        assert masked.startswith("url-")
        assert unmasker.unmask_args({"url": masked})["url"] == encoded

    def test_schemeless_sealed_url_round_trips(self, masker: OutputMasker, unmasker: ArgUnmasker):
        raw = "intranet.example.com/login?user=jdoe"
        masked = masker.mask_result({"url": raw})["url"]
        assert masked.startswith("url-")
        assert unmasker.unmask_args({"url": masked})["url"] == raw

    def test_single_letter_and_scheme_named_hosts_round_trip(
        self, masker: OutputMasker, unmasker: ArgUnmasker
    ):
        for raw in ("https://h", "https://h/x", "http://http/x"):
            masked = masker.mask_result({"url": raw})["url"]
            assert unmasker.unmask_args({"url": masked})["url"] == raw

    def test_recased_masked_url_still_resolves(self, masker: OutputMasker, unmasker: ArgUnmasker):
        raw = "https://intranet.example.com/a/b?c=d"
        masked = masker.mask_result({"url": raw})["url"]
        assert unmasker.unmask_args({"url": masked.upper()})["url"] == raw

    def test_control_char_url_passes_through_without_raising(self, unmasker: ArgUnmasker):
        hostile = "http://exa\tmple.com/x"
        assert unmasker.unmask_args({"url": hostile})["url"] == hostile

    def test_userinfo_url_resolves_unchanged(self, unmasker: ArgUnmasker):
        value = "https://user:secret@203.0.113.5/path?q=1"

        assert unmasker.resolve_url(value) == value

    def test_userinfo_url_stays_unchanged_in_args_and_filter(self, unmasker: ArgUnmasker):
        value = "https://user:secret@203.0.113.5/path?q=1"
        expression = f'url=="{value}"'

        assert unmasker.unmask_args({"url": value})["url"] == value
        assert unmasker.unmask_filter(expression) == expression


class TestFilterInjectionGuard:
    HOSTILE_TAIL = '/x" or srcip=="203.0.113.9'

    @pytest.mark.parametrize("op", ("==", "="))
    def test_hostile_masked_url_tail_stays_inside_original_quotes(
        self, masker: OutputMasker, unmasker: ArgUnmasker, op: str
    ):
        hostile_url = f"https://ex.example.com{self.HOSTILE_TAIL}"
        masked_url = masker.mask_result({"url": hostile_url})["url"]
        expression = f'url{op}"{masked_url}"'

        result = unmasker.unmask_filter(expression)

        assert result == f"url{op}'https://ex.example.com/x\" or srcip==\"203.0.113.9'"

    @pytest.mark.parametrize("op", ("==", "="))
    def test_unquoted_url_with_comma_is_safely_quoted(
        self, masker: OutputMasker, unmasker: ArgUnmasker, op: str
    ):
        raw = "https://ex.example.com/p,q=203.0.113.9"
        token = masker.mask_result({"url": raw})["url"]

        assert unmasker.unmask_filter(f"url{op}{token}") == f'url{op}"{raw}"'

    @pytest.mark.parametrize(
        "metacharacter",
        [",", "&", "=", "*", "!", "[", "]", "~", "/"],
    )
    def test_unquoted_resolved_metacharacters_are_safely_quoted(
        self, unmasker: ArgUnmasker, engine: FPEEngine, metacharacter: str
    ):
        plaintext = f"value{metacharacter}tail"
        token = engine.mask_url_tail(plaintext)

        assert unmasker.unmask_filter(f"url=={token}") == f'url=="{plaintext}"'

    @pytest.mark.parametrize("template", ["url=={token}", 'url=="{token}"'], ids=["bare", "quoted"])
    @pytest.mark.parametrize("control", ["\n", "\x01"])
    def test_control_characters_refuse_the_filter(
        self, unmasker: ArgUnmasker, engine: FPEEngine, control: str, template: str
    ):
        """A token left in place would match nothing, which under ``!=``
        returns every row; the filter is refused instead (#164)."""
        token = engine.mask_url_tail(f"value{control}tail")

        with pytest.raises(ValidationError, match="control character"):
            unmasker.unmask_filter(template.format(token=token))

    def test_benign_masked_url_still_resolves(self, masker: OutputMasker, unmasker: ArgUnmasker):
        raw = "https://safe.example.com/path?q=1"
        masked = masker.mask_result({"url": raw})["url"]

        assert unmasker.unmask_filter(f'url=="{masked}"') == f'url=="{raw}"'

    def test_masked_ip_preserves_quoted_and_unquoted_forms(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mask_ip("192.0.2.31")

        assert unmasker.unmask_filter(f'srcip=="{token}"') == 'srcip=="192.0.2.31"'
        assert unmasker.unmask_filter(f"srcip=={token}") == "srcip==192.0.2.31"

    def test_marked_user_resolves_without_field_type(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mask_username("jdoe")

        assert unmasker.unmask_filter(f'user=="{token}"') == 'user=="jdoe"'


class TestResolveNeverRaises:
    def test_url_host_engine_failure_passes_through(
        self, unmasker: ArgUnmasker, engine: FPEEngine, monkeypatch: pytest.MonkeyPatch
    ):
        host = engine.mask_hostname("safe.example.com")
        tail = engine.mask_url_tail("/path")
        value = f"https://{host}/{tail}"

        def fail(_value: str) -> str:
            raise RuntimeError("engine failure")

        monkeypatch.setattr(engine._str_ciphers["hostname"], "decrypt", fail)

        assert unmasker.resolve_url(value) == value

    def test_stale_host_key_id_fails_the_whole_url_closed(
        self, masker: OutputMasker, unmasker: ArgUnmasker
    ):
        masked = masker.mask_result({"url": "https://safe.example.com/path?q=value"})["url"]
        prefix, rest = masked.split("://", 1)
        host, slash, tail = rest.partition("/")
        marker, key_id, ciphertext = host.split("-", 2)
        stale_key_id = "0000" if key_id != "0000" else "ffff"
        stale_host = f"{marker}-{stale_key_id}-{ciphertext}"
        stale = f"{prefix}://{stale_host}{slash}{tail}"
        expression = f'url=="{stale}"'

        assert unmasker.resolve_url(stale) == stale
        # The resolver leaves it as written. A filter is not sent with it:
        # the token text would match nothing.
        with pytest.raises(ValidationError, match="did not resolve"):
            unmasker.unmask_filter(expression)

    def test_marked_token_engine_failure_passes_through(
        self, unmasker: ArgUnmasker, engine: FPEEngine, monkeypatch: pytest.MonkeyPatch
    ):
        value = engine.mask_hostname("edge-fw-01")

        def fail(_value: str) -> str:
            raise RuntimeError("engine failure")

        monkeypatch.setattr(engine._str_ciphers["hostname"], "decrypt", fail)

        assert unmasker.resolve_scalar(value) == value

    def test_url_tail_engine_failure_passes_through(
        self, unmasker: ArgUnmasker, engine: FPEEngine, monkeypatch: pytest.MonkeyPatch
    ):
        token = engine.mask_url_tail("/path")
        value = f"https://safe.example.com/{token}"

        def fail(_value: str) -> str:
            raise RuntimeError("engine failure")

        monkeypatch.setattr(engine._str_ciphers["url_tail"], "decrypt", fail)

        assert unmasker.resolve_url(value) == value

    def test_typed_engine_failure_passes_through(
        self, unmasker: ArgUnmasker, engine: FPEEngine, monkeypatch: pytest.MonkeyPatch
    ):
        value = "192.0.2.30"

        def fail(_value: str) -> str:
            raise RuntimeError("engine failure")

        monkeypatch.setattr(engine._hex_ciphers["ipv4"], "decrypt", fail)

        assert unmasker.resolve_scalar(value, IP) == value

    def test_programming_error_propagates(
        self, unmasker: ArgUnmasker, engine: FPEEngine, monkeypatch: pytest.MonkeyPatch
    ):
        value = engine.mask_hostname("edge-fw-01")

        def fail(_value: str) -> str:
            raise RuntimeError("orchestration failure")

        monkeypatch.setattr(engine, "unmask_token", fail)

        with pytest.raises(RuntimeError, match="orchestration failure"):
            unmasker.resolve_scalar(value)


class TestBudgetExhaustionDoesNotDowngradeTheWriteRefusal:
    """``contains_marked`` caught every ``MaskingError``, including the
    one that is not a decrypt failure.

    ``VerificationBudgetExhausted`` is its own type precisely so the
    boundary can treat it differently: exhaustion means "we could not
    check", and resolving part of a response and passing the rest through
    as literals is the outcome this engine's own history calls worse than
    refusing. Caught as an ordinary decrypt failure it fell to a shape
    test instead, which answers a different question.

    Measured before the fix: no live bypass, because the shape regex
    alternation and ``V2_MARKERS`` happen to list the same seven markers.
    That is the whole problem. Two independently maintained definitions
    of "is this one of ours" agreeing today is the same structure that
    produced three separate leaks in this repo, so the second test here
    stops it being a coincidence.
    """

    def test_the_marker_set_and_the_shape_regex_cannot_diverge(self) -> None:
        """The durable half. Any marker added to V2_MARKERS without the
        regex learning it becomes a hole the moment a decrypt fails."""
        from fortianalyzer_mcp.masking.fpe_engine import V2_MARKERS
        from fortianalyzer_mcp.masking.wrapper import _TOKEN_PREFIX_SHAPE_RE

        alternation = set(_TOKEN_PREFIX_SHAPE_RE.pattern.split("(?:")[1].split(")")[0].split("|"))
        assert set(V2_MARKERS.values()) == alternation

    @pytest.mark.asyncio
    async def test_exhaustion_still_refuses_a_marked_write_argument(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The behavioural half, driven through the real boundary: a write
        tool handed a marked token must be refused whether the tag check
        ran or ran out."""
        from mcp.server.mcpserver import MCPServer

        from fortianalyzer_mcp.masking.fpe_engine import VerificationBudgetExhausted

        monkeypatch.setenv("FAZ_MASKING_KEY", KEY)
        mcp = MCPServer("test")
        masker, _ = install_masking(mcp)
        token = FPEEngine(KEY).mint("ip", "192.0.2.102")

        called: dict[str, object] = {}

        @mcp.tool()
        async def fake_write(srcip: str) -> dict:
            called["srcip"] = srcip
            return {"ok": True}

        def boom(_value: str) -> object:
            raise VerificationBudgetExhausted("budget spent")

        monkeypatch.setattr(masker._engine, "unmask_token", boom)

        result = await fake_write(srcip=token)
        assert "srcip" not in called, "the write body ran on a marked argument"
        assert isinstance(result, dict)
        assert result.get("status") == "error" or "refus" in str(result).lower()


class TestResolvedLiteralEscaping:
    """Resolved plaintext is written the way FortiAnalyzer reads a literal (issue #164).

    ``==`` compares backslashes literally, ``like`` reads a doubled one as one
    and ``\\%`` / ``\\_`` as the characters, and a quote after a backslash
    never closes the literal. The url tail cipher carries every character used
    here, so the expected values are plaintext round trips.
    """

    def test_equals_writes_a_resolved_backslash_once(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mask_url_tail("value\\tail")

        assert unmasker.unmask_filter(f'url=="{token}"') == 'url=="value\\tail"'

    @pytest.mark.parametrize(
        ("template", "expected"),
        [
            ('url like "%{token}%"', 'url like "%a\\_b\\%c%"'),
            ("url like %{token}%", 'url like "%a\\_b\\%c%"'),
            ('url like "{token}"', 'url like "a\\_b\\%c"'),
        ],
        ids=["quoted", "bare", "no-wildcards"],
    )
    def test_like_escapes_the_plaintexts_own_wildcard_characters_for_a_whole_token(
        self, unmasker: ArgUnmasker, engine: FPEEngine, template: str, expected: str
    ):
        """When the whole value is one token, every ``%`` and ``_`` in the
        plaintext is the plaintext's own; ``like`` reads ``\\%`` and ``\\_`` as
        the characters (measured), a bare one as a wildcard."""
        token = engine.mask_url_tail("a_b%c")

        assert unmasker.unmask_filter(template.format(token=token)) == expected

    def test_equals_writes_the_plaintexts_wildcard_characters_as_they_are(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mask_url_tail("a_b%c")

        assert unmasker.unmask_filter(f'url=="{token}"') == 'url=="a_b%c"'

    def test_like_keeps_the_callers_wildcards_inside_the_pattern(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """The caller's own ``_`` and ``%`` inside the pattern are theirs to keep."""
        token = engine.mint("ip", "192.0.2.10")

        assert (
            unmasker.unmask_filter(f'msg like "%pre_/{token}/post%"')
            == 'msg like "%pre_/192.0.2.10/post%"'
        )

    @pytest.mark.parametrize(
        ("pattern", "expected"),
        [
            ("%100\\% {t}%", "%100\\% edge-fw-01%"),
            ("%a\\_b {t}%", "%a\\_b edge-fw-01%"),
            ("%{t} c:\\\\temp%", "%edge-fw-01 c:\\\\temp%"),
        ],
        ids=["escaped-percent", "escaped-underscore", "escaped-backslash"],
    )
    def test_like_keeps_the_callers_escapes_beside_an_embedded_token(
        self, unmasker: ArgUnmasker, engine: FPEEngine, pattern: str, expected: str
    ):
        """The caller wrote the pattern for ``like``, its backslashes
        included. Respelling the whole value doubled them, so ``\\%`` became
        a backslash and a wildcard (#187, the ``like`` half of #164)."""
        token = engine.mint("hostname", "edge-fw-01")

        out = unmasker.unmask_filter(f'msg like "{pattern.format(t=token)}"')

        assert out == f'msg like "{expected}"'

    def test_like_doubles_a_backslash_of_the_plaintext_beside_an_embedded_token(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mint("url_tail", "/a\\b")

        assert unmasker.unmask_filter(f'msg like "%see {token}%"') == 'msg like "%see /a\\\\b%"'

    def test_like_keeps_the_callers_escapes_and_doubles_a_plaintext_backslash(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """The caller's ``\\%`` stays as written and the value's backslash is
        doubled, each where it sits."""
        token = engine.mint("url_tail", "/a\\b")

        out = unmasker.unmask_filter(f'msg like "%100\\% {token}%"')

        assert out == 'msg like "%100\\% /a\\\\b%"'

    def test_like_writes_a_reassembled_url_as_resolved_beside_the_callers_escapes(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """A URL is put back together from its parts, an IPv6 host in
        brackets, and the caller's escape after the host stays as written."""
        token = engine.mint("ipv6", "2001:db8::1")

        out = unmasker.unmask_filter(f'url like "%http://{token}/a\\_b%"')

        assert out == 'url like "%http://[2001:db8::1]/a\\_b%"'

    def test_like_keeps_the_callers_wildcards_in_a_reassembled_url(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """Green before the fix too: the caller's ``_`` after an IPv6 host
        stays a wildcard."""
        token = engine.mint("ipv6", "2001:db8::1")

        out = unmasker.unmask_filter(f'url like "%http://{token}/a_b%"')

        assert out == 'url like "%http://[2001:db8::1]/a_b%"'

    @pytest.mark.parametrize(
        ("vtype", "plaintext", "template", "expected"),
        [
            (
                "username",
                "svc_backup",
                'msg like "%User {t} failed%"',
                'msg like "%User svc\\_backup failed%"',
            ),
            (
                "username",
                "svc_backup",
                '!(msg like "%User {t} failed%")',
                '!(msg like "%User svc\\_backup failed%")',
            ),
            (
                "hostname",
                "db_01",
                'hostname like "%branch.{t}%"',
                'hostname like "%branch.db\\_01%"',
            ),
            (
                "username",
                "svc_backup",
                'user like "%corp\\\\{t}%"',
                'user like "%corp\\\\svc\\_backup%"',
            ),
            ("url_tail", "/q?a=100%25", 'msg like "%see {t}%"', 'msg like "%see /q?a=100\\%25%"'),
            (
                "username",
                "svc_backup",
                'groupby1 like "%user:{t}%"',
                'groupby1 like "%user:svc\\_backup%"',
            ),
            (
                "domain",
                "_ldap.example.com",
                'hostname like "%{t}%"',
                'hostname like "%\\_ldap.example.com%"',
            ),
            (
                "email_local",
                "jane_doe@example.com",
                'user like "%{t}%"',
                'user like "%jane\\_doe@example.com%"',
            ),
            (
                "username",
                "svc_backup",
                'msg like "%{t} o_ {t}%"',
                'msg like "%svc\\_backup o_ svc\\_backup%"',
            ),
        ],
        ids=[
            "in-free-text",
            "in-free-text-negated",
            "after-a-name",
            "after-the-callers-backslash",
            "percent-in-free-text",
            "group-by",
            "whole-domain",
            "whole-email",
            "written-twice",
        ],
    )
    def test_like_escapes_the_plaintexts_own_wildcard_characters_in_its_place(
        self,
        unmasker: ArgUnmasker,
        engine: FPEEngine,
        vtype: str,
        plaintext: str,
        template: str,
        expected: str,
    ):
        """A value resolved inside a longer pattern, or from a token that is not
        written as a marker, is the plaintext's own as a whole token's is: a
        bare ``_`` matched any character and a bare ``%`` any run, so the
        pattern matched rows the caller did not ask for, and under ``!(...)``
        left out rows the caller wanted."""
        token = engine.mint(vtype, plaintext)

        assert unmasker.unmask_filter(template.format(t=token)) == expected

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            (
                "https://www.example.com/q?a_b=100%25",
                'url like "%https://www.example.com/q?a\\_b=100\\%25%"',
            ),
            ("http://[2001:db8::1]/q?a_b=1", 'url like "%http://[2001:db8::1]/q?a\\_b=1%"'),
            (
                "https://[2001:db8::1]:8443/x_y%20z",
                'url like "%https://[2001:db8::1]:8443/x\\_y\\%20z%"',
            ),
        ],
        ids=["named-host", "ipv6-host", "ipv6-host-and-port"],
    )
    def test_like_escapes_the_wildcard_characters_of_a_whole_masked_url(
        self, unmasker: ArgUnmasker, masker: OutputMasker, url: str, expected: str
    ):
        """A masked URL is resolved in parts and put back together, an IPv6
        host in brackets, so it is never one token. Its ``%`` and ``_`` are the
        URL's own all the same, and percent-encoding makes ``%`` common."""
        masked = masker.mask_result({"url": url})["url"]

        assert unmasker.unmask_filter(f'url like "%{masked}%"') == expected

    def test_like_spells_the_path_of_an_ipv6_url_in_its_place(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """The host comes back in brackets and the path is spelled for
        ``like`` where it sits: its backslash doubled, its ``_`` escaped."""
        host = engine.mint("ipv6", "2001:db8::1")
        tail = engine.mint("url_tail", "/a\\b_c")

        out = unmasker.unmask_filter(f'url like "%http://{host}/{tail}%"')

        assert out == 'url like "%http://[2001:db8::1]/a\\\\b\\_c%"'

    def test_like_tells_a_tokens_own_underscore_from_the_callers_wildcard(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """A token's payload can hold ``_``. That one goes with the token; the
        caller's ``_`` beside it stays a wildcard."""
        token = engine.mint("hostname", "db_01")
        assert "_" in token

        assert unmasker.unmask_filter(f'msg like "%o_ {token} now%"') == (
            'msg like "%o_ db\\_01 now%"'
        )

    def test_like_spells_each_part_of_a_group_by_value_in_its_place(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """Each part between the commas is resolved on its own, and the part
        as a whole holds the caller's ``_``: only the token in it is a piece."""
        token = engine.mint("username", "svc_backup")

        assert unmasker.unmask_filter(f'groupby1 like "%user:x_.{token},x_.{token}%"') == (
            'groupby1 like "%user:x_.svc\\_backup,x_.svc\\_backup%"'
        )

    @pytest.mark.parametrize(
        ("vtype", "plaintext", "pattern", "expected"),
        [
            ("username", "svc_backup", "%{t}\\_old%", "%svc\\_backup\\_old%"),
            ("username", "svc_backup", "%acct\\_ {t}%", "%acct\\_ svc\\_backup%"),
            ("url_tail", "/a\\b_c", "%x_ {t}%", "%x_ /a\\\\b\\_c%"),
        ],
        ids=["escape-after", "escape-before", "wildcard-beside-backslash"],
    )
    def test_like_spells_the_plaintext_in_its_place_beside_the_callers_own_syntax(
        self,
        unmasker: ArgUnmasker,
        engine: FPEEngine,
        vtype: str,
        plaintext: str,
        pattern: str,
        expected: str,
    ):
        """The caller's escapes and wildcards go out as written, and the
        plaintext is spelled for ``like`` where it sits: its backslash
        doubled, its ``%`` and ``_`` escaped."""
        token = engine.mint(vtype, plaintext)

        out = unmasker.unmask_filter(f'msg like "{pattern.format(t=token)}"')

        assert out == f'msg like "{expected}"'

    @pytest.mark.parametrize(
        ("template", "expected"),
        [
            ('msg like "% {t} %"', 'msg like "% svc\\_backup %"'),
            ('user like "% {t} %"', 'user like "% svc\\_backup %"'),
            ('groupby1 like "%user: {t}%"', 'groupby1 like "%user: svc\\_backup%"'),
            (
                'groupby1 like "%user:{t}, {t}%"',
                'groupby1 like "%user:svc\\_backup, svc\\_backup%"',
            ),
            (
                'groupby1 like "%user: {t},{t}%"',
                'groupby1 like "%user: svc\\_backup,svc\\_backup%"',
            ),
            (
                'groupby1 like "%user:{t} ,{t}%"',
                'groupby1 like "%user:svc\\_backup ,svc\\_backup%"',
            ),
        ],
        ids=[
            "free-text",
            "a-name",
            "group-by-colon",
            "group-by-comma",
            "one-place-of-two",
            "before-a-group-by-comma",
        ],
    )
    def test_like_keeps_the_callers_spaces_around_a_resolved_value(
        self, unmasker: ArgUnmasker, engine: FPEEngine, template: str, expected: str
    ):
        """The spaces are the caller's text: ``"% <token> %"`` asks for the
        value between spaces. Resolving reads a value without its outer
        spaces, and they were dropped, so the pattern matched the value
        glued to other text as well."""
        token = engine.mint("username", "svc_backup")

        assert unmasker.unmask_filter(template.format(t=token)) == expected

    def test_like_keeps_the_callers_spaces_around_a_masked_url(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        host = engine.mint("hostname", "www.example.com")
        tail = engine.mint("url_tail", "/q?a_b=1")

        out = unmasker.unmask_filter(f'url like "% https://{host}/{tail} %"')

        assert out == 'url like "% https://www.example.com/q?a\\_b=1 %"'

    def test_like_leaves_an_address_typed_in_clear_as_written(self, unmasker: ArgUnmasker):
        """An address field reads its value without the outer spaces. Nothing
        resolves here, so the pattern goes out as the caller wrote it, its
        spaces and its ``_`` wildcard included."""
        assert unmasker.unmask_filter('srcip like "% 192.0.2._ %"') == (
            'srcip like "% 192.0.2._ %"'
        )

    def test_like_keeps_the_wildcard_of_an_address_typed_in_clear_beside_a_token(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """Green before the fix too. The address typed in clear only loses its
        outer space when it is read, so it is not a piece, and the caller's
        ``_`` in it stays a wildcard. Known gap, named in the changelog: the
        space after the colon is still dropped here."""
        token = engine.mint("ipv4", "192.0.2.10")

        out = unmasker.unmask_filter(f'groupby1 like "%srcip: 192.0.2._,{token}%"')

        assert out == 'groupby1 like "%srcip:192.0.2._,192.0.2.10%"'

    def test_like_spells_the_path_after_an_ipv6_address_typed_in_clear(self, engine: FPEEngine):
        """With the v1 window closed, an address in brackets is the caller's
        own and is not a piece; the path token after it is."""
        unmasker = ArgUnmasker(FPEEngine(KEY, accept_v1_tokens=False))
        tail = engine.mint("url_tail", "/q?a_b=1")

        out = unmasker.unmask_filter(f'url like "%http://[2001:db8::1]/{tail}%"')

        assert out == 'url like "%http://[2001:db8::1]/q?a\\_b=1%"'

    @pytest.mark.parametrize("joint", ["-", ".", "~"], ids=["dash", "dot", "tilde"])
    def test_like_keeps_the_callers_underscore_after_a_token_and_a_joint(
        self, engine: FPEEngine, joint: str
    ):
        """A token and the caller's text joined by ``-``, ``.`` or ``~`` have
        the shape of one token as a whole, and all of it was escaped, the
        caller's ``_`` included. The pieces rebuild the value, so only the
        plaintext is escaped now. With the v1 window closed: with it open,
        the whole value is read as one v1 token."""
        unmasker = ArgUnmasker(FPEEngine(KEY, accept_v1_tokens=False))
        token = engine.mint("username", "svc_backup")

        out = unmasker.unmask_filter(f'msg like "%{token}{joint}a_b%"')

        assert out == f'msg like "%svc\\_backup{joint}a_b%"'

    def test_like_spells_a_token_shaped_value_whole_where_its_pieces_do_not_rebuild_it(
        self, engine: FPEEngine
    ):
        """Green before the fix too. Known gap, named in the changelog: the
        second copy of the token is glued to ``x`` and does not resolve, so
        the pieces do not rebuild the value, and the value has the shape of
        one token. All of it is escaped: the plaintext's ``_`` and the ``_``
        in the caller's copy of the token alike."""
        unmasker = ArgUnmasker(FPEEngine(KEY, accept_v1_tokens=False))
        token = engine.mint("hostname", "db_01")
        assert "_" in token

        copy = token.replace("_", "\\_")

        out = unmasker.unmask_filter(f'msg like "%{token}-{token}x%"')

        assert out == f'msg like "%db\\_01-{copy}x%"'

    @pytest.mark.parametrize(
        ("template", "expected"),
        [
            ('msg like "%\t{t}\t%"', 'msg like "%svc\\_backup%"'),
            ('srcip like "%\t192.0.2._\t%"', 'srcip like "%192.0.2._%"'),
        ],
        ids=["around-a-token", "around-an-address-typed-in-clear"],
    )
    def test_like_drops_the_callers_tabs_beside_the_wildcards_as_before(
        self, unmasker: ArgUnmasker, engine: FPEEngine, template: str, expected: str
    ):
        """Known gap, named in the changelog: only the caller's spaces are
        kept. A tab next to the wildcards is still dropped, as before; a tab
        that stays in the value with a token resolved there is a control
        character, which refuses the filter."""
        token = engine.mint("username", "svc_backup")

        assert unmasker.unmask_filter(template.format(t=token)) == expected

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            ("{tail}", 'url like "%https://my_host.example.com/a\\\\b_c%"'),
            ("a\\_b", 'url like "%https://my_host.example.com/a\\_b%"'),
        ],
        ids=["no-backslash-of-the-callers", "a-backslash-of-the-callers"],
    )
    def test_like_writes_a_url_its_pieces_do_not_rebuild_as_before(
        self, unmasker: ArgUnmasker, engine: FPEEngine, path: str, expected: str
    ):
        """Known gap, named in the changelog. The scheme of a URL is written
        back lower-cased, so a re-cased one does not rebuild from its pieces,
        and which ``%`` and ``_`` are whose cannot be told: the plaintext's
        ``_`` goes out bare here. Without a backslash of the caller's, the
        plaintext's backslash is still doubled; with one, the value is
        written as resolved."""
        host = engine.mint("hostname", "my_host.example.com")
        tail = engine.mint("url_tail", "/a\\b_c")

        out = unmasker.unmask_filter(f'url like "%HTTPS://{host}/{path.format(tail=tail)}%"')

        assert out == expected

    @pytest.mark.parametrize(
        ("field", "op", "value", "expected"),
        [
            ("msg", "contains", "User {t} failed", 'msg like "%User svc\\_backup failed%"'),
            ("msg", "not_contains", "User {t} failed", '!(msg like "%User svc\\_backup failed%")'),
            ("hostname", "contains", "branch.{h}", 'hostname like "%branch.db\\_01%"'),
            ("hostname", "not_contains", "branch.{h}", '!(hostname like "%branch.db\\_01%")'),
        ],
        ids=["free-text", "free-text-negated", "a-name", "a-name-negated"],
    )
    def test_contains_condition_writes_the_resolved_value_as_literal_text(
        self,
        unmasker: ArgUnmasker,
        engine: FPEEngine,
        field: str,
        op: str,
        value: str,
        expected: str,
    ):
        """Green before the fix too: a condition's value is literal text, so
        the plaintext's ``%`` and ``_`` were already escaped there."""
        from fortianalyzer_mcp.query.filters import compile_to_string

        user = engine.mint("username", "svc_backup")
        host = engine.mint("hostname", "db_01")
        condition = FilterCondition(field=field, op=op, value=value.format(t=user, h=host))

        sent, _ = compile_to_string([unmasker.unmask_filter_conditions(condition)], "traffic")

        assert sent == expected

    async def test_query_logs_sends_the_callers_escapes_as_written(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path, engine: FPEEngine
    ):
        import os

        import fortianalyzer_mcp.server as server_module
        from tests.test_masking_argument_echo import PermissiveClient, _masked_server

        if os.environ.get("FAZ_TOOL_MODE") == "dynamic":
            pytest.skip("reads the full-mode tool set off the shared server")
        sent: list[Any] = []

        class Recording(PermissiveClient):
            async def logsearch_start(self, *args: Any, **kwargs: Any) -> dict:
                sent.append(kwargs.get("filter"))
                return {"tid": 4242}

        _, sweep = _masked_server(monkeypatch, tmp_path, mask_device_identity=False)
        monkeypatch.setattr(server_module, "faz_client", Recording())
        token = engine.mint("hostname", "edge-fw-01")

        out = await sweep.tools["query_logs"](
            time_range="2024-01-01 00:00:00|2024-01-02 00:00:00",
            filter=f'msg like "%100\\% {token}%"',
        )

        assert out["status"] == "success", out
        assert sent == ['msg like "%100\\% edge-fw-01%"']

    @pytest.mark.parametrize(
        ("plaintext", "pattern", "expected"),
        [
            ("/files/report-q3", "%100\\% {t}%", 'msg like "%100\\% /files/report-q3%"'),
            ("/files\\report-q3", "%100\\% {t}%", 'msg like "%100\\% /files\\\\report-q3%"'),
            ("/files/report-q3", "%c:\\\\temp {t}%", 'msg like "%c:\\\\temp /files/report-q3%"'),
            (
                "/files\\report-q3",
                "%c:\\\\temp {t}%",
                'msg like "%c:\\\\temp /files\\\\report-q3%"',
            ),
        ],
        ids=["escaped-percent", "escaped-percent-value-backslash", "escaped-backslash", "both"],
    )
    async def test_query_logs_spells_the_value_in_place_beside_the_callers_escapes(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path,
        engine: FPEEngine,
        plaintext: str,
        pattern: str,
        expected: str,
    ):
        """The caller's own escapes beside an embedded token go out as written,
        and a backslash of the value is doubled in its place."""
        import os

        import fortianalyzer_mcp.server as server_module
        from tests.test_masking_argument_echo import PermissiveClient, _masked_server

        if os.environ.get("FAZ_TOOL_MODE") == "dynamic":
            pytest.skip("reads the full-mode tool set off the shared server")
        sent: list[Any] = []

        class Recording(PermissiveClient):
            async def logsearch_start(self, *args: Any, **kwargs: Any) -> dict:
                sent.append(kwargs.get("filter"))
                return {"tid": 4242}

        _, sweep = _masked_server(monkeypatch, tmp_path, mask_device_identity=False)
        monkeypatch.setattr(server_module, "faz_client", Recording())
        token = engine.mint("url_tail", plaintext)

        out = await sweep.tools["query_logs"](
            time_range="2024-01-01 00:00:00|2024-01-02 00:00:00",
            filter=f'msg like "{pattern.format(t=token)}"',
        )

        assert out["status"] == "success", out
        assert sent == [expected]

    @pytest.mark.parametrize(
        ("vtype", "plaintext", "pattern", "expected"),
        [
            (
                "username",
                "svc_backup",
                "%User {t} failed%",
                'msg like "%User svc\\_backup failed%"',
            ),
            ("username", "svc_backup", "%pre_ {t}\\_old%", 'msg like "%pre_ svc\\_backup\\_old%"'),
            ("username", "svc_backup", "% {t} %", 'msg like "% svc\\_backup %"'),
            (
                "url_tail",
                "/files\\report_q3",
                "%c:\\\\temp {t}%",
                'msg like "%c:\\\\temp /files\\\\report\\_q3%"',
            ),
        ],
        ids=["plaintext-underscore", "beside-the-callers-syntax", "spaces", "backslashes"],
    )
    @pytest.mark.parametrize("fails", [False, True], ids=["answered", "appliance-error"])
    async def test_query_logs_spells_the_value_in_place_and_echoes_the_callers_token(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path,
        engine: FPEEngine,
        vtype: str,
        plaintext: str,
        pattern: str,
        expected: str,
        fails: bool,
    ):
        """The filter sent spells the value for ``like`` in its place. What the
        answer echoes is the caller's token, also where the appliance quotes
        the filter it was sent in an error: the escaped spelling of the value
        is found inside the longer pattern."""
        import os

        import fortianalyzer_mcp.server as server_module
        from fortianalyzer_mcp.utils.validation import like_spelling
        from tests.test_masking_argument_echo import PermissiveClient, _masked_server

        if os.environ.get("FAZ_TOOL_MODE") == "dynamic":
            pytest.skip("reads the full-mode tool set off the shared server")
        sent: list[Any] = []

        class Recording(PermissiveClient):
            async def logsearch_start(self, *args: Any, **kwargs: Any) -> dict:
                sent.append(kwargs.get("filter"))
                if fails:
                    raise RuntimeError(f"filter rejected: {kwargs.get('filter')}")
                return {"tid": 4242}

        _, sweep = _masked_server(monkeypatch, tmp_path, mask_device_identity=False)
        monkeypatch.setattr(server_module, "faz_client", Recording())
        token = engine.mint(vtype, plaintext)
        caller = f'msg like "{pattern.format(t=token)}"'

        out = await sweep.tools["query_logs"](
            time_range="2024-01-01 00:00:00|2024-01-02 00:00:00", filter=caller
        )

        assert sent == [expected]
        if fails:
            assert out["status"] == "error", out
            assert token in out["message"]
            assert plaintext not in out["message"]
            assert like_spelling(plaintext) not in out["message"]
        else:
            assert out["status"] == "success", out
            assert out["filter"] == caller

    @pytest.mark.parametrize(
        ("template", "plaintext", "expected"),
        [
            ('url=="{token}"', 'a"b', "url=='a\"b'"),
            ('url like "%{token}%"', 'a"b', "url like '%a\"b%'"),
            ("url=='{token}'", "a'b", 'url=="a\'b"'),
            ("url=={token}", 'a"b', "url=='a\"b'"),
        ],
        ids=["equals-to-single", "like-to-single", "equals-to-double", "bare-to-single"],
    )
    def test_a_resolved_quote_switches_the_literal_to_the_other_quote_character(
        self,
        unmasker: ArgUnmasker,
        engine: FPEEngine,
        template: str,
        plaintext: str,
        expected: str,
    ):
        """There is no escape for a quote, so the literal takes the quote
        character the value does not contain, and the value compares as itself."""
        token = engine.mask_url_tail(plaintext)

        assert unmasker.unmask_filter(template.format(token=token)) == expected

    @pytest.mark.parametrize(
        "template",
        ['url=="{token}"', 'url!="{token}"', "url=={token}"],
        ids=["quoted", "quoted-not-equals", "bare"],
    )
    def test_a_plaintext_holding_both_quote_characters_refuses_the_filter(
        self, unmasker: ArgUnmasker, engine: FPEEngine, template: str
    ):
        token = engine.mask_url_tail('it\'s "x"')

        with pytest.raises(ValidationError, match="quote"):
            unmasker.unmask_filter(template.format(token=token))

    def test_a_refusal_reaches_the_tool_call(self, unmasker: ArgUnmasker, engine: FPEEngine):
        """``unmask_args`` is what the tool wrapper runs; a refused filter must
        fail the call rather than send the token."""
        token = engine.mask_url_tail("value\\")

        with pytest.raises(ValidationError, match="backslash"):
            unmasker.unmask_args({"filter": f'url=="{token}"', "limit": 5})

    @pytest.mark.parametrize("op", ["like", "LIKE"])
    def test_like_doubles_a_resolved_backslash_in_either_case(
        self, unmasker: ArgUnmasker, engine: FPEEngine, op: str
    ):
        token = engine.mask_url_tail("value\\tail")

        assert unmasker.unmask_filter(f'url {op} "%{token}%"') == f'url {op} "%value\\\\tail%"'

    @pytest.mark.parametrize(
        "template",
        [
            'url=="{token}"',
            "url=='{token}'",
            'url!="{token}"',
            'url like "{token}"',
            "url like '{token}'",
            "url=={token}",
            "url!={token}",
        ],
        ids=[
            "double-equals",
            "single-equals",
            "double-not-equals",
            "double-like",
            "single-like",
            "bare",
            "bare-not-equals",
        ],
    )
    @pytest.mark.parametrize("plaintext", ["value\\", "value\\\\"], ids=["one", "two"])
    def test_a_plaintext_ending_in_a_backslash_refuses_the_filter(
        self, unmasker: ArgUnmasker, engine: FPEEngine, template: str, plaintext: str
    ):
        """Written back, the closing quote would follow a backslash, however
        many precede it, and the literal would run on into the next clause.
        Leaving the token would match nothing, which under ``!=`` returns
        every row, so the whole filter is refused instead."""
        token = engine.mask_url_tail(plaintext)

        with pytest.raises(ValidationError, match="backslash"):
            unmasker.unmask_filter(template.format(token=token))

    def test_like_with_a_trailing_wildcard_takes_a_trailing_backslash(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mask_url_tail("value\\")

        assert unmasker.unmask_filter(f'url like "%{token}%"') == 'url like "%value\\\\%"'

    def test_bare_token_with_a_quote_resolves_in_single_quotes(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mask_url_tail('a"b')

        assert unmasker.unmask_filter(f"url=={token}") == "url=='a\"b'"

    @pytest.mark.parametrize("op", ["==", "!="])
    @pytest.mark.parametrize("plaintext", ["/a ", " /a", "/a b "], ids=["trail", "lead", "both"])
    def test_bare_token_keeps_the_plaintexts_own_spaces(
        self, unmasker: ArgUnmasker, engine: FPEEngine, op: str, plaintext: str
    ):
        """A bare token is quoted on the way out, as a caller's quoted one is,
        and its plaintext is not stripped: ``url!="/a"`` for a stored
        ``"/a "`` would return the very rows the caller excluded."""
        token = engine.mask_url_tail(plaintext)

        assert unmasker.unmask_filter(f"url{op}{token} and action==deny") == (
            f'url{op}"{plaintext}" and action==deny'
        )

    @pytest.mark.parametrize(
        ("template", "expected"),
        [
            ("url like %{token}%", 'url like "%value\\\\tail%"'),
            ("url like {token}%", 'url like "value\\\\tail%"'),
            ("url like %{token}", 'url like "%value\\\\tail"'),
            ("url like {token}", 'url like "value\\\\tail"'),
        ],
        ids=["both", "trailing", "leading", "none"],
    )
    def test_bare_like_keeps_the_callers_wildcard_placement(
        self, unmasker: ArgUnmasker, engine: FPEEngine, template: str, expected: str
    ):
        token = engine.mask_url_tail("value\\tail")

        assert unmasker.unmask_filter(template.format(token=token)) == expected

    def test_a_recased_whole_token_still_escapes_its_wildcards(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """The marker matches case-insensitively when the token resolves, so it
        must when deciding the value was one token: ``db_01`` as a bare
        ``_`` would match ``dbX01`` too, and under ``!(...)`` exclude it."""
        token = engine.mint("hostname", "db_01")
        marker, rest = token.split("-", 1)
        recased = f"{marker.upper()}-{rest}"

        assert unmasker.unmask_filter(f'hostname like "%{recased}%"') == (
            'hostname like "%db\\_01%"'
        )

    def test_bare_like_pattern_is_written_for_like(self, unmasker: ArgUnmasker, engine: FPEEngine):
        """An unquoted ``like`` pattern is quoted on the way out, and its
        plaintext is written for ``like``, not for ``==``: the doubled
        backslash is what matches one stored backslash."""
        token = engine.mask_url_tail("value\\")

        assert unmasker.unmask_filter(f"url like %{token}%") == 'url like "%value\\\\%"'


class TestLiteralsReadByTheMeasuredRule:
    """A quoted literal ends where the appliance ends it (issue #164).

    Measured on 7.6.8 and 8.0.2: the same quote closes a literal unless a
    backslash precedes it, however many backslashes there are; the other
    quote character is inert inside it. The clause regex reads a literal that
    way, so a token inside such a literal resolves as part of the value, and
    a clause after such a literal is still found. Clause-shaped text inside a
    literal that no clause precedes is the caller's value and is left alone.
    """

    def test_a_token_inside_a_literal_holding_the_other_quote_resolves(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mint("ip", "192.0.2.10")

        assert (
            unmasker.unmask_filter(f'msg=="it\'s from {token}" and action==accept')
            == 'msg=="it\'s from 192.0.2.10" and action==accept'
        )

    def test_a_token_in_such_a_literal_resolves_under_not_equals(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """Left in place, the token would match nothing and ``!=`` would
        return every row."""
        token = engine.mint("ip", "192.0.2.10")

        assert (
            unmasker.unmask_filter(f'msg!="it\'s from {token}"') == 'msg!="it\'s from 192.0.2.10"'
        )

    @pytest.mark.parametrize("run", [1, 2, 4], ids=["one", "two", "four"])
    @pytest.mark.parametrize("quote", ['"', "'"], ids=["double", "single"])
    def test_a_quote_after_a_backslash_does_not_end_the_literal(
        self, unmasker: ArgUnmasker, engine: FPEEngine, quote: str, run: int
    ):
        """The literal runs on past the backslash-quote, so the token after it
        is still inside the value and resolves there."""
        token = engine.mint("ip", "192.0.2.10")
        backslashes = chr(92) * run
        expression = f"msg=={quote}a{backslashes}{quote} from {token}{quote}"

        result = unmasker.unmask_filter(expression)

        assert result.startswith("msg==")
        assert result.endswith("192.0.2.10" + result[5])
        assert f"a{backslashes}{quote} from 192.0.2.10" in result

    def test_the_stored_reason_value_in_double_quotes_compiles_to_the_measured_spelling(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """The #164 opening case: a caller literal with a backslash before each
        quote and a masked address inside. The resolved literal switches to
        single quotes, which is the spelling measured to return the row."""
        token = engine.mint("ip", "192.0.2.10")
        expression = (
            f'reason=="Server {token} replied \\"non-existing domain\\"" and subtype==wireless'
        )

        assert unmasker.unmask_filter(expression) == (
            "reason=='Server 192.0.2.10 replied \\\"non-existing domain\\\"' and subtype==wireless"
        )

    @pytest.mark.parametrize(
        "literal",
        ['"can\'t set user="', '"a\\\\" user="'],
        ids=["other-quote-inside", "backslash-quote-inside"],
    )
    def test_a_clause_after_a_literal_the_old_regex_could_not_read_resolves(
        self, unmasker: ArgUnmasker, engine: FPEEngine, literal: str
    ):
        """Before, the regex took clause-shaped text inside the literal as a
        clause and the literal's closing quote as that clause's opening one,
        so the real ``url!=`` clause was swallowed and its token sent as
        written, which under ``!=`` returns every row."""
        token = engine.mask_url_tail("some value")
        expression = f'msg=={literal} or url!={token} and action=="deny"'

        assert (
            unmasker.unmask_filter(expression)
            == f'msg=={literal} or url!="some value" and action=="deny"'
        )

    def test_clause_shaped_text_inside_a_literal_no_clause_precedes_is_left_alone(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        """Such a literal is still a literal; resolving the clause-shaped text
        inside it would write quotes into it."""
        token = engine.mask_url_tail("some value")
        expression = f'"it\'s url=={token}" and action==accept'

        assert unmasker.unmask_filter(expression) == expression

    def test_a_clause_after_such_a_literal_still_resolves(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ):
        token = engine.mask_url_tail("some value")

        assert (
            unmasker.unmask_filter(f'"it\'s" and url=={token}') == '"it\'s" and url=="some value"'
        )


class TestWhatIsRecordedForACall:
    """The record the output side works from: real value -> the text sent."""

    def test_a_whole_token_is_one_entry(self, unmasker: ArgUnmasker, engine: FPEEngine) -> None:
        token = engine.mint("hostname", "edge-fw-01")

        with recording_resolved_values() as record:
            unmasker.unmask_args({"device": token})

        assert record == {"edge-fw-01": token}

    def test_each_token_inside_a_longer_value_has_its_own_entry(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ) -> None:
        """Beside the whole value, so that an echo of one part of it can be
        put back as the token that part came from."""
        host = engine.mint("hostname", "edge-fw-01")
        user = engine.mint("username", "jsmith")

        with recording_resolved_values() as record:
            out = unmasker.unmask_args({"device": f"core[{host}] for {user}"})

        assert out == {"device": "core[edge-fw-01] for jsmith"}
        assert record == {
            "core[edge-fw-01] for jsmith": f"core[{host}] for {user}",
            "edge-fw-01": host,
            "jsmith": user,
        }

    def test_a_token_inside_a_filter_literal_has_its_own_entry(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ) -> None:
        host = engine.mint("hostname", "edge-fw-01")

        with recording_resolved_values() as record:
            unmasker.unmask_args({"filter": f'msg like "%link down on {host} port1%"'})

        assert record["edge-fw-01"] == host

    def test_the_host_and_the_tail_of_a_url_have_their_own_entries(
        self, unmasker: ArgUnmasker, masker: OutputMasker
    ) -> None:
        real = "https://portal.example.com/login/step2"
        token = masker.mask_result({"url": real})["url"]
        host_token, _, tail_token = token.removeprefix("https://").partition("/")

        with recording_resolved_values() as record:
            unmasker.unmask_args({"url": token})

        assert record == {
            real: token,
            "portal.example.com": host_token,
            "/login/step2": f"/{tail_token}",
        }

    def test_a_value_is_recorded_without_its_outer_whitespace(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ) -> None:
        """A tool strips an argument before it quotes it, and the output side
        looks for the recorded value as it stands."""
        host = engine.mint("hostname", "edge-fw-01")

        with recording_resolved_values() as record:
            unmasker.unmask_args({"device": f"  core.{host}  "})

        assert record == {"core.edge-fw-01": f"core.{host}", "edge-fw-01": host}

    def test_a_value_without_a_token_records_nothing(self, unmasker: ArgUnmasker) -> None:
        with recording_resolved_values() as record:
            unmasker.unmask_args({"device": "core[edge-fw-01]", "url": "https://example.com/a"})

        assert record == {}


class TestValueResolvedForACallIsMaskedOnTheWayOut:
    """What the wrapper resolved for a call goes back out as the caller's token.

    A tool echoes what it was called with: the filter it sent, an error that
    names the value. Pass 2 only knew the values the RESULT carried under a
    typed key, so a count, an empty page or a projection that left the field
    out returned the plaintext of the token the caller had just sent.
    Measured on a deployed 2.16.1: ``count_only`` with ``qname==<token>``
    answered with ``filter: qname==<the real name>``.
    """

    @pytest.fixture
    def tools(self, monkeypatch: pytest.MonkeyPatch) -> dict:
        from mcp.server.mcpserver import MCPServer

        from fortianalyzer_mcp.tool_annotations import READ_ONLY

        monkeypatch.setenv("FAZ_MASKING_KEY", KEY)
        mcp = MCPServer("test")
        install_masking(mcp)
        seen: dict[str, object] = {}

        @mcp.tool(annotations=READ_ONLY)
        async def count_rows(filter: str | None = None, filters: list | None = None) -> dict:
            """A count: echoes the filter it sent and returns no rows."""
            seen["filter"] = filter
            seen["filters"] = filters
            sent = filter
            if filters:
                sent = " and ".join(f"{c['field']}=={c['value']}" for c in filters)
            return {"status": "success", "total": 4, "filter": sent}

        @mcp.tool(annotations=READ_ONLY)
        async def find_user(user: str) -> dict:
            """A lookup that fails and names what it looked for."""
            seen["user"] = user
            return {"status": "error", "message": f"No end-user named '{user}'"}

        @mcp.tool(annotations=READ_ONLY)
        async def first_clause(filter: str) -> dict:
            """A tool that reports one clause of the filter, not the filter."""
            return {"status": "success", "pivot": filter.split(" and ")[0]}

        @mcp.tool(annotations=READ_ONLY)
        async def check_queue(queue: str) -> dict:
            """A validator that takes its argument apart and quotes each part."""
            import re

            parts = [f"'{part}'" for part in re.split(r"[\[\]\s]+", queue) if part]
            return {"status": "error", "message": f"Invalid queue, read as {', '.join(parts)}"}

        @mcp.tool(annotations=READ_ONLY)
        async def check_site(url: str) -> dict:
            """A refusal that names the host of a URL and its path, apart."""
            from urllib.parse import urlsplit

            parts = urlsplit(url)
            return {
                "status": "error",
                "message": f"no route to host '{parts.hostname}' for path '{parts.path}'",
            }

        @mcp.tool(annotations=READ_ONLY)
        def count_rows_sync(filter: str) -> dict:
            """The same count as a plain function: the wrapper has two paths."""
            return {"status": "success", "total": 4, "filter": filter}

        return {
            "check_queue": check_queue,
            "check_site": check_site,
            "count_rows": count_rows,
            "count_rows_sync": count_rows_sync,
            "first_clause": first_clause,
            "find_user": find_user,
            "seen": seen,
        }

    @pytest.mark.parametrize(
        ("field", "vtype", "real"),
        [
            ("qname", "domain", "portal.example.com"),
            ("user", "username", "jsmith"),
            ("srcname", "hostname", "workstation-14"),
            ("srcip", "ip", "2001:db8::14"),
        ],
    )
    async def test_the_filter_echo_of_a_count_carries_the_token(
        self, tools: dict, engine: FPEEngine, field: str, vtype: str, real: str
    ) -> None:
        token = engine.mint(vtype, real)

        result = await tools["count_rows"](filter=f'{field}=="{token}"')

        assert real in str(tools["seen"]["filter"])  # the tool searched for the real value
        assert real not in result["filter"]
        assert token in result["filter"]

    async def test_an_unquoted_clause_value_is_masked_too(
        self, tools: dict, engine: FPEEngine
    ) -> None:
        token = engine.mint("domain", "portal.example.com")

        result = await tools["count_rows"](filter=f"qname=={token} and action==pass")

        assert "portal.example.com" not in result["filter"]
        assert result["filter"] == f"qname=={token} and action==pass"

    async def test_a_value_too_short_to_look_for_in_prose_is_masked_in_the_echoed_filter(
        self, tools: dict, engine: FPEEngine
    ) -> None:
        """Pass 2 does not look for a three-letter value inside free text,
        but the filter the tool was given is echoed whole."""
        token = engine.mint("username", "bob")

        result = await tools["count_rows"](filter=f'user=="{token}" and action==deny')

        assert tools["seen"]["filter"] == 'user=="bob" and action==deny'
        assert result["filter"] == f'user=="{token}" and action==deny'

    async def test_a_structured_condition_is_masked_in_the_compiled_echo(
        self, tools: dict, engine: FPEEngine
    ) -> None:
        token = engine.mint("domain", "portal.example.com")

        result = await tools["count_rows"](filters=[{"field": "qname", "op": "eq", "value": token}])

        assert "portal.example.com" not in result["filter"]
        assert token in result["filter"]

    async def test_an_error_that_names_the_value_carries_the_token(
        self, tools: dict, engine: FPEEngine
    ) -> None:
        token = engine.mint("username", "jsmith")

        result = await tools["find_user"](user=token)

        assert tools["seen"]["user"] == "jsmith"
        assert "jsmith" not in result["message"]
        assert token in result["message"]

    @pytest.mark.parametrize(
        ("vtype", "real"),
        [
            ("hostname", "edge-fw-01.example.net"),
            ("username", "jsmith"),
            ("ip", "192.0.2.102"),
            ("ip", "2001:db8::102"),
            ("mac", "00:00:5e:00:53:01"),
        ],
    )
    @pytest.mark.parametrize("shape", ["core[{}]", "{}[core", "core {} east"])
    async def test_one_part_of_a_longer_value_quoted_back_carries_the_token(
        self, tools: dict, engine: FPEEngine, vtype: str, real: str, shape: str
    ) -> None:
        """A token inside a longer value was recorded only with the whole
        value, so an error that quoted one part of it held the plaintext."""
        token = engine.mint(vtype, real)

        result = await tools["check_queue"](queue=shape.format(token))

        assert real not in result["message"]
        assert token in result["message"]

    async def test_the_host_and_the_path_of_a_url_quoted_apart_carry_their_tokens(
        self, tools: dict, masker: OutputMasker
    ) -> None:
        real = "https://portal.example.com/login/step2"
        token = masker.mask_result({"logs": [{"url": real}]})["logs"][0]["url"]

        result = await tools["check_site"](url=token)

        assert "portal.example.com" not in result["message"]
        assert "step2" not in result["message"]

    async def test_one_call_does_not_mask_for_the_next(
        self, tools: dict, engine: FPEEngine
    ) -> None:
        """The resolved values belong to one call: a name the next caller
        types is that caller's own text and is echoed as typed."""
        token = engine.mint("domain", "portal.example.com")
        await tools["count_rows"](filter=f'qname=="{token}"')

        typed = 'msg like "%portal.example.com%"'
        result = await tools["count_rows"](filter=typed)

        assert result["filter"] == typed

    def test_a_tool_that_is_a_plain_function_is_covered_too(
        self, tools: dict, engine: FPEEngine
    ) -> None:
        token = engine.mint("domain", "portal.example.com")

        result = tools["count_rows_sync"](filter=f'qname=="{token}"')

        assert result["filter"] == f'qname=="{token}"'

    async def test_a_url_clause_is_masked_as_one_value(
        self, tools: dict, masker: OutputMasker
    ) -> None:
        """A URL is resolved host and tail apart; the echo holds it whole."""
        real = "https://portal.example.com/login/step2"
        token = masker.mask_result({"logs": [{"url": real}]})["logs"][0]["url"]
        assert "portal.example.com" not in token

        result = await tools["count_rows"](filter=f'url=="{token}"')

        assert real in str(tools["seen"]["filter"])
        assert "portal.example.com" not in result["filter"]
        assert "step2" not in result["filter"]

    async def test_a_url_clause_is_masked_when_only_that_clause_is_echoed(
        self, tools: dict, masker: OutputMasker
    ) -> None:
        real = "https://portal.example.com/login/step2"
        token = masker.mask_result({"logs": [{"url": real}]})["logs"][0]["url"]

        result = await tools["first_clause"](filter=f'url=="{token}" and action==pass')

        assert result["pivot"] == f'url=="{token}"'

    async def test_the_rest_of_the_filter_is_echoed_as_sent(
        self, tools: dict, engine: FPEEngine
    ) -> None:
        """A longer word that starts with the resolved value, and a wildcard
        in front of hex letters, are the caller's own text."""
        token = engine.mint("username", "administrator")
        sent = f'user=="{token}" and msg like "%administrator-backup%" and app like "%dead%"'

        result = await tools["count_rows"](filter=sent)

        assert result["filter"] == sent

    async def test_a_filter_without_tokens_is_echoed_as_sent(self, tools: dict) -> None:
        result = await tools["count_rows"](filter='action=="deny" and dstport==443')

        assert result["filter"] == 'action=="deny" and dstport==443'


#: Issue #180. One address per family, documentation ranges only.
TYPED_ADDRESS = {
    "ipv4": "198.51.100.7",
    "ipv6": "2001:db8::7",
    "mac": "00:00:5e:00:53:07",
}

#: Every way an unmarked address reaches ``ArgUnmasker._unmask_by_type``,
#: written as the keyword arguments of the tool call that takes it there:
#: the address family, then the call built around one address.
UNMARKED_ROUTES = [
    pytest.param("ipv4", lambda a: {"srcip": a}, id="scalar argument"),
    pytest.param("ipv6", lambda a: {"srcip": a}, id="IPv6 scalar argument"),
    pytest.param("mac", lambda a: {"srcmac": a}, id="MAC scalar argument"),
    pytest.param("ipv4", lambda a: {"endpoint": a}, id="address-or-name argument"),
    pytest.param("ipv4", lambda a: {"ipaddr": f"{a},{a}"}, id="comma-joined argument"),
    pytest.param("ipv4", lambda a: {"dstip": [a]}, id="list argument"),
    pytest.param("ipv4", lambda a: {"filter": f"srcip=={a}"}, id="raw filter clause"),
    pytest.param(
        "ipv4", lambda a: {"filter": f'srcip=="{a}" and action==deny'}, id="quoted filter clause"
    ),
    pytest.param("ipv4", lambda a: {"filter": f"srcip!={a}"}, id="!= filter clause"),
    pytest.param("ipv4", lambda a: {"filter": f'srcip like "%{a}%"'}, id="like filter clause"),
    pytest.param("ipv6", lambda a: {"filter": f"srcip=={a}"}, id="IPv6 filter clause"),
    pytest.param("mac", lambda a: {"filter": f"srcmac=={a}"}, id="MAC filter clause"),
    pytest.param(
        "ipv4",
        lambda a: {"filters": [{"field": "srcip", "op": "eq", "value": a}]},
        id="structured condition",
    ),
    pytest.param(
        "ipv4",
        lambda a: {"filters": [{"field": "source_ip", "op": "ne", "value": a}]},
        id="structured condition under an alias",
    ),
    pytest.param(
        "ipv4",
        lambda a: {"filters": [{"field": "srcip", "op": "in", "value": [a]}]},
        id="structured condition with a list",
    ),
    pytest.param(
        "mac",
        lambda a: {"filters": [{"field": "srcmac", "op": "eq", "value": a}]},
        id="MAC structured condition",
    ),
    pytest.param(
        "ipv4",
        lambda a: {"filters": [FilterCondition(field="srcip", op="eq", value=a)]},
        id="structured condition as the model a tool declares",
    ),
    pytest.param("ipv4", lambda a: {"groupby1": f"srcip:{a}"}, id="group-by argument"),
    pytest.param(
        "ipv4", lambda a: {"filter": f'groupby1=="srcip:{a}"'}, id="group-by filter clause"
    ),
    pytest.param("ipv4", lambda a: {"url": f"http://{a}:8080/admin?x=1"}, id="url argument"),
    pytest.param("ipv4", lambda a: {"filter": f'url=="http://{a}/admin"'}, id="url filter clause"),
    pytest.param("ipv6", lambda a: {"url": f"http://[{a}]/admin"}, id="IPv6 url argument"),
    pytest.param(
        "ipv4",
        lambda a: {"params": {"srcip": a, "filter": f"dstip=={a}"}},
        id="nested params",
    ),
]

#: A marked token of each kind, on a route of each kind: the minting type,
#: the real value, then the call built around the token.
MARKED_ROUTES = [
    pytest.param("ip", "198.51.100.7", lambda t: {"srcip": t}, id="ip4 scalar argument"),
    pytest.param("ip", "2001:db8::7", lambda t: {"filter": f"srcip=={t}"}, id="ip6 filter clause"),
    pytest.param(
        "mac",
        "00:00:5e:00:53:07",
        lambda t: {"filters": [{"field": "srcmac", "op": "eq", "value": t}]},
        id="mac structured condition",
    ),
    pytest.param(
        "ip", "198.51.100.7", lambda t: {"url": f"http://{t}:8080/admin?x=1"}, id="ip4 url host"
    ),
    pytest.param("hostname", "workstation-14", lambda t: {"srcname": t}, id="host argument"),
    pytest.param(
        "domain",
        "portal.example.com",
        lambda t: {"filter": f'qname=="{t}"'},
        id="domain filter clause",
    ),
    pytest.param(
        "username",
        "jsmith",
        lambda t: {"filters": [{"field": "user", "op": "eq", "value": t}]},
        id="user structured condition",
    ),
]


def _as_v1_token(engine: FPEEngine, family: str) -> str:
    """The family's address as 2.13 masked it: another bare address, no marker."""
    address = TYPED_ADDRESS[family]
    return engine.mask_mac(address) if family == "mac" else engine.mask_ip(address)


class TestTypedAddressAndTheV1Window:
    """An address the caller types is a token only while the v1 window is open.

    Issue #180. A v1 IP or MAC token was a bare address with no marker, so
    an unmarked value in an IP/MAC field was decrypted as one whatever the
    window said: a caller who typed ``srcip==198.51.100.7`` had the query run
    for a different address, with ``status: success`` and the filter echoed
    as typed. Measured live on 7.6.7 with the window closed: three addresses
    gave 8018, 5967 and 735 rows by token and 0 rows each when typed.

    Decided on the issue: with ``FAZ_MASKING_ACCEPT_V1_TOKENS`` false, the
    default, an unmarked address goes to FortiAnalyzer as typed, and the old
    resolution is kept only while the window is open. A marked token
    resolves in both states.
    """

    @pytest.fixture
    def window(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> Iterator[Callable[..., tuple[Any, dict[str, Any]]]]:
        """Build a read-only tool behind ``install_masking``, window as asked.

        The window is set the way a deployment sets it, through the
        environment. ``get_settings`` is cached, so the cache is dropped
        before each build and again once the test is over.
        """
        from mcp.server.mcpserver import MCPServer

        import fortianalyzer_mcp.utils.config as config
        from fortianalyzer_mcp.tool_annotations import READ_ONLY

        def build(*, accept_v1: bool) -> tuple[Any, dict[str, Any]]:
            monkeypatch.setenv("FAZ_MASKING_KEY", KEY)
            monkeypatch.setenv("FAZ_MASKING_ACCEPT_V1_TOKENS", "true" if accept_v1 else "false")
            config.get_settings.cache_clear()
            mcp = MCPServer("test")
            install_masking(mcp)
            seen: dict[str, Any] = {}

            @mcp.tool(annotations=READ_ONLY)
            async def search(
                srcip: str | None = None,
                srcmac: str | None = None,
                srcname: str | None = None,
                endpoint: str | None = None,
                ipaddr: str | None = None,
                dstip: list | None = None,
                groupby1: str | None = None,
                url: str | None = None,
                filter: str | None = None,
                filters: list | None = None,
                params: dict | None = None,
            ) -> dict:
                """A reader: keeps what its body was handed and echoes the filter."""
                handed = {
                    "srcip": srcip,
                    "srcmac": srcmac,
                    "srcname": srcname,
                    "endpoint": endpoint,
                    "ipaddr": ipaddr,
                    "dstip": dstip,
                    "groupby1": groupby1,
                    "url": url,
                    "filter": filter,
                    "filters": filters,
                    "params": params,
                }
                # What the tool body observes is what FortiAnalyzer is asked for.
                seen.update({name: value for name, value in handed.items() if value is not None})
                return {
                    "status": "success",
                    "filter": filter,
                    "logs": [{"srcip": srcip}] if srcip else [],
                }

            return search, seen

        yield build
        config.get_settings.cache_clear()

    @pytest.mark.parametrize(("family", "call"), UNMARKED_ROUTES)
    async def test_window_closed_a_typed_address_reaches_the_tool_as_typed(
        self,
        window: Callable[..., tuple[Any, dict[str, Any]]],
        family: str,
        call: Callable[[str], dict[str, Any]],
    ) -> None:
        search, seen = window(accept_v1=False)
        sent = call(TYPED_ADDRESS[family])

        await search(**sent)

        assert seen == sent

    @pytest.mark.parametrize(("family", "call"), UNMARKED_ROUTES)
    async def test_window_closed_a_v1_token_is_an_address_like_any_other(
        self,
        window: Callable[..., tuple[Any, dict[str, Any]]],
        engine: FPEEngine,
        family: str,
        call: Callable[[str], dict[str, Any]],
    ) -> None:
        """The input the open-window test resolves, sent with the window closed."""
        search, seen = window(accept_v1=False)
        sent = call(_as_v1_token(engine, family))

        await search(**sent)

        assert seen == sent

    @pytest.mark.parametrize(("family", "call"), UNMARKED_ROUTES)
    async def test_window_open_an_unmarked_value_resolves_as_a_v1_token(
        self,
        window: Callable[..., tuple[Any, dict[str, Any]]],
        engine: FPEEngine,
        family: str,
        call: Callable[[str], dict[str, Any]],
    ) -> None:
        search, seen = window(accept_v1=True)

        await search(**call(_as_v1_token(engine, family)))

        assert seen == call(TYPED_ADDRESS[family])

    @pytest.mark.parametrize("family", sorted(TYPED_ADDRESS))
    async def test_window_open_a_typed_address_is_still_read_as_a_token(
        self,
        window: Callable[..., tuple[Any, dict[str, Any]]],
        engine: FPEEngine,
        family: str,
    ) -> None:
        """The hazard an open window keeps, pinned so it stays visible: the
        query runs for the address whose v1 token is the text that was typed."""
        search, seen = window(accept_v1=True)
        name = "srcmac" if family == "mac" else "srcip"
        mask = engine.mask_mac if family == "mac" else engine.mask_ip

        await search(**{name: TYPED_ADDRESS[family]})

        assert seen[name] != TYPED_ADDRESS[family]
        assert mask(seen[name]) == TYPED_ADDRESS[family]

    @pytest.mark.parametrize("accept_v1", [False, True], ids=["window closed", "window open"])
    @pytest.mark.parametrize(("vtype", "real", "call"), MARKED_ROUTES)
    async def test_a_marked_token_resolves_in_both_states(
        self,
        window: Callable[..., tuple[Any, dict[str, Any]]],
        engine: FPEEngine,
        accept_v1: bool,
        vtype: str,
        real: str,
        call: Callable[[str], dict[str, Any]],
    ) -> None:
        search, seen = window(accept_v1=accept_v1)

        await search(**call(engine.mint(vtype, real)))

        assert seen == call(real)

    async def test_window_closed_the_rows_of_a_typed_address_come_back_masked(
        self, window: Callable[..., tuple[Any, dict[str, Any]]], engine: FPEEngine
    ) -> None:
        """What the decision rests on: the query runs for the typed address
        and the rows that come back are masked like any others."""
        search, seen = window(accept_v1=False)

        result = await search(srcip="198.51.100.7")

        assert seen["srcip"] == "198.51.100.7"
        assert result["logs"] == [{"srcip": engine.mint("ip", "198.51.100.7")}]

    @pytest.mark.parametrize(
        "sent",
        [
            pytest.param({"srcip": "2001:DB8::7"}, id="upper-case IPv6"),
            pytest.param(
                {"srcip": "2001:0db8:0000:0000:0000:0000:0000:0007"}, id="uncompressed IPv6"
            ),
            pytest.param({"srcmac": "00-00-5E-00-53-07"}, id="hyphenated MAC"),
            pytest.param({"srcmac": "0000.5e00.5307"}, id="dotted MAC"),
            pytest.param({"filter": "srcip==2001:DB8::7"}, id="upper-case IPv6 in a clause"),
            pytest.param({"filter": "srcmac==00-00-5E-00-53-07"}, id="hyphenated MAC in a clause"),
        ],
    )
    async def test_window_closed_the_spelling_the_caller_typed_is_kept(
        self, window: Callable[..., tuple[Any, dict[str, Any]]], sent: dict[str, Any]
    ) -> None:
        """As typed means as typed: the address is not rewritten to a
        canonical form on its way to FortiAnalyzer."""
        search, seen = window(accept_v1=False)

        await search(**sent)

        assert seen == sent

    @pytest.mark.parametrize(
        ("typed", "masked"),
        [
            pytest.param("srcip==198.51.100.7", "srcip=={ip}", id="IPv4"),
            pytest.param('srcip=="198.51.100.7"', 'srcip=="{ip}"', id="quoted IPv4"),
            pytest.param("srcip==198.51.100.0/24", "srcip=={net}/24", id="IPv4 network"),
            pytest.param("srcmac==00:00:5e:00:53:07", "srcmac=={mac}", id="MAC"),
        ],
    )
    async def test_window_closed_the_echo_of_a_typed_address_is_masked(
        self,
        window: Callable[..., tuple[Any, dict[str, Any]]],
        engine: FPEEngine,
        typed: str,
        masked: str,
    ) -> None:
        """The address went out as typed; the filter the tool echoes is
        output like any other, so the address in it leaves as its token.
        Passing an address through must not exempt it from that."""
        search, seen = window(accept_v1=False)

        result = await search(filter=typed)

        assert seen["filter"] == typed
        assert result["filter"] == masked.format(
            ip=engine.mint("ip", "198.51.100.7"),
            net=engine.mint("ip", "198.51.100.0"),
            mac=engine.mint("mac", "00:00:5e:00:53:07"),
        )


OTHER_KEY = "00112233445566778899AABBCCDDEEFF"


class TestTokenThatDoesNotOpenInAFilter:
    """A token that is a clause's whole value and does not open refuses the filter.

    Anywhere else such a token is left as written so that a validator rejects
    it. A filter has none: FortiAnalyzer compares the field against the token
    text, nothing matches, and under a negated operator that is every row.
    """

    @pytest.fixture
    def foreign(self) -> str:
        """A username token minted under another key."""
        return FPEEngine(OTHER_KEY).mint("username", "jsmith")

    @pytest.mark.parametrize(
        "template",
        ['user!="{t}"', "user!='{t}'", "user!={t}", 'user=="{t}"', 'user like "%{t}%"'],
    )
    def test_a_token_from_another_key_refuses_the_filter(
        self, unmasker: ArgUnmasker, foreign: str, template: str
    ) -> None:
        with pytest.raises(ValidationError, match="did not resolve"):
            unmasker.unmask_filter(template.format(t=foreign))

    def test_a_token_with_an_altered_tag_refuses_the_filter(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ) -> None:
        own = engine.mint("username", "jsmith")
        altered = own[:-1] + ("0" if own[-1] != "0" else "1")
        with pytest.raises(ValidationError, match="did not resolve"):
            unmasker.unmask_filter(f'user!="{altered}" and action=="deny"')

    def test_a_domain_token_from_another_key_refuses_the_filter(
        self, unmasker: ArgUnmasker
    ) -> None:
        foreign_domain = FPEEngine(OTHER_KEY).mask_domain("example.com")
        with pytest.raises(ValidationError, match="did not resolve"):
            unmasker.unmask_filter(f'hostname!="{foreign_domain}"')

    def test_the_refusal_does_not_repeat_the_token(
        self, unmasker: ArgUnmasker, foreign: str
    ) -> None:
        with pytest.raises(ValidationError) as refused:
            unmasker.unmask_filter(f'user!="{foreign}"')
        assert foreign not in str(refused.value)

    def test_a_structured_condition_is_refused_the_same_way(
        self, unmasker: ArgUnmasker, foreign: str
    ) -> None:
        with pytest.raises(ValidationError, match="did not resolve"):
            unmasker.unmask_filter_conditions({"field": "user", "op": "ne", "value": foreign})

    def test_one_such_token_in_a_structured_list_is_enough(
        self, unmasker: ArgUnmasker, engine: FPEEngine, foreign: str
    ) -> None:
        own = engine.mint("username", "jdoe")
        with pytest.raises(ValidationError, match="did not resolve"):
            unmasker.unmask_filter_conditions(
                {"field": "user", "op": "not_in", "value": [own, foreign]}
            )

    def test_the_engines_own_token_still_resolves(
        self, unmasker: ArgUnmasker, engine: FPEEngine
    ) -> None:
        own = engine.mint("username", "jsmith")
        assert unmasker.unmask_filter(f'user!="{own}"') == 'user!="jsmith"'
        resolved = unmasker.unmask_filter_conditions({"field": "user", "op": "ne", "value": own})
        assert resolved["value"] == "jsmith"

    def test_a_plain_value_is_left_alone(self, unmasker: ArgUnmasker) -> None:
        expression = 'user!="admin" and app=="HTTPS"'
        assert unmasker.unmask_filter(expression) == expression

    def test_such_a_token_inside_free_text_is_left_as_written(
        self, unmasker: ArgUnmasker, foreign: str
    ) -> None:
        """Most token-shaped runs inside prose are not tokens, so only a
        clause value that is one whole token is refused."""
        expression = f'msg like "%see {foreign} for details%"'
        assert unmasker.unmask_filter(expression) == expression
