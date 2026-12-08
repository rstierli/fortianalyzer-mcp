"""Tool-argument unmasking (RFC #40 Phase 2 prototype).

When the model sends a token back as a tool argument, the real value must
be restored *before* input validators and the FAZ API see it: a masked
token would otherwise be rejected by ``validate_ip_or_cidr`` and friends,
or would query FAZ for a value that does not exist there.

Three resolution paths, in order of confidence:

1. **Marked tokens, anywhere.** ``host-``/``user-`` prefixes, the
   ``ip4-``/``ip6-``/``mac-`` forms minted since 2.14.0 and the
   ``.<mask_suffix>`` domain/email forms are self-identifying, so they are
   resolved wherever they appear: a bare string argument, an item in a
   list, a value nested in a dict, or a substring inside a filter
   expression. Nothing marks where a domain or email token starts inside a
   text, so that form is found only where it makes up a whole; a filter
   value in which one is left after resolution is refused.
2. **Unmarked tokens by argument name, while the v1 window is open.** A v1
   masked IP or MAC looks like an ordinary IP or MAC (the "IP wrinkle"),
   so it can only be resolved where the *name* says what the value is: an
   argument called ``srcip`` or a filter clause ``srcip=="..."``. The name
   table is the same allowlist used for output masking. Since 2.14.0 the
   server mints marked IP and MAC tokens, which resolve by path 1; this
   path is for the older ones and runs only with
   ``FAZ_MASKING_ACCEPT_V1_TOKENS`` set (see the first ambiguity below).
3. **Everything else passes through untouched.**

These paths are for an argument that holds a value, and "anywhere" means
anywhere in one. An argument that names a field or a thing instead
(``FIELD_NAME_ARGS`` and ``NAMING_ARGS`` in ``fields.py``) is left as the
caller sent it, token or not.

Failure policy mirrors the output side but inverts the default: if a
value carries a marker and does not decrypt, that is an error worth
surfacing (the caller sent a corrupted or foreign token) and the argument
is left as-is so the validator downstream rejects it loudly. If, with the
v1 window open, an unmarked value in an IP/MAC-named field does not
decrypt to anything sensible, it is passed through unchanged: it is far
more likely to be a real address the user typed than a corrupted token,
and passing a real address through is correct behavior.

Known ambiguities, documented rather than papered over:

- An unmarked address in an IP/MAC-named argument or filter clause
  (``srcip==198.51.100.7``) is either an address the caller typed or a v1
  token, which was a bare address too. Deterministic FPE has no way to
  distinguish the two, so the v1 window decides (#180):

  - Closed (``FAZ_MASKING_ACCEPT_V1_TOKENS=false``, the default): it is the
    caller's address and goes to FortiAnalyzer as typed. The rows that come
    back are masked as always, and the filter a tool echoes is output like
    any other: an IPv4 address or a colon-separated MAC in it leaves as its
    token (an IPv6 address, or a MAC in another spelling, leaves as typed
    unless a returned row carried it). So the caller can learn the token of
    an address it supplied, and can test a guessed address against a token
    it holds. That is accepted: the address was in the conversation before
    the tool ran, and masking is there for what comes *from* FortiAnalyzer.
    A v1 IP or MAC token is not resolved in this state; it is queried as
    the address it looks like.
  - Open (``true``): it is decrypted as a v1 token. A *real* address typed
    by the caller is then replaced by a different real address and the
    query runs for that one, with nothing in the answer to say so. Open
    the window only for a conversation that still holds v1 tokens, and do
    not type raw addresses into it.
- Hostname case is lost at *mask* time, because the hostname alphabet is
  lowercase. ``FGT-BRANCH-01`` round trips to ``fgt-branch-01``. Harmless
  for DNS names, which are case insensitive; it matters for device names
  that are not.
- A fortiview ``devvds`` value masks to ``"<token>[<vdom>]"``. Fed back as
  an argument it will not decrypt as a whole, so it passes through and the
  tool's validator rejects it. That is deliberate: a device argument wants
  a device name, and silently discarding the vdom half to salvage one
  would be guessing at what the caller meant.
"""

import contextvars
import logging
import re
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from pydantic import BaseModel

from fortianalyzer_mcp.masking.fields import (
    COMPOSITE_PREFIXED,
    COMPOSITE_URL_FULL,
    FIELD_NAME_ARGS,
    FIELD_TYPES,
    IP,
    IP_OR_HOST,
    MAC,
    NAMING_ARGS,
    SKIP_VALUES,
    TEXT,
)
from fortianalyzer_mcp.masking.fpe_engine import (
    FPEEngine,
    MaskingError,
    VerificationBudgetExhausted,
)
from fortianalyzer_mcp.query.fields import canonical_log_field
from fortianalyzer_mcp.utils.validation import (
    ValidationError,
    like_spelling,
    sanitize_filter_value,
)

logger = logging.getLogger(__name__)

# field==value / field=value / field contain value, single or double quoted.
# The lookbehind keeps the field group from starting mid-string: without it
# a non-clause fragment like "a-srcip=<ip>" (or "x /srcip==<ip>", any
# separator) reads as a srcip clause and the address is silently
# transformed (#73 7a). It is an allowlist of the places a clause can
# legitimately begin, measured against live 7.6.7 and 8.0.0: start of
# string, after whitespace, after "(" (grouping and the !(...) complement),
# after ")" ("(a==b)c==d" parses identically to "a==b and c==d", so a clause
# does begin there), after "&" ("a&&b" parses identically to "a and b";
# single "&", "|", "||", "," and "[" are all rejected by the appliance), and
# after "!" (bare "!f==v" negation is served). The cost is that a dotted spelling ("foo.srcip") no
# longer resolves as srcip, which prices at zero: a dotted field matches
# nothing at the appliance, so such a clause only ever produced zero rows.
#
# The value group is conditional on whether the clause is quoted (#73 item 8):
# unquoted stays exactly as strict as before -- no space, quote or paren can
# be part of it, since those are what an unquoted clause's own boundary is
# built from. A QUOTED value only needs to stop at its own closing quote, so
# it may contain anything but a quote character, including whitespace and
# parens -- excluding both quote characters rather than just the matching one
# is pre-existing (the unquoted branch already excluded both), so a quoted
# value still cannot itself carry a literal quote of either kind.
#
# The conditional tests the inner ``q`` group, not ``quote``: ``quote`` always
# participates (empty when unquoted, so ``(?P=quote)`` and the caller's
# ``match.start("quote")`` keep working), and ``re`` counts an empty match as
# matched. Keyed on ``quote``, an unquoted value would take the quoted branch
# and run on through every later clause.
_FILTER_CLAUSE_RE = re.compile(
    r"(?<![^\s()!&])"
    r"(?P<field>[A-Za-z_][A-Za-z0-9_]*)"
    r"\s*(?P<op>==|!=|<=|>=|=~|!~|<|>|=(?![=~])|~|!contain\b|\bcontain\b|\b(?ai:like)\b)\s*"
    # A quoted value ends the way the appliance ends it (measured on 7.6.8
    # and 8.0.2, issue #164): at the next quote of the same kind that does not
    # follow a backslash. The other quote character is inert inside it.
    r"(?P<quote>(?P<q>[\"'])?)"
    r"(?P<value>(?(q)(?:(?!(?P=q))[^\x00]|(?<=\\)(?P=q))+?|[^\"'\s()]+))"
    r"(?(q)(?<!\\)(?P=q))"
)
_FILTER_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
#: A value that is exactly one masking token, by shape: marker, key id, payload
#: and, for a v2 token, the tag. Under ``like``, a clause value of this shape
#: whose pieces do not rebuild it is spelled whole, every ``%`` and ``_``
#: escaped (:func:`_like_spelling_of_pieces`); it resolves nothing.
#: Case-insensitive like ``_V2_SHAPE_RE``: a token whose marker came back
#: re-cased still resolves, and its plaintext's wildcards must still be escaped.
_WHOLE_TOKEN_RE = re.compile(
    r"^(?:ip4|ip6|mac|sn|url|host|user)-[0-9a-f]{4}-[A-Za-z0-9._~-]+(?:-[0-9a-f]{8})?$",
    re.IGNORECASE,
)
#: Where a label of four hex digits starts, ``.<kid>.``. A lookahead, so two
#: such labels in a row share the dot between them and both are found. In a
#: domain or email token, ``<ct>.<kid>.<mask_suffix>``, one of them is the key
#: id.
_KEY_ID_LABEL_RE = re.compile(r"(?=\.[0-9a-f]{4}\.)")
#: A character no token is written with, lowercase.
_NOT_TOKEN_CHAR_RE = re.compile(r"[^a-z0-9._~-]")


def _without_format_chars(text: str) -> str:
    """``text`` without the characters a copy picks up and nobody sees.

    Unicode format characters: a zero-width space or joiner, a byte-order
    mark, a soft hyphen.
    """
    return "".join(char for char in text if unicodedata.category(char) != "Cf")


def _without_port(host: str) -> str:
    """The host of ``host:port``, or ``host`` as it is."""
    name, _, port = host.rpartition(":")
    return name if name and port.isascii() and port.isdigit() else host


def _literal_spans(expression: str) -> list[tuple[int, int]]:
    """The quoted literals of ``expression`` as ``(open, end)`` index pairs.

    Read the way FortiAnalyzer reads a filter (measured on 7.6.8 and 8.0.2,
    issue #164): a quote opens a literal, the same quote closes it unless the
    character before it is a backslash, the other quote character is inert,
    and an unclosed literal runs to the end. ``end`` is the index after the
    closing quote. The clause regex reads a literal the same way, but a
    literal that no clause precedes is still a literal, and clause-shaped
    text inside it is the caller's value, not a clause.
    """
    spans: list[tuple[int, int]] = []
    quote: str | None = None
    start = 0
    for i, char in enumerate(expression):
        if quote is None:
            if char in "\"'":
                quote, start = char, i
        elif char == quote and expression[i - 1] != "\\":
            spans.append((start, i + 1))
            quote = None
    if quote is not None:
        spans.append((start, len(expression)))
    return spans


def filter_fields(expression: str) -> list[str]:
    """The field name of each clause in a raw filter expression, in order.

    Read by the clause and literal rules ``ArgUnmasker.unmask_filter``
    resolves tokens by, so clause-shaped text inside a quoted literal is the
    caller's value and names no field. For a tool that checks the names a
    raw filter uses (``get_alerts``, issue #184), so that this server keeps
    one reader of filter syntax.
    """
    spans = _literal_spans(expression)
    fields: list[str] = []
    pos = 0
    while (match := _FILTER_CLAUSE_RE.search(expression, pos)) is not None:
        literal = next((s for s in spans if s[0] < match.start() < s[1]), None)
        if literal is not None:
            pos = literal[1]
            continue
        fields.append(match.group("field"))
        pos = match.end()
    return fields


#: What was resolved for the tool call in progress: real value -> the text
#: the caller sent for it. A tool echoes what it was called with (the filter
#: it sent, an error that names the value), and the output side only knows
#: the values the RESULT carries under a typed key. Without this record a
#: count, an empty page or a projection that leaves the field out hands the
#: caller the plaintext of the token it has just sent.
#:
#: A value is recorded whole, and so is each token found inside a longer
#: value (``_resolve_embedded``, and the host and tail of a URL). An echo is
#: not always the whole argument: a validator takes ``name[part]`` apart and
#: quotes one half. The output side looks for a recorded value as it stands,
#: so with the whole value alone that half came back as plaintext.
_RESOLVED_FOR_CALL: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "faz_masking_resolved_for_call", default=None
)


@contextmanager
def recording_resolved_values() -> Iterator[dict[str, str]]:
    """Collect what ``ArgUnmasker`` resolves inside the block.

    Yields the record, ``{real value: text the caller sent}``, which the
    wrapper hands to the output masker for the same call. Per call and per
    task: the unmasker itself is shared by every call.
    """
    record: dict[str, str] = {}
    token = _RESOLVED_FOR_CALL.set(record)
    try:
        yield record
    finally:
        _RESOLVED_FOR_CALL.reset(token)


#: What one filter clause resolved, ``{text sent: what it resolved to}``, each
#: as it stands, an IPv6 URL host in the brackets it is written back in. A
#: value that only lost its outer whitespace is not in it. A ``like`` pattern
#: holds the caller's text and the resolved values side by side, and is spelled
#: from these pieces (:func:`_like_spelling_of_pieces`).
_RESOLVED_IN_CLAUSE: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "faz_masking_resolved_in_clause", default=None
)


def _note_resolved(sent: str, resolved: str) -> None:
    """Remember that ``sent`` was resolved to ``resolved`` for this call.

    Both without their outer whitespace: a tool strips an argument before it
    quotes it, and the output side looks for the value as it is recorded.
    Inside a filter clause, also for that clause, as they stand, unless
    nothing but the outer whitespace was dropped.
    """
    record = _RESOLVED_FOR_CALL.get()
    if record is not None and resolved != sent:
        record.setdefault(resolved.strip(), sent.strip())
    pieces = _RESOLVED_IN_CLAUSE.get()
    if pieces is not None and resolved not in (sent, sent.strip()):
        pieces.setdefault(sent, resolved)


#: What the tokens of the filter value being resolved opened to, one entry per
#: token that opened, so a check on the value can leave their text out.
_OPENED_IN_VALUE: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "faz_masking_opened_in_value", default=None
)


@contextmanager
def _recording_opened_tokens() -> Iterator[list[str]]:
    """Collect what the tokens resolved inside the block opened to."""
    opened: list[str] = []
    scope = _OPENED_IN_VALUE.set(opened)
    try:
        yield opened
    finally:
        _OPENED_IN_VALUE.reset(scope)


def _note_opened(token: str, plaintext: str) -> str:
    """Record that ``token`` opened to ``plaintext``, which goes in its place."""
    opened = _OPENED_IN_VALUE.get()
    if opened is not None and plaintext != token:
        opened.append(plaintext)
    return plaintext


def _like_spelling_of_pieces(core: str, resolved: str, pieces: dict[str, str]) -> str:
    """``core`` resolved and written for ``like``, the caller's text as written.

    The caller wrote ``core`` for ``like``: its ``%`` and ``_`` are wildcards
    and its backslashes escapes. What a piece resolved to is the plaintext's
    own, so each piece goes back in its place spelled for ``like``: its
    backslashes doubled, its ``%`` and ``_`` escaped (a ``_`` in a token's
    payload goes with the token), the spaces the caller wrote around it kept.
    A value with a shorter piece inside it is not a piece: the rest of it is
    the caller's text. A resolver reads a value without the spaces at its two
    ends, so the pieces also rebuild ``resolved`` when they differ from it
    only by those; the caller's spaces are then kept too, and with no piece at
    all ``core`` goes out as written.

    Where the pieces do not rebuild ``resolved`` (a URL is written back with
    its scheme lower-cased and its port as a number), which ``%`` and ``_``
    are whose cannot be told. A ``core`` with the shape of one token is then
    spelled whole, all of it escaped. Otherwise, with a backslash of the
    caller's, ``resolved`` is written as it is; without one, its backslashes
    are doubled and its ``%`` and ``_`` are left as they are.
    """
    own = sorted(
        (
            sent
            for sent in pieces
            if sent
            and not any(
                0 < len(other.strip()) < len(sent.strip()) and other.strip() in sent
                for other in pieces
            )
        ),
        key=len,
        reverse=True,
    )
    rebuilt, spelled = core, core
    if own:
        found = re.compile("|".join(map(re.escape, own)))
        rebuilt = found.sub(lambda piece: pieces[piece.group(0)], core)
        spelled = found.sub(
            lambda piece: piece.group(0).replace(
                piece.group(0).strip(" "), like_spelling(pieces[piece.group(0)]), 1
            ),
            core,
        )
    if resolved in (rebuilt, rebuilt.strip(" ")):
        return spelled
    if _WHOLE_TOKEN_RE.fullmatch(core):
        return like_spelling(resolved)
    if "\\" in core:
        return resolved
    return like_spelling(resolved, escape_wildcards=False)


class ArgUnmasker:
    """Resolve masked tokens in tool arguments back to real values."""

    def __init__(self, engine: FPEEngine) -> None:
        self._engine = engine
        #: Where a domain or email token ends under any key, lowercase: a label
        #: of four hex digits, then the mask suffix. A lookahead, so that every
        #: place it starts is counted.
        self._suffix_token_end_re = re.compile(
            r"(?=\.[0-9a-f]{4}\." + re.escape(engine.mask_suffix) + ")"
        )

    # -- scalar resolution ------------------------------------------------ #

    def _unmask_marked(self, value: str) -> str | None:
        """Resolve a self-identifying token, or None if it carries no marker.

        Engine failures propagate only through :meth:`resolve_scalar`,
        which decides what a bad payload means for the caller.
        """
        return self._engine.unmask_token(value)

    def _unmask_by_type(self, vtype: str, value: str) -> str:
        """Resolve an unmarked IP/MAC token; pass through on failure.

        Only while the v1 window is open (#180). An unmarked address is
        what a v1 IP or MAC token looked like, and it is also what an
        address the caller typed looks like. With the window closed nothing
        can be a v1 token, so the value is the caller's own address and is
        returned as it came.

        ``IP_OR_HOST`` fields only reach here when the value carries no
        ``host-`` marker, so whatever is left must be an address.
        """
        if not self._engine.accept_v1_tokens:
            return value
        try:
            if vtype in (IP, IP_OR_HOST):
                return self._engine.unmask_ip(value)
            if vtype == MAC:
                return self._engine.unmask_mac(value)
        except VerificationBudgetExhausted:
            raise
        except MaskingError:
            # Very likely a real address the operator typed, not a token.
            return value
        return value

    def _resolve_embedded(self, text: str) -> str:
        """Resolve the tokens inside ``text``, recording each beside the whole."""

        def opened(token: str, plaintext: str) -> None:
            _note_resolved(token, plaintext)
            _note_opened(token, plaintext)

        return self._engine.unmask_embedded(text, opened)

    def resolve_scalar(self, value: str, vtype: str | None = None) -> str:
        """Resolve one argument value. ``vtype`` comes from the field name."""
        resolved = self._resolve_scalar(value, vtype)
        _note_resolved(value, resolved)
        return resolved

    def _resolve_scalar(self, value: str, vtype: str | None = None) -> str:
        if not value or value.strip() in SKIP_VALUES:
            return value
        candidate = value.strip()
        if vtype == TEXT and self._engine.is_v2_shaped(candidate):
            # Several tokens joined into one label (an address range masks
            # to "<token>-<token>") are v2-shaped as a whole but are not one
            # token. The whole-string attempt below would spend a tag failure
            # on them before falling back to this same scan; a single token
            # opens here exactly as it would there. The scan runs on the
            # stripped value because a token resolved as a whole string has
            # always come back stripped.
            resolved = self._resolve_embedded(candidate)
            return resolved if resolved != candidate else value
        try:
            marked = self._unmask_marked(candidate)
        except VerificationBudgetExhausted:
            raise
        except MaskingError:
            if vtype == TEXT:
                # A TEXT value's token can open the string (#73 item 8
                # follow-up): unmask_token's legacy v1 prefix dispatch just
                # tried to decrypt the WHOLE candidate as one token and
                # failed, because the token is actually only the first part
                # of a label. The embedded scan finds just the token and
                # leaves the rest of the label as written. Scoped to TEXT
                # specifically -- a bare scalar or a HOSTNAME-typed field
                # (devvds) gets none of this and keeps failing closed below,
                # since there the whole value is supposed to BE the token.
                return self._resolve_embedded(value)
            # Marker present but payload will not decrypt: leave it alone so
            # the downstream validator rejects it instead of us guessing.
            logger.warning("argument carries a masking marker but does not decrypt; passed through")
            return value
        if marked is not None:
            return _note_opened(candidate, marked)
        if vtype in (IP, MAC, IP_OR_HOST):
            return self._unmask_by_type(vtype, candidate)
        # A masked Host header comes back as ``<token>:<port>``, because the
        # masker splits the pair rather than burning it whole. Without the
        # mirror here that value passed straight through, so a model copying a
        # ported host out of a response into a query argument got no
        # restoration and matched zero rows: the split claimed to preserve the
        # query-back pivot while only half building it.
        #
        # Decompose, resolve, reassemble, exactly as ``resolve_url`` already
        # does for a URL's host and port. Strictly a no-op unless the head
        # genuinely resolves, so an ordinary ``host:port`` a caller typed by
        # hand reaches the appliance as written rather than being rewritten by
        # a failed lookup.
        head, sep, port = candidate.partition(":")
        if sep and head and port.isascii() and port.isdigit() and len(port) <= 5:
            resolved = self.resolve_scalar(head, vtype)
            if resolved != head:
                return f"{resolved}:{port}"
        # A free-text value may carry a token mid-string rather than being
        # one (#73 item 8): a TEXT field masks an embedded IOC in place
        # outbound, so the label handed back as a filter value needs the
        # same in-place treatment inbound. Reuses the whole-string token's
        # own shape/tag verification (``FPEEngine.unmask_embedded``); a
        # value with nothing embedded comes back unchanged.
        return self._resolve_embedded(value)

    # -- masked URLs (#40 url/referralurl) ---------------------------------- #

    def resolve_url(self, value: str) -> str:
        """Resolve a masked ``url``/``referralurl`` back to the original.

        Decompose, resolve, reassemble: the host resolves through the same
        field-context route as any ``IP_OR_HOST`` argument (marked-token
        check first, then, while the v1 window is open, the ``unmask_ip``
        fallback for an unmarked IP-literal host; with the window closed
        such a host is the caller's own and stays as typed), and a
        ``/url-<kid>-<ct>`` tail segment
        decodes back to the exact original path+query+fragment. A URL
        that carries neither passes through untouched. A host or tail token
        that carries a marker but will not decrypt fails the whole value
        closed. This path is load-bearing: without it a masked URL handed
        back whole would reach FAZ still tokenized and silently match zero
        rows.
        """
        from urllib.parse import urlsplit

        candidate = value.strip()
        try:
            parts = urlsplit(candidate)
            host = parts.hostname or ""
            port = parts.port
        except ValueError:
            return value
        if "@" in parts.netloc:
            # The mask side never emits userinfo tokens; do not reassemble lossily.
            return value
        if not host:
            return self.resolve_scalar(value)
        try:
            marked_host = self._unmask_marked(host)
        except VerificationBudgetExhausted:
            raise
        except MaskingError:
            # Marker present but the payload will not decrypt: leave the whole
            # URL alone rather than sending FAZ a half-resolved one that can
            # only match zero rows. Mirrors the tail branch below.
            logger.warning(
                "url argument carries a host token that does not decrypt; passed through"
            )
            return value
        resolved_host = (
            marked_host if marked_host is not None else self._unmask_by_type(IP_OR_HOST, host)
        )
        # Anchor after the ``//`` authority marker (a single-letter host
        # matches inside the scheme from position 0), and pass through if
        # the parsed netloc is not in the raw string at all (urlsplit
        # strips tab/CR/LF, bpo-43882) — never raise for an argument.
        try:
            anchor = candidate.index("//") + 2
            tail = candidate[candidate.index(parts.netloc, anchor) + len(parts.netloc) :]
        except ValueError:
            return value
        resolved_tail = tail
        # Case-insensitive gate: the other token forms tolerate a model
        # re-casing them in prose, and the url tail payload is lowercase
        # over a case-insensitive alphabet, so this one must too.
        if tail[:5].lower() == "/url-":
            try:
                # Through the dispatch rather than the v1 primitive, so this
                # path gets the v2 shape gate and the deprecation window
                # instead of routing around both. A v2 url token also starts
                # "url-", so the prefix test above still selects it, and
                # calling the v1 primitive on one would fail to decrypt and
                # drop the whole URL. None means no marker matched, which
                # leaves the tail as it was.
                resolved_tail = self._engine.unmask_token(tail[1:]) or tail
            except VerificationBudgetExhausted:
                raise
            except MaskingError:
                # Marker present but the payload will not decrypt: leave the
                # whole URL alone so the downstream validator rejects it.
                logger.warning(
                    "url argument carries a url- tail token that does not decrypt; passed through"
                )
                return value
        if resolved_host == host and resolved_tail == tail:
            return value
        # Each part beside the whole URL, which the callers record: a reply
        # can name the host or the path alone.
        _note_resolved(host, resolved_host)
        _note_resolved(tail, resolved_tail)
        _note_opened(host, resolved_host)
        _note_opened(tail, resolved_tail)
        if ":" in resolved_host:  # IPv6 literal: re-bracket
            resolved_host = f"[{resolved_host}]"
            # The clause's piece is the host as it is written back; the call's
            # record keeps the bare address, which a reply can name alone.
            pieces = _RESOLVED_IN_CLAUSE.get()
            if pieces is not None and host in pieces:
                pieces[host] = resolved_host
        netloc = f"{resolved_host}:{port}" if port is not None else resolved_host
        prefix = f"{parts.scheme}://" if parts.scheme else "//"
        return f"{prefix}{netloc}{resolved_tail}"

    # -- prefixed group-by values (alert groupby1/groupby2) ---------------- #

    def resolve_prefixed(self, value: str) -> str:
        """Inverse of ``wrapper._mask_prefixed``.

        The output side masks the inner value of a ``"<fieldname>:<value>"``
        group-by string by the INNER field's type, so the inverse must too:
        the outer key (``groupby1``) has no type, so resolving the string as
        a whole leaves the token untouched and a filter built from it matches
        zero rows. Split on the first colon only, so an IPv6 inner value
        keeps its own colons, resolve the value by the inner field's type,
        and reassemble. Mirrors the mask side's per-element comma handling.
        """
        field, sep, raw = value.partition(":")
        if not sep or not raw:
            return value
        vtype = FIELD_TYPES.get(field.lower())
        if "," in raw:
            resolved = ",".join(self.resolve_scalar(part, vtype) for part in raw.split(","))
        else:
            resolved = self.resolve_scalar(raw, vtype)
        if resolved == raw:
            return value
        return f"{field}{sep}{resolved}"

    # -- filter expressions ------------------------------------------------ #

    def _is_token_shaped(self, text: str) -> bool:
        """Whether ``text`` is one masking token by its shape alone.

        A marker, four hex digits and a payload, with the tag or without it: a
        token that lost its tag, or lost or gained a character, has no tag
        left to be known by. Or the domain and email form, which ends in the
        mask suffix; a dot after it is the DNS root. That form has no tag at
        all, so it is also known when its end lost or gained characters
        (:meth:`_ends_in_mask_suffix`).
        """
        candidate = text.strip().rstrip(".")
        return bool(
            self._engine.is_v2_shaped(candidate)
            or _WHOLE_TOKEN_RE.fullmatch(candidate)
            or self._ends_in_mask_suffix(candidate)
        )

    def _ends_in_mask_suffix(self, candidate: str) -> bool:
        """Whether ``candidate`` ends like a domain or email token.

        ``<ct>.<kid>.<mask_suffix>``, whole, cut short or run on. Cut short:
        what follows a label of four hex digits is the start of the suffix,
        with the suffix's first label whole, so a name that ends in a
        shorter label (``mail.cafe.mask``) is not taken for a token. Run on: the
        whole suffix follows such a label, and after it only characters a
        token is written with. Every label of four hex digits is tried as the
        key id, since labels added after the suffix can have that shape too.
        One pass over the value; no copy longer than the suffix.
        """
        suffix = self._engine.mask_suffix
        lowered = candidate.lower()
        if lowered.endswith("." + suffix):
            return True
        first_label = suffix.split(".")[0]
        # Where the last character no token is written with ends: a run-on
        # suffix must reach past it.
        token_tail = max((m.end() for m in _NOT_TOKEN_CHAR_RE.finditer(lowered)), default=0)
        for label in _KEY_ID_LABEL_RE.finditer(lowered):
            at = label.start() + len(".0000.")
            left = len(lowered) - at
            if left <= 0:
                continue
            if left <= len(suffix):
                if suffix.startswith(lowered[at:]) and lowered.startswith(first_label, at):
                    return True
            elif lowered.startswith(suffix, at) and at + len(suffix) >= token_tail:
                return True
        return False

    @staticmethod
    def _token_positions(field: str, value: str, *, like: bool) -> Iterator[str]:
        """The parts of a clause value where the resolver expects one whole token.

        The value itself, and the parts the resolver takes it apart into: the
        host of a URL and what follows its first slash, the host of
        ``host:port``, each value behind a group-by prefix. Also the address
        of ``address/prefix``, which the output side writes for a network and
        the resolver does not take apart yet. Read without
        format characters, and under ``like`` without the wildcards around
        it: ``_`` continues a name, so a token beside one is not found as a
        token.
        """
        text = _without_format_chars(value).strip()
        if like:
            text = text.strip("%_")
        yield text
        lowered = field.lower()
        if lowered in COMPOSITE_URL_FULL:
            # With a scheme, without one, or the path alone.
            rest = text.partition("//")[2] if "//" in text else text
            authority, _, tail = rest.partition("/")
            yield _without_port(authority.rpartition("@")[2])
            yield tail
        elif lowered in COMPOSITE_PREFIXED:
            yield from text.partition(":")[2].split(",")
        else:
            yield _without_port(text)
            # A network is echoed as the token of its address with the prefix
            # length after it, and that form is not opened yet (#195).
            address, _, length = text.rpartition("/")
            if address and length.isascii() and length.isdigit():
                yield address

    def _refuse_unopened_token(self, field: str, value: str, *, like: bool = False) -> None:
        """Refuse a filter whose value is a masking token that did not open.

        ``value`` is a clause value that resolution left unchanged, or one
        that holds a format character: there the scan for a token inside a
        longer text opens the token and keeps the character beside it, and
        the value that goes out is one no row has. A token
        minted under another key, or one that was altered, is left as written
        everywhere else so that a validator downstream rejects it. A filter
        has no such validator: FortiAnalyzer compares the field against the
        token text, nothing matches, and under a negated operator that
        returns every row.

        Refused by shape, wherever the resolver expects one whole token
        (:meth:`_token_positions`). Token-shaped text inside prose is mostly
        not a token and stays as written. The shape has no tag to go by, so a
        real value written as a marker, four hex digits and a rest
        (``host-dc01-core``) is refused as well, and the message says so.
        """
        if any(
            self._is_token_shaped(part) for part in self._token_positions(field, value, like=like)
        ):
            raise ValidationError(
                "a filter value has the shape of a masking token and did not resolve: it "
                "was minted under another key, it was altered (a character lost or added), "
                "or it is a real value of that shape, which a filter cannot carry while "
                "masking is on; the filter was not sent"
            )

    def _refuse_suffix_token_left(self, values: list[str], opened: list[str]) -> None:
        """Refuse a filter value in which a domain or email token was left as typed.

        That form, ``<ct>.<kid>.<mask_suffix>``, carries no tag, so nothing
        tells where it starts in a longer text. The resolver opens it only
        where it makes up a whole: the whole value, the only thing between the
        outer ``%`` of a ``like`` pattern, the host before a port, the host of
        a URL. Anywhere else in a value it stayed as typed, and FortiAnalyzer
        was asked about the token text.

        Recognised by the mask suffix after a label of four hex digits, in
        any letter case, whatever key minted the token, as a value that ends in
        that shape and does not open is refused already. Only what the caller
        typed counts. ``values`` are the resolved values of one clause or one
        condition and ``opened`` what their tokens opened to: each place the
        shape starts in ``values`` is counted, less each place it starts inside
        an opened value. So the value a token opened to never counts against
        it, and a shape that runs across the edge of an opened value counts as
        typed.
        Runs after the other refusals, whose messages stay where they apply.
        The price: typed text of that shape is refused too.
        """

        def count(text: str) -> int:
            return sum(1 for _ in self._suffix_token_end_re.finditer(text.lower()))

        if sum(map(count, values)) > sum(map(count, opened)):
            raise ValidationError(
                "a domain or email masking token stands inside a longer filter value, and "
                "that token form has no tag to show where it starts in a text, so it was not "
                "resolved; give the token on its own as the value, or as the only thing "
                "between the outer % of a like pattern; the filter was not sent"
            )

    def _refuse_unopened_device(self, value: str) -> None:
        """Refuse a ``device`` argument that is a masking token that did not open.

        Left as written, it went out as the name of the device the request is
        for. Refused by shape, as a filter value is
        (:meth:`_refuse_unopened_token`), with the value as a whole as the one
        position: a real device name of that shape is refused as well, and the
        message says so.
        """
        if self._is_token_shaped(value):
            raise ValidationError(
                "the device argument has the shape of a masking token and did not resolve: "
                "it was minted under another key, it was altered (a character lost or "
                "added), or it is a real device name of that shape, which this argument "
                "cannot carry while masking is on; nothing was sent"
            )

    def unmask_filter(self, expression: str) -> str:
        """Resolve tokens inside a FAZ filter expression.

        ``srcip=="93.209.148.131" and user=="user-3f2a-k9x2q4"`` becomes the
        expression over real values. Field names drive the resolution of an
        unmarked IP/MAC, which happens only while the v1 window is open;
        marked tokens resolve regardless of the field they sit in.

        Raises:
            ValidationError: If a resolved value cannot be written as one
                filter literal (it ends in a backslash, holds both quote
                characters, or holds a control character), or if a clause
                value is a token that does not open. A token left in
                place would match nothing, which under a negated operator
                returns every row, so the filter is refused instead. So is
                a clause value in which a domain or email token is left
                after resolution.
        """

        def clause_sub(match: re.Match[str]) -> str:
            field = match.group("field")
            raw = match.group("value")
            # ``like`` wraps the token in ``%`` wildcards (``field like "%tok%"``);
            # resolve the token inside them and re-apply so the pattern holds.
            lead, core, trail = "", raw, ""
            if match.group("op").strip().lower() == "like":
                wc = re.match(r"^(%*)(.*?)(%*)$", raw)
                if wc:
                    lead, core, trail = wc.group(1), wc.group(2), wc.group(3)
            pieces: dict[str, str] = {}
            scope = _RESOLVED_IN_CLAUSE.set(pieces)
            try:
                with _recording_opened_tokens() as opened:
                    if field.lower() in COMPOSITE_URL_FULL:
                        resolved = self.resolve_url(core)
                    elif field.lower() in COMPOSITE_PREFIXED:
                        resolved = self.resolve_prefixed(core)
                    else:
                        vtype = FIELD_TYPES.get(field.lower())
                        resolved = self.resolve_scalar(core, vtype)
            finally:
                _RESOLVED_IN_CLAUSE.reset(scope)
            if resolved == core or _without_format_chars(core) != core:
                self._refuse_unopened_token(
                    field, core, like=match.group("op").strip().lower() == "like"
                )
            self._refuse_suffix_token_left([resolved], opened)
            if resolved == core:
                return match.group(0)
            # A URL or a prefixed value is resolved in parts; the clause value
            # as a whole is what the tool echoes.
            _note_resolved(core, resolved)
            if _FILTER_CONTROL_RE.search(resolved):
                # Left in place, the token would match nothing, which under a
                # negated operator returns every row; refuse the filter instead.
                raise ValidationError(
                    "a resolved filter value holds a control character; the filter was not sent"
                )
            quote = match.group("quote")
            head = match.group(0)[: match.start("quote") - match.start()]
            # Write the plaintext the way the operator reads a literal (issue
            # #164; ``==`` and ``!=`` measured on 7.6.8 and 8.0.2, the other
            # comparisons assumed to read it the same way). ``like`` takes a
            # doubled backslash as one literal backslash; ``==`` reads every
            # character as written.
            is_like = match.group("op").strip().lower() == "like"
            escaped = resolved
            if is_like:
                # Where the pieces resolved rebuild the value, each is spelled
                # in its place (its ``%`` and ``_`` as the characters, ``\%``
                # and ``\_``, measured, and a backslash doubled), and the
                # caller's text around them, wildcards and escapes included,
                # stays as written. Where they do not rebuild it, whose a ``%``
                # or ``_`` is cannot be told, and
                # :func:`_like_spelling_of_pieces` keeps the whole-value
                # fallbacks.
                escaped = _like_spelling_of_pieces(core, resolved, pieces)
            if is_like and not quote:
                # An unquoted pattern is quoted on the way out, as a bare
                # comparison value is below, and keeps the ``like`` writing.
                quote = '"'
            if quote:
                literal = f"{lead}{escaped}{trail}"
                if quote in literal:
                    # There is no escape for a quote: the literal takes the
                    # quote character the value does not contain, and the
                    # value then compares as itself. With both present, this
                    # writer does not try.
                    other = "'" if quote == '"' else '"'
                    if other in literal:
                        # Leaving the token would match nothing, which under
                        # a negated operator returns every row. Refuse the
                        # whole filter instead; the message carries no value.
                        raise ValidationError(
                            "a filter literal would hold both quote characters once its "
                            "token is resolved, which this writer does not support; the "
                            "filter was not sent"
                        )
                    quote = other
                if literal.endswith("\\"):
                    # The closing quote would follow a backslash and the literal
                    # would run on into the next clause, whatever that is.
                    raise ValidationError(
                        "a filter literal would end in a backslash once its token is "
                        "resolved, so its closing quote would not close it; the filter "
                        "was not sent"
                    )
                return f"{head}{quote}{literal}{quote}"
            # Use the same safe-bare or quoted convention as callers. A value
            # the sanitiser refuses raises out of here for the same reason.
            # Not stripped: the plaintext's own spaces are part of the value,
            # and a stripped one compares against a different value, which
            # under ``!=`` returns the rows the caller meant to exclude.
            return f"{head}{sanitize_filter_value(resolved, strip=False)}"

        spans = _literal_spans(expression)
        out: list[str] = []
        pos = 0
        while (match := _FILTER_CLAUSE_RE.search(expression, pos)) is not None:
            literal = next((s for s in spans if s[0] < match.start() < s[1]), None)
            if literal is not None:
                # Clause-shaped text inside a quoted literal is the caller's
                # value. Copy the literal through its real end and look for
                # the next clause after it, so a clause that follows the
                # literal is still resolved.
                out.append(expression[pos : literal[1]])
                pos = literal[1]
                continue
            out.append(expression[pos : match.start()])
            out.append(clause_sub(match))
            pos = match.end()
        out.append(expression[pos:])
        return "".join(out)

    # -- structured filter conditions --------------------------------------- #

    #: Keys that make a mapping a filter condition: the value's type is named
    #: by a *sibling* key, not by its own key.
    _CONDITION_KEYS = frozenset({"field", "value"})

    def _is_filter_condition(self, value: Any) -> bool:
        """True for a ``{field, op, value}`` mapping or an equivalent model."""
        if isinstance(value, BaseModel):
            return self._CONDITION_KEYS <= set(type(value).model_fields)
        if isinstance(value, dict):
            return self._CONDITION_KEYS <= set(value)
        return False

    def unmask_filter_conditions(self, condition: Any) -> Any:
        """Resolve tokens in one structured filter condition.

        ``unmask_args`` types a value by its own key, and ``unmask_filter`` types
        it by the field name preceding it in the expression. A condition object
        does neither: the value sits under the literal key ``value`` while its
        field name is a sibling. That matters for a v1 IP or MAC token, which is
        a bare address with no marker and resolves only where the field says the
        value is an address. While the v1 window is open, a token that was not
        typed by its sibling would go to the appliance as the address it looks
        like and return real logs for a different host. With the window closed,
        which is the default, an unmarked address is the caller's own and going
        out as typed is the intended behaviour (#180).

        Models are returned as models (re-validated from the resolved dump) so
        the tool still receives the type its signature declares.

        The sibling field is canonicalised through the query alias table first:
        the compilers accept ``source_ip`` for ``srcip`` and the server guide
        advertises that, but the masking allowlist is keyed on canonical names
        only -- typed by the raw alias spelling, an unmarked IP token would slip
        through untouched. Only the *type lookup* uses the canonical name; the
        condition keeps the caller's spelling for the compiler to resolve.
        """
        is_model = isinstance(condition, BaseModel)
        data = dict(condition.model_dump()) if is_model else dict(condition)

        field = data.get("field")
        if isinstance(field, str):
            before = data.get("value")
            with _recording_opened_tokens() as opened:
                data["value"] = self._unmask_entry(canonical_log_field(field), before)
            # A condition compiles to a filter clause, so a token that did not
            # open is refused here as it is in ``unmask_filter``.
            was = before if isinstance(before, list) else [before]
            now = data["value"] if isinstance(data["value"], list) else [data["value"]]
            for old, new in zip(was, now, strict=False):
                if isinstance(old, str) and (new == old or _without_format_chars(old) != old):
                    self._refuse_unopened_token(canonical_log_field(field), old)
            self._refuse_suffix_token_left([v for v in now if isinstance(v, str)], opened)

        if is_model:
            return type(condition).model_validate(data)
        return data

    # -- recursive argument walk ------------------------------------------- #

    def unmask_args(self, args: dict[str, Any], *, nested: bool = False) -> dict[str, Any]:
        """Resolve tokens across a tool's keyword arguments, at any depth.

        An argument that names a thing (``NAMING_ARGS``) is returned as sent,
        whatever it holds. Every nested mapping comes back through here, so
        that holds for the dispatcher's ``params`` as well. It is decided here
        and not in ``_unmask_entry`` because that method also types a
        structured filter condition's value by its FIELD name, and a log field
        can share a name with one of these arguments.

        The tool's own ``device`` argument, when it is a token that did not
        open, is refused (:meth:`_refuse_unopened_device`). Decided here for
        the same reason, so a condition on the log field ``device`` keeps the
        refusal of a filter value. ``nested`` is set for a mapping inside an
        argument, which this check does not cover.
        """
        resolved = {
            key: value if key.lower() in NAMING_ARGS else self._unmask_entry(key, value)
            for key, value in args.items()
        }
        device = args.get("device")
        if not nested and isinstance(device, str) and resolved["device"] == device:
            self._refuse_unopened_device(device)
        return resolved

    def _unmask_entry(self, key: str, value: Any) -> Any:
        lowered = key.lower()
        if lowered in FIELD_NAME_ARGS:
            # Names a field, column or view -- not a value. Resolving a token
            # here turned every echo of the argument (fields_returned, an
            # echoed group_by/sample_by, a refusal message quoting the
            # dimension) into a token -> plaintext oracle; see FIELD_NAME_ARGS.
            return value
        if isinstance(value, str):
            if lowered in ("filter", "filter_applied"):
                resolved = self.unmask_filter(value)
                # The expression as a whole, beside its clause values: a tool
                # that echoes the filter it was given echoes exactly this.
                _note_resolved(value, resolved)
                return resolved
            if lowered in COMPOSITE_URL_FULL:
                resolved = self.resolve_url(value)
                _note_resolved(value, resolved)
                return resolved
            if lowered in COMPOSITE_PREFIXED:
                resolved = self.resolve_prefixed(value)
                _note_resolved(value, resolved)
                return resolved
            vtype = FIELD_TYPES.get(lowered)
            if vtype in (IP, MAC, IP_OR_HOST):
                # comma-joined multi-values, same convention as the output side
                if "," in value:
                    return ",".join(self.resolve_scalar(part, vtype) for part in value.split(","))
                return self.resolve_scalar(value, vtype)
            if vtype == TEXT:
                # No comma-splitting here, unlike above: a TEXT label is a
                # free-form string (an object name, a log message) and a
                # literal comma is part of it, not a multi-value separator.
                return self.resolve_scalar(value, vtype)
            return self.resolve_scalar(value)
        if isinstance(value, list):
            return [
                self._unmask_entry(key, item) if isinstance(item, str) else self._unmask_any(item)
                for item in value
            ]
        if self._is_filter_condition(value):
            return self.unmask_filter_conditions(value)
        if isinstance(value, dict):
            # e.g. the #44 dispatcher's nested "params" object
            return self.unmask_args(value, nested=True)
        return value

    def _unmask_any(self, value: Any) -> Any:
        if self._is_filter_condition(value):
            return self.unmask_filter_conditions(value)
        if isinstance(value, dict):
            return self.unmask_args(value, nested=True)
        if isinstance(value, list):
            return [self._unmask_any(item) for item in value]
        if isinstance(value, str):
            return self.resolve_scalar(value)
        return value
