"""Pydantic parameter and output schemas for the skills layer.

The output models are the documented contract downstream automation
depends on: field names and shapes are versioned via ``SCHEMA_VERSION``
and kept stable across releases. Values sourced from FAZ pass through
verbatim inside ``dict`` fields — the skill layer never renames or
invents FAZ log/alert/incident fields; it adds structure *around* them.

All parameter models use ``extra="forbid"`` so a mistyped parameter is a
validation error instead of a silent no-op.
"""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

#: Version of the skill output schemas. Bumped only on breaking contract
#: changes; additive fields do not bump it.
SCHEMA_VERSION = 1


# --------------------------------------------------------------------- #
# Shared blocks                                                         #
# --------------------------------------------------------------------- #


class FeatureGap(BaseModel):
    """Marks a sub-capability that is not available in this result.

    Used for graceful degradation: when a backing feature is not
    licensed/enabled (or not yet implemented in this wave), the skill
    reports the gap explicitly instead of failing or silently omitting.
    """

    model_config = ConfigDict(extra="forbid")

    available: Literal[False] = False
    reason: str


# --------------------------------------------------------------------- #
# incidents (Data Access)                                               #
# --------------------------------------------------------------------- #


class IncidentsParams(BaseModel):
    """Parameters for the ``incidents`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    time_range: str = Field(
        default="7-day",
        description='Preset ("1-hour".."90-day") or custom "start|end"',
    )
    filter: str | None = Field(default=None, description='e.g. "severity==high"')
    limit: int = Field(default=50, ge=1, le=200, description="Max incidents returned")
    include_alerts: bool = Field(
        default=True, description="Correlate alerts from the same window to each incident"
    )
    alerts_scan_limit: int = Field(
        default=200, ge=1, le=2000, description="Max alerts scanned for correlation"
    )


class IncidentRecord(BaseModel):
    """One incident with best-effort correlated alerts."""

    model_config = ConfigDict(extra="forbid")

    incident: dict[str, Any] = Field(description="FAZ incident object, verbatim")
    correlated_alerts: list[dict[str, Any]] = Field(
        default_factory=list, description="FAZ alert objects linked to this incident, verbatim"
    )
    correlation_basis: str | None = Field(
        default=None, description="Which shared identifier linked the alerts (None if none found)"
    )


class IncidentsResult(BaseModel):
    """Output of the ``incidents`` skill."""

    model_config = ConfigDict(extra="forbid")

    incidents: list[IncidentRecord]
    incident_count: int
    incident_count_is_lower_bound: bool = Field(
        default=False,
        description="True when the incident page filled at limit: incident_count "
        "then counts the incidents returned, and more may lie in the window",
    )
    alerts_scanned: int = Field(
        description="Alerts examined by the linkage-key fallback scan (0 when correlation "
        "is disabled or attachments already correlated every incident)"
    )
    time_range: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# reports (Data Access)                                                 #
# --------------------------------------------------------------------- #


class ReportsParams(BaseModel):
    """Parameters for the ``reports`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    action: Literal["list", "fetch"] = Field(
        default="list", description='"list" = report history; "fetch" = download one report'
    )
    time_range: str = Field(default="7-day", description="History window (list)")
    title: str | None = Field(default=None, description="Filter history by report title (list)")
    limit: int = Field(
        default=50, ge=1, le=500, description="Max history entries returned (applied client-side)"
    )
    tid: str | int | None = Field(default=None, description="Report task ID (fetch)")
    output_format: Literal["PDF", "HTML", "CSV", "XML"] = Field(
        default="PDF", description="Download format (fetch)"
    )

    @model_validator(mode="after")
    def _fetch_requires_tid(self) -> "ReportsParams":
        if self.action == "fetch" and self.tid is None:
            raise ValueError('action="fetch" requires "tid"')
        return self


class ReportsResult(BaseModel):
    """Output of the ``reports`` skill."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["list", "fetch"]
    reports: list[dict[str, Any]] | None = Field(
        default=None, description="Report history entries, verbatim (list mode)"
    )
    report_count: int | None = None
    fetched: dict[str, Any] | None = Field(
        default=None, description="get_report_data result, verbatim (fetch mode)"
    )
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# log_search (Data Access)                                              #
# --------------------------------------------------------------------- #


class LogSearchParams(BaseModel):
    """Parameters for the ``log_search`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    logtype: str = Field(default="traffic", description="FAZ log type (traffic, event, ips, ...)")
    filter: str | None = Field(default=None, description="FAZ filter expression")
    device: str | None = Field(default=None, description="Device name or serial")
    time_range: str = "1-hour"
    limit: int = Field(default=100, ge=1, le=1000)
    timeout: int = Field(default=60, ge=1, le=300, description="Search timeout in seconds")


class LogSearchResult(BaseModel):
    """Output of the ``log_search`` skill. Rows are verbatim FAZ log rows."""

    model_config = ConfigDict(extra="forbid")

    tid: int | None = Field(description="Search task ID (reusable with fetch_more_logs)")
    logtype: str
    rows: list[dict[str, Any]]
    row_count: int
    total: int | None = None
    total_is_known: bool = False
    has_more: bool = False
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# asset_lookup (Data Access)                                            #
# --------------------------------------------------------------------- #


class AssetLookupParams(BaseModel):
    """Parameters for the ``asset_lookup`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    epids: list[int] | None = Field(
        default=None,
        min_length=1,
        description="Endpoint IDs to scope the query server-side",
    )
    hostname: str | None = Field(
        default=None, description="Case-insensitive substring match on the endpoint name"
    )
    ip: str | None = Field(
        default=None,
        description="Exact match on the endpoint IP (the 'epip' field, which the "
        "appliance returns only at detail_level='simple'; a warning is emitted "
        "if it is filtered on at a level that omits it)",
    )
    detail_level: Literal["simple", "basic", "standard"] = "standard"
    time_range: str | None = Field(
        default=None, description='Optional first-seen window, e.g. "7-day" or "start|end"'
    )
    include_vulnerabilities: bool = Field(
        default=True, description="Attach per-endpoint CVE records and severity counts"
    )
    detectby: Literal["FortiClient", "FortiGate"] | None = Field(
        default=None, description="Vulnerability detector filter"
    )
    limit: int = Field(default=50, ge=1, le=500, description="Max endpoints returned")


class AssetRecord(BaseModel):
    """One endpoint (asset) profile with its vulnerability context."""

    model_config = ConfigDict(extra="forbid")

    endpoint: dict[str, Any] = Field(description="FAZ UEBA endpoint record, verbatim")
    vulnerabilities: list[dict[str, Any]] = Field(
        default_factory=list, description="CVE records attributed to this endpoint, verbatim"
    )
    vulnerability_counts: dict[str, int] = Field(
        default_factory=dict,
        description="Vulnerability count per severity (lowercased), derived",
    )


class AssetLookupResult(BaseModel):
    """Output of the ``asset_lookup`` skill."""

    model_config = ConfigDict(extra="forbid")

    endpoints: list[AssetRecord]
    endpoint_count: int
    matched_total: int = Field(description="Endpoints matching the filters before the limit")
    unattributed_vulnerabilities: list[dict[str, Any]] = Field(
        default_factory=list,
        description="CVE records the reader returned without an attributable endpoint id",
    )
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# identity_lookup (Data Access)                                         #
# --------------------------------------------------------------------- #


class IdentityLookupParams(BaseModel):
    """Parameters for the ``identity_lookup`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    euids: list[int] | None = Field(
        default=None, description="End-user IDs to scope the query server-side"
    )
    username: str | None = Field(
        default=None, description="Case-insensitive substring match on the user name"
    )
    detail_level: Literal["basic", "standard", "extended"] = Field(
        default="standard", description='"extended" adds email/department/title/phone'
    )
    limit: int = Field(default=50, ge=1, le=500, description="Max users returned")


class IdentityLookupResult(BaseModel):
    """Output of the ``identity_lookup`` skill. Records are verbatim."""

    model_config = ConfigDict(extra="forbid")

    users: list[dict[str, Any]] = Field(description="FAZ UEBA end-user records, verbatim")
    user_count: int
    matched_total: int = Field(description="Users matching the filters before the limit")
    detail_level: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# alert_rules (Data Access)                                             #
# --------------------------------------------------------------------- #


class AlertRulesParams(BaseModel):
    """Parameters for the ``alert_rules`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    handler_type: Literal["basic", "correlation", "both"] = "both"
    name: str | None = Field(
        default=None, description="Case-insensitive substring match on the handler name"
    )
    limit: int = Field(default=100, ge=1, le=500, description="Max handlers returned")


class AlertRuleHandler(BaseModel):
    """One alert handler (detection rule set) with its class."""

    model_config = ConfigDict(extra="forbid")

    handler_class: Literal["basic", "correlation"]
    handler: dict[str, Any] = Field(description="FAZ alert-handler definition, verbatim")


class AlertRulesResult(BaseModel):
    """Output of the ``alert_rules`` skill."""

    model_config = ConfigDict(extra="forbid")

    handlers: list[AlertRuleHandler]
    handler_count: int
    matched_total: int = Field(description="Handlers matching the filters before the limit")
    rule_count: int = Field(description="Total rules across the returned handlers, derived")
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# triage (Analysis)                                                     #
# --------------------------------------------------------------------- #


class TriageParams(BaseModel):
    """Parameters for the ``triage`` skill. Exactly one subject required."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    alert_id: str | None = None
    incident_id: str | None = None
    context_time_range: str = Field(
        default="24-hour", description="Window for surrounding-activity context"
    )

    @model_validator(mode="after")
    def _exactly_one_subject(self) -> "TriageParams":
        if bool(self.alert_id) == bool(self.incident_id):
            raise ValueError('provide exactly one of "alert_id" or "incident_id"')
        return self


class TriageAssessment(BaseModel):
    """Deterministic, rule-derived assessment — no inference, no fabrication.

    ``priority`` maps 1:1 from the FAZ severity field (critical→urgent,
    high→high, medium→medium, low→low, other/absent→informational);
    ``basis`` lists every observation that fed the mapping so the
    assessment is fully auditable.
    """

    model_config = ConfigDict(extra="forbid")

    priority: Literal["urgent", "high", "medium", "low", "informational"]
    severity: str | None = Field(description="FAZ severity, verbatim")
    acknowledged: bool | None = Field(description="Alert ack state if known")
    basis: list[str] = Field(description="Observations the priority was derived from")


class TriageResult(BaseModel):
    """Output of the ``triage`` skill: an evidence bundle plus a
    deterministic assessment scaffold."""

    model_config = ConfigDict(extra="forbid")

    subject_type: Literal["alert", "incident"]
    subject: dict[str, Any] = Field(description="FAZ alert or incident object, verbatim")
    subject_details: dict[str, Any] | None = Field(
        default=None,
        description="Entity enrichment for an alert subject (devs/epids/euids from "
        "alerts/extra-details), verbatim; None for incident subjects",
    )
    triggering_logs: list[dict[str, Any]] = Field(
        default_factory=list, description="Logs attached to the subject alert, verbatim"
    )
    related: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Related objects (incidents for an alert; alerts for an incident), verbatim",
    )
    related_unverified: bool = Field(
        default=False,
        description="True when the alert carries no incident linkage and every "
        "attachment lookup failed: related then lists the incidents of the context "
        "window, not the ones the alert is attached to",
    )
    incidents_truncated: bool = Field(
        default=False,
        description="True when the page of context incidents an alert was checked "
        "against was full (50): only the first 50 incidents returned for the window "
        "were checked, so an empty related is not a clean negative",
    )
    attachments_truncated: bool = Field(
        default=False,
        description="True when the attachment page (200) of one or more context "
        "incidents filled without the alert on it: the rest of their attachments were "
        "not checked, so their membership is unknown. related lists only the incidents "
        "the alert was found on, so an empty related is not a clean negative",
    )
    context_stats: dict[str, Any] | None = Field(
        default=None, description="Alert/incident stats for the context window, verbatim"
    )
    assessment: TriageAssessment
    enrichment: FeatureGap = Field(
        description="Indicator enrichment slot — unavailable until the Wave-2 SOAR reader"
    )
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# incident_summary (Analysis)                                       #
# --------------------------------------------------------------------- #


class IncidentSummaryParams(BaseModel):
    """Parameters for the ``incident_summary`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    incident_id: str
    time_range: str = Field(default="7-day", description="Window for related alerts and threats")
    max_alerts: int = Field(default=10, ge=1, le=50, description="Max related alerts included")
    max_logs_per_alert: int = Field(default=20, ge=1, le=100)
    include_top_threats: bool = Field(
        default=True, description="Include the FortiView threat landscape section"
    )


class AlertEvidence(BaseModel):
    """One related alert with its triggering logs."""

    model_config = ConfigDict(extra="forbid")

    alert: dict[str, Any]
    logs: list[dict[str, Any]] = Field(default_factory=list)


class TimelineEntry(BaseModel):
    """One dated observation, derived from timestamps present in the data."""

    model_config = ConfigDict(extra="forbid")

    timestamp: int | str
    source: Literal["incident", "alert"]
    description: str


class IncidentSummary(BaseModel):
    """Output of the ``incident_summary`` skill."""

    model_config = ConfigDict(extra="forbid")

    incident: dict[str, Any] = Field(description="FAZ incident object, verbatim")
    alerts: list[AlertEvidence] = Field(default_factory=list)
    threat_landscape: list[dict[str, Any]] | FeatureGap = Field(
        description="Top threats in the window, verbatim — or the gap marker"
    )
    timeline: list[TimelineEntry] = Field(
        default_factory=list,
        description="Chronological view derived from available timestamps (best-effort)",
    )
    counts: dict[str, int] = Field(
        description="alerts listed, alerts_found (linked alerts found, before the "
        "max_alerts cut) and evidence_logs of the listed alerts"
    )
    alerts_found_is_lower_bound: bool = Field(
        default=False,
        description="True when the page the linked alerts were read from filled at its "
        "limit (200 attachments, or 500 alerts on the linkage-key fallback): "
        "alerts_found then counts the alerts on that page, and more may be linked",
    )
    time_range: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# threat_intel (Enrichment)                                             #
# --------------------------------------------------------------------- #


class IndicatorSpec(BaseModel):
    """One explicit indicator to enrich."""

    model_config = ConfigDict(extra="forbid")

    value: str = Field(description="The indicator value (an IP, URL or domain)")
    type: Literal["IP", "URL", "Domain"]


class ThreatIntelParams(BaseModel):
    """Parameters for the ``threat_intel`` skill.

    Subjects come from ``indicators`` (explicit) and/or from the SOAR
    indicators linked to ``alert_id``/``incident_id`` (resolved); at
    least one source is required, and both may be combined (the union is
    enriched, de-duplicated).
    """

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    indicators: list[IndicatorSpec] | None = Field(
        default=None, description="Explicit indicators to enrich (IP/URL/Domain)"
    )
    alert_id: str | None = Field(
        default=None, description="Resolve and enrich the indicators linked to this alert"
    )
    incident_id: str | None = Field(
        default=None, description="Resolve and enrich the indicators linked to this incident"
    )
    detail_level: Literal["standard", "extended"] = Field(
        default="standard",
        description='"extended" attaches the raw enrichment-detail from the reputation source',
    )
    time_range: str | None = Field(
        default=None,
        description='Optional window ("7-day" or "start|end") for the linked-indicator '
        "and enrichment lookups; omit to search all time (SOAR otherwise drops "
        "indicators older than 7 days). The threat-landscape context uses this window "
        'too ("24-hour" when omitted).',
    )
    include_threat_landscape: bool = Field(
        default=True, description="Include the FortiView top-threats context section"
    )

    @model_validator(mode="after")
    def _subject_sources(self) -> "ThreatIntelParams":
        if not self.indicators and not self.alert_id and not self.incident_id:
            raise ValueError('provide "indicators", "alert_id" or "incident_id"')
        if self.alert_id and self.incident_id:
            raise ValueError('provide at most one of "alert_id" or "incident_id"')
        return self


class EnrichmentSource(BaseModel):
    """One reputation engine's verdict, normalized from the raw detail.

    FortiGuard and VirusTotal (and any other configured connector) each
    report in their own shape; this flattens the signal a SOC analyst
    reads first — the source name, its category/verdict, confidence, and a
    link to the source's own page. Extra fields vary by engine (e.g.
    VirusTotal's per-vendor ``categories`` and community ``votes``), so
    unknown keys are allowed. The verbatim per-source payload always
    remains under ``record['enrichment-detail']``.
    """

    model_config = ConfigDict(extra="allow")

    source: str = Field(description="Reputation engine, e.g. 'FortiGuard-CTS' or 'VirusTotal'")
    verdict: str | None = Field(
        default=None, description="This engine's category/verdict for the indicator"
    )
    confidence: str | int | None = Field(default=None, description="This engine's confidence")
    link: str | None = Field(default=None, description="URL to this engine's own report")


class IndicatorEnrichmentRecord(BaseModel):
    """One indicator with its stored SOAR reputation.

    ``reputation``/``confidence``/``status`` are verbatim convenience
    copies of the row's ``enrichment-*`` fields (FAZ's fused verdict across
    engines); ``sources`` breaks that verdict down per reputation engine
    (populated only at ``detail_level='extended'``, where the raw per-source
    detail is fetched); ``record`` is the full matched indicator row. The
    reputation fields are ``None`` (and ``record`` is ``None``) when the
    lookup failed or SOAR holds no row for the value — the accompanying
    warning names which.
    """

    model_config = ConfigDict(extra="forbid")

    value: str
    type: str
    reputation: str | None = Field(
        default=None,
        description="FAZ fused 'enrichment-reputation', verbatim "
        "(Good/Suspicious/Malicious/NoReputationAvailable)",
    )
    confidence: int | str | None = Field(
        default=None, description="Fused 'enrichment-confidence' (0-100), verbatim"
    )
    status: str | None = Field(default=None, description="'enrichment-status', verbatim")
    sources: list[EnrichmentSource] = Field(
        default_factory=list,
        description="Per-engine verdict breakdown (extended detail only; empty otherwise)",
    )
    record: dict[str, Any] | None = Field(
        default=None,
        description="Matched FAZ indicator row, verbatim (uuids; plus "
        "'enrichment-detail' at detail_level='extended')",
    )


class ThreatIntelResult(BaseModel):
    """Output of the ``threat_intel`` skill.

    Honest caveat: this reads *stored* SOAR enrichment only — it never
    triggers a new reputation lookup. An indicator FAZ has not yet
    enriched comes back with reputation ``NoReputationAvailable`` or with
    no matched row at all; that means "not looked up", not "clean".
    """

    model_config = ConfigDict(extra="forbid")

    indicators: list[IndicatorEnrichmentRecord]
    indicator_count: int
    threat_landscape: list[dict[str, Any]] | FeatureGap = Field(
        description="Top threats in the window, verbatim — or the gap marker"
    )
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# identity_profile (Enrichment)                                         #
# --------------------------------------------------------------------- #


class IdentityProfileParams(BaseModel):
    """Parameters for the ``identity_profile`` skill. Exactly one of
    ``euid`` or ``username`` identifies the user."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    euid: int | None = Field(default=None, description="End-user ID (scoped server-side)")
    username: str | None = Field(
        default=None,
        description="Case-insensitive EXACT match on the user name ('euname'); "
        "use the identity_lookup skill for substring discovery",
    )
    detail_level: Literal["basic", "standard", "extended"] = Field(
        default="standard",
        description='Detail for the user record; "extended" adds contact fields',
    )
    time_range: str = Field(default="24-hour", description="Window for the recent-activity search")
    activity_limit: int = Field(
        default=100, ge=1, le=1000, description="Max activity log rows returned"
    )
    include_endpoints: bool = Field(
        default=True, description="Attach the user's associated endpoints"
    )
    include_activity: bool = Field(
        default=True,
        description="Attach recent auth-failure/VPN event logs (consumes one logview search slot)",
    )

    @model_validator(mode="after")
    def _exactly_one_identifier(self) -> "IdentityProfileParams":
        if (self.euid is None) == (self.username is None):
            raise ValueError('provide exactly one of "euid" or "username"')
        return self


class IdentityProfileResult(BaseModel):
    """Output of the ``identity_profile`` skill."""

    model_config = ConfigDict(extra="forbid")

    user: dict[str, Any] = Field(description="FAZ UEBA end-user record, verbatim")
    endpoints: list[dict[str, Any]] = Field(
        default_factory=list,
        description="UEBA endpoint records whose 'user' association list names this user, verbatim",
    )
    recent_activity: list[dict[str, Any]] | FeatureGap = Field(
        description="Auth-failure / VPN event-log rows for the user in the "
        "window, verbatim — or the gap marker"
    )
    activity_clause: str = Field(
        description="The event-log clause the activity search joined to the "
        "user: failed logins or VPN activity"
    )
    counts: dict[str, int] = Field(description="endpoints / activity_rows totals")
    time_range: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# app_usage (Enrichment)                                                #
# --------------------------------------------------------------------- #


class AppUsageParams(BaseModel):
    """Parameters for the ``app_usage`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    time_range: str = Field(
        default="24-hour",
        description='Preset ("1-hour".."30-day") or custom "start|end"',
    )
    device: str | None = Field(
        default=None,
        description="Device filter (serial number or name), forwarded to every section",
    )
    top_limit: int = Field(
        default=20, ge=1, le=100, description="Top-N size for each FortiView section"
    )
    include_dlp: bool = Field(
        default=True,
        description="Include the DLP events section (the skill's only slot-bounded log search)",
    )
    dlp_limit: int = Field(default=100, ge=1, le=1000, description="Max DLP events returned")


class AppUsageResult(BaseModel):
    """Output of the ``app_usage`` skill.

    A context bundle with no single subject: every section is best-effort
    and degrades independently to a ``FeatureGap``, so a partial result is
    still a success. Rows are verbatim FAZ records.
    """

    model_config = ConfigDict(extra="forbid")

    applications: list[dict[str, Any]] | FeatureGap = Field(
        description="Top applications in the window, verbatim — or the gap marker"
    )
    websites: list[dict[str, Any]] | FeatureGap = Field(
        description="Top websites in the window, verbatim — or the gap marker"
    )
    cloud_applications: list[dict[str, Any]] | FeatureGap = Field(
        description="Top cloud/SaaS applications (shadow-IT signal), verbatim — or the gap marker"
    )
    dlp_events: list[dict[str, Any]] | FeatureGap = Field(
        description="DLP log rows in the window, verbatim — or the gap marker"
    )
    counts: dict[str, int] = Field(description="Row count per section (0 for gap sections)")
    time_range: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# network_context (Enrichment)                                          #
# --------------------------------------------------------------------- #


class NetworkContextParams(BaseModel):
    """Parameters for the ``network_context`` skill."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    time_range: str = Field(
        default="24-hour",
        description='Preset ("1-hour".."30-day") or custom "start|end"',
    )
    vpn_time_range: str | None = Field(
        default=None,
        description="Window for the VPN section only. The site-to-site IPsec "
        "FortiView is session-bucketed, so long-lived tunnels only appear over "
        "a wide lookback; when unset the section is floored to 90-day "
        "independent of time_range.",
    )
    device: str | None = Field(
        default=None, description="Device filter (name or serial), forwarded to every read"
    )
    top_limit: int = Field(default=20, ge=1, le=100, description="Max rows per section")
    include_geo: bool = Field(default=True, description="Include the top-countries (geo) section")
    include_vpn: bool = Field(default=True, description="Include the IPsec VPN tunnel section")


class NetworkContextResult(BaseModel):
    """Output of the ``network_context`` skill. Rows are verbatim FortiView rows."""

    model_config = ConfigDict(extra="forbid")

    top_destinations: list[dict[str, Any]] | FeatureGap = Field(
        description="Top destination IPs in the window, verbatim — or the gap marker"
    )
    top_sources: list[dict[str, Any]] | FeatureGap = Field(
        description="Top source IPs in the window, verbatim — or the gap marker"
    )
    top_countries: list[dict[str, Any]] | FeatureGap = Field(
        description="Top destination countries (geo), verbatim — or the gap marker"
    )
    vpn_tunnels: list[dict[str, Any]] | FeatureGap = Field(
        description="Site-to-site IPsec tunnel rows, verbatim — or the gap marker"
    )
    counts: dict[str, int] = Field(description="Rows per section (0 for a gap section)")
    time_range: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# risk_assessment (Enrichment)                                          #
# --------------------------------------------------------------------- #


class RiskAssessmentParams(BaseModel):
    """Parameters for the ``risk_assessment`` skill. Exactly one entity required."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    epid: int | None = Field(default=None, description="UEBA endpoint ID to score")
    euid: int | None = Field(default=None, description="UEBA end-user ID to score")
    time_range: str = Field(
        default="7-day", description="Window for the threat and auth-failure dimensions"
    )
    detectby: Literal["FortiClient", "FortiGate"] | None = Field(
        default=None, description="Vulnerability detector filter, forwarded to the CVE reader"
    )

    @model_validator(mode="after")
    def _exactly_one_entity(self) -> "RiskAssessmentParams":
        if (self.epid is None) == (self.euid is None):
            raise ValueError('provide exactly one of "epid" or "euid"')
        return self


class RiskDimension(BaseModel):
    """One scored risk dimension: raw inputs, normalized subscore, weight.

    ``raw_counts`` holds the exact inputs the subscore was computed from
    (severity counts, or ``{"failures": n}``). It is empty when the
    dimension's read was unavailable — that case is always named in the
    result's ``dimensions_unavailable`` and ``warnings``, so an empty read
    is distinguishable from a genuine zero. An unavailable dimension's
    ``subscore`` is 0 and is not part of the composite.
    """

    model_config = ConfigDict(extra="forbid")

    raw_counts: dict[str, int] = Field(
        description="Raw inputs behind the subscore (empty when the read was unavailable)"
    )
    subscore: int = Field(
        ge=0,
        le=100,
        description="Normalized 0-100 dimension score (0, and left out of the "
        "composite, when the dimension is unavailable)",
    )
    weight: float = Field(
        description="This dimension's weight in the composite when all three "
        "dimensions ran; the composite renormalises the weights of the "
        "dimensions that ran"
    )


class RiskAssessmentResult(BaseModel):
    """Output of the ``risk_assessment`` skill — a fully auditable score.

    Formula (deterministic, no inference; weights are the module-level
    constants ``_W_VULN``/``_W_THREAT``/``_W_AUTH`` in ``handlers``):

    - vulnerability = min(100, critical*25 + high*10 + medium*3 + low*1)
      over CVE severity counts for the entity's endpoint(s)
    - threat = min(100, critical*25 + high*10 + medium*3) over threat
      detections tied to the entity in the window, by the level a
      top-threats row carries: ``severity``, else ``level_s``, else
      ``threatlevel`` 1 to 4
    - auth_failure = min(100, failures*5) over the failed logins in the event
      log tied to the entity in the window. ``failed_login_clause`` is the
      clause that decides what a failed login is
    - composite_score = round(0.40*vulnerability + 0.35*threat
      + 0.25*auth_failure) when all three dimensions ran. A dimension that
      did not run is left out and the weights of the rest are renormalised
      to sum to 1: round(sum(weight*subscore) / sum(weight)) over the
      dimensions that ran. Vulnerability 50 and auth_failure 20 with threat
      unavailable give (0.40*50 + 0.25*20) / 0.65 = 38.46, so 38.
    - band: 0-24 "low", 25-49 "medium", 50-74 "high", 75-100 "critical"

    Severity labels are matched case-insensitively; labels outside the
    scoring table still appear in ``raw_counts`` but contribute 0 points.
    A dimension that did not run is **named in ``dimensions_unavailable``
    and in warnings** and is not scored as 0: the composite covers
    ``dimensions_scored`` of the three dimensions and is never silently
    presented as complete. A dimension that ran and found nothing is a real
    0 and stays in. For an end-user the threat dimension never runs:
    FortiView top-threats accepts no user filter. When no dimension ran
    there is no score, and ``composite_score`` and ``band`` are null.
    """

    model_config = ConfigDict(extra="forbid")

    entity: dict[str, Any] = Field(
        description="The scored entity: type, id, and the verbatim UEBA record"
    )
    vulnerability: RiskDimension
    threat: RiskDimension
    auth_failure: RiskDimension
    failed_login_clause: str = Field(
        description="The event-log clause the auth_failure dimension counted: "
        "what was taken for a failed login"
    )
    composite_score: int | None = Field(
        ge=0,
        le=100,
        description="Weighted composite over the dimensions that ran, rounded; "
        "null when no dimension ran",
    )
    band: Literal["low", "medium", "high", "critical"] | None = Field(
        description="Band of the composite; null when no dimension ran"
    )
    dimensions_scored: int = Field(
        ge=0,
        le=3,
        description="How many of the three dimensions the composite covers",
    )
    dimensions_unavailable: list[Literal["vulnerability", "threat", "auth_failure"]] = Field(
        default_factory=list,
        description="The dimensions that did not run and are left out of the composite",
    )
    time_range: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# investigate (Analysis)                                                #
# --------------------------------------------------------------------- #


class InvestigateParams(BaseModel):
    """Parameters for the ``investigate`` skill. Exactly one subject required."""

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    alert_id: str | None = None
    incident_id: str | None = None
    time_range: str = Field(
        default="7-day",
        description="Window for the summary and threat-landscape sections (and "
        "the triage surrounding-activity context). The indicator lookups are "
        "not limited to it: reputation is a property of the indicator, not of "
        "the window",
    )
    detail_level: Literal["standard", "extended"] = Field(
        default="standard",
        description="Indicator-enrichment detail, passed through to the threat_intel composition",
    )
    include_threat_landscape: bool = Field(
        default=True, description="Include the FortiView top-threats context section"
    )
    include_entities: bool = Field(
        default=True,
        description="Attach UEBA asset/identity context for endpoint/user ids "
        "carried by the subject",
    )

    @model_validator(mode="after")
    def _exactly_one_subject(self) -> "InvestigateParams":
        if bool(self.alert_id) == bool(self.incident_id):
            raise ValueError('provide exactly one of "alert_id" or "incident_id"')
        return self


class Investigation(BaseModel):
    """Output of the ``investigate`` skill — one consolidated analyst view.

    Pure composition: every section is the validated output of an existing
    skill (triage / incident_summary / threat_intel / asset_lookup /
    identity_lookup), nested by reference — no fields are renamed or
    re-shaped. ``triage`` is the subject section and the skill's only hard
    fail; every other section degrades independently to a ``FeatureGap``.
    Each nested result keeps its own ``warnings``; the top-level
    ``warnings`` list aggregates them all with a section prefix. The nested
    triage result's ``enrichment`` slot stays a gap by design — this
    skill's ``threat_intel`` section is its Wave-2 replacement.
    """

    model_config = ConfigDict(extra="forbid")

    subject_type: Literal["alert", "incident"]
    headline: str = Field(
        description="Deterministic one-line rollup (mapped priority plus "
        "per-section counts) — derived, no inference"
    )
    triage: TriageResult = Field(
        description="Evidence bundle + deterministic assessment for the subject"
    )
    summary: IncidentSummary | FeatureGap = Field(
        description="Deep summary of the subject incident (or the incident the "
        "alert is attached to) — or the gap marker"
    )
    threat_intel: ThreatIntelResult | FeatureGap = Field(
        description="Reputation enrichment of the subject's linked indicators, "
        "with the threat-landscape context — or the gap marker"
    )
    assets: AssetLookupResult | FeatureGap = Field(
        description="UEBA asset profiles for endpoint ids carried by the "
        "subject — or the gap marker"
    )
    identities: IdentityLookupResult | FeatureGap = Field(
        description="UEBA identity records for end-user ids carried by the "
        "subject — or the gap marker"
    )
    time_range: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# hunt (Analysis)                                                       #
# --------------------------------------------------------------------- #


class IndicatorSubject(BaseModel):
    """One indicator to hunt for across the estate (an IOC)."""

    model_config = ConfigDict(extra="forbid")

    value: str = Field(description="The indicator value (IP, URL, domain, or file hash)")
    type: Literal["IP", "URL", "Domain", "Hash"] = Field(
        description="Indicator class; only IP/URL/Domain get SOAR reputation enrichment"
    )


class HuntParams(BaseModel):
    """Parameters for the ``hunt`` skill. Exactly one subject is required.

    Three mutually exclusive subject shapes, matching how an analyst opens
    a hunt:

    - ``indicator`` — an IOC (IP/URL/domain/hash) to sweep the estate for.
    - ``entity`` — an ``epid:N`` / ``euid:N`` to profile for abnormal
      behaviour (the behaviour half).
    - ``filter`` and/or ``ttp`` — a free-form hypothesis to sweep on (a raw
      FAZ filter expression and/or a TTP hint folded into the sweep filter).

    The two halves are driven by which subject is given: an ``indicator``
    or ``filter``/``ttp`` runs the hunt (sweep) half; an ``entity`` runs
    the behaviour half. (An ``entity`` also runs a light entity-scoped
    sweep so "look at this host" still surfaces where it appears.)
    """

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    indicator: IndicatorSubject | None = Field(
        default=None, description="An IOC to sweep the estate for (hunt half)"
    )
    entity: str | None = Field(
        default=None,
        description="An entity to profile for abnormal behaviour: an endpoint "
        "id ('epid:6676') or an end-user id ('euid:42'). Mutually exclusive "
        "with indicator/filter/ttp.",
    )
    filter: str | None = Field(
        default=None,
        min_length=1,
        description="A raw FAZ filter expression to sweep on (hypothesis hunt). "
        "Passed to the log sweep as written, without its surrounding "
        "whitespace. The caller owns its correctness.",
    )
    ttp: str | None = Field(
        default=None,
        description="A TTP / technique hint. Combined with 'filter' into the "
        "sweep filter as an 'attack' substring match when no filter is given; "
        "recorded in the result either way. Not a MITRE lookup.",
    )
    time_range: str = Field(
        default="7-day",
        description="Window for the sweep, the behavioural detections and the "
        "threat-landscape context. Windows wider than 7 days are capped to "
        "7-day (the sweep consumes logview search slots); the cap is reported "
        "in warnings. The indicator's SOAR reputation lookup is not limited "
        "to it.",
    )
    sweep_logtypes: list[str] = Field(
        default_factory=lambda: ["traffic", "attack", "app-ctrl", "dns"],
        min_length=1,
        description="Log types swept for the indicator/TTP/filter. Each is one "
        "logview search slot; the total is capped by max_sweep_searches. "
        "('attack' is FAZ's IPS log type; 'ips' is not a valid FAZ logtype.) "
        "A Hash indicator also sweeps 'virus', the log type that carries file "
        "hashes, when it is not listed.",
    )
    max_sweep_searches: int = Field(
        default=6,
        ge=1,
        le=20,
        description="Hard cap on sweep log_search calls (slots). Log types "
        "beyond the cap are dropped and named in warnings — never silently "
        "truncated.",
    )
    sweep_limit: int = Field(
        default=100, ge=1, le=1000, description="Max rows per sweep log search"
    )
    detail_level: Literal["standard", "extended"] = Field(
        default="standard",
        description="Indicator-enrichment detail passed through to threat_intel",
    )
    anomaly_percentile: float = Field(
        default=90.0,
        ge=0.0,
        le=100.0,
        description="Risk-percentile threshold for flagging an endpoint entity "
        "anomalous. risk_score runs low in practice (0.06–0.25 on the worst "
        "hosts), so the anomaly signal is the entity's rank WITHIN the estate's "
        "current risk distribution, not a fixed score. An endpoint at or above "
        "this percentile (and any endpoint carrying critical/high vuln-stats or "
        "a behavioural detection) is flagged.",
    )
    include_threat_landscape: bool = Field(
        default=True, description="Include the FortiView top-threats context section"
    )
    include_estate_stats: bool = Field(
        default=True,
        description="Attach the ADOM-wide UEBA count denominators (new/total "
        "endpoints or end-users this window) for context, when the reader is "
        "available. Estate-scale denominators only — never a per-entity "
        "baseline; degrades to a gap when unavailable.",
    )

    @field_validator("filter")
    @classmethod
    def _filter_not_blank(cls, value: str | None) -> str | None:
        # min_length lets a filter of whitespace only through, and it was
        # then sent as the sweep filter.
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("filter is blank: pass a FAZ filter expression or leave it out")
        return value

    @model_validator(mode="after")
    def _exactly_one_subject(self) -> "HuntParams":
        # indicator, entity and (filter|ttp) are the three subject shapes;
        # exactly one shape must be provided. filter and ttp together count
        # as a single (hypothesis) shape.
        shapes = [
            self.indicator is not None,
            self.entity is not None,
            (self.filter is not None or self.ttp is not None),
        ]
        if sum(shapes) != 1:
            raise ValueError(
                'provide exactly one subject: "indicator", "entity", or "filter"/"ttp"'
            )
        return self


class SweepMatch(BaseModel):
    """The sweep result for one log type: verbatim matched rows, or a gap.

    ``rows`` are verbatim FAZ log rows the sweep filter matched. Degrades to
    a ``FeatureGap`` when that search failed or was dropped by the fan-out
    cap — never silently omitted.

    ``pivot_filter`` is the clause this log type's search ran on. ``rows``
    is one page: when ``has_more`` is true the page filled, more rows may
    have matched, and ``row_count`` is a lower bound, not the number of
    matches.
    """

    model_config = ConfigDict(extra="forbid")

    logtype: str
    pivot_filter: str | None = Field(
        default=None,
        description="The filter clause this log type's search ran on (None when "
        "the search was dropped by the fan-out cap and never ran)",
    )
    rows: list[dict[str, Any]] | FeatureGap = Field(
        description="Verbatim matched rows — or the gap marker for this log type"
    )
    row_count: int = Field(default=0, description="Row count (0 for a gap section)")
    has_more: bool = Field(
        default=False,
        description="True when this page filled, so more rows may have matched "
        "(the search reported more, or a total that is a lower bound); row_count "
        "is then a lower bound",
    )


class HuntSweep(BaseModel):
    """The hunt (sweep) half: where the indicator/TTP/filter appears.

    ``pivot_filter`` is the exact filter clause every sweep search ran on,
    when they all ran on one; each ``SweepMatch`` carries the clause its own
    search ran on, so the hunt is auditable and never a guess. ``matches``
    is one ``SweepMatch`` per swept log type. ``threat_intel`` enriches an
    IP/URL/Domain indicator with stored SOAR reputation (a gap for a hash,
    a bare filter, or when SOAR is unavailable).
    """

    model_config = ConfigDict(extra="forbid")

    pivot_filter: str | None = Field(
        description="The filter clause the sweep searches ran on. None when they "
        "did not all run on the same one (a Domain indicator is matched on qname "
        "in dns logs and on hostname elsewhere): each match's pivot_filter then "
        "shows its own"
    )
    ttp: str | None = Field(default=None, description="The TTP hint, recorded verbatim")
    matches: list[SweepMatch] = Field(default_factory=list)
    threat_intel: ThreatIntelResult | FeatureGap = Field(
        description="Stored SOAR reputation for an IP/URL/Domain indicator, plus "
        "the threat-landscape context — or the gap marker"
    )
    total_matches: int = Field(
        description="Sum of row counts across every available match; a lower "
        "bound when total_matches_is_lower_bound is true"
    )
    total_matches_is_lower_bound: bool = Field(
        default=False,
        description="True when any sweep search returned a page that filled (its "
        "match has has_more): total_matches then counts the rows returned, and "
        "more rows may have matched",
    )
    sweep_searches_run: int = Field(description="Sweep log_search slots actually consumed")
    sweep_searches_dropped: int = Field(
        description="Log types skipped by the max_sweep_searches cap"
    )


class EntityBehavior(BaseModel):
    """The behaviour half for one entity — FAZ-provided signals only.

    The anomaly call is **relative/percentile-based**, never a fixed
    threshold: FAZ's ``risk_score`` runs low in practice (0.06–0.25 even on
    the worst hosts), so an endpoint's real signal is where its risk_score
    ranks *within the estate's current risk distribution* — carried here as
    ``risk_percentile`` (0–100, the share of estate endpoints it scores at
    or above) — plus its per-severity ``vuln_stats`` and its behavioural
    alert-handler / IOC detections in the window.

    End-users carry no ``risk_score`` (only ``importance``), so their
    ``risk_score``/``risk_percentile`` are ``None`` and the anomaly call
    leans on ``importance`` + behavioural detections.

    ``anomalous`` is the derived verdict; ``anomaly_basis`` lists every
    observation that fed it, so the call is fully auditable.
    """

    model_config = ConfigDict(extra="forbid")

    entity_type: Literal["endpoint", "enduser"]
    entity_ref: str = Field(description="epid/euid that identifies this entity, verbatim")
    record: dict[str, Any] = Field(description="The FAZ UEBA record, verbatim")
    risk_score: float | None = Field(
        default=None, description="FAZ-computed endpoint risk_score, verbatim (None for end-users)"
    )
    risk_percentile: float | None = Field(
        default=None,
        description="The entity's risk_score rank within the estate distribution "
        "(0–100; the % of endpoints scoring at or below it). None for end-users "
        "or when the estate is too small to rank.",
    )
    importance: str | int | None = Field(
        default=None, description="FAZ 'importance' for the entity, verbatim"
    )
    vuln_stats: dict[str, int] = Field(
        default_factory=dict,
        description="Per-severity vulnerability counts from the entity's UEBA "
        "'vuln-stats' (cnt_cri/hig/med/low/inf), derived",
    )
    behavioral_detections: list[dict[str, Any]] | FeatureGap = Field(
        description="The entity's behavioural alert-handler / IOC alerts in the "
        "window, verbatim (FAZ's own anomaly detections) — or the gap marker"
    )
    detection_count: int = Field(default=0, description="Behavioural detections (0 for a gap)")
    alerts_truncated: bool = Field(
        default=False,
        description="True when the alert page the detections were narrowed from "
        "was full (200 alerts): only the first 200 alerts returned for the "
        "window were examined, so detection_count is a lower bound and zero "
        "detections is not a clean negative",
    )
    anomalous: bool | None = Field(
        description="Derived anomaly verdict (percentile + vuln + detections). None "
        "when no flag fired and the behavioural detections could not be read: the "
        "verdict is then undetermined, not normal"
    )
    anomaly_basis: list[str] = Field(
        description="Every observation the anomaly verdict was derived from"
    )


class EstateContext(BaseModel):
    """Estate-scale denominators for the window — context, not a baseline.

    ADOM-wide UEBA count snapshots (total/new endpoints or end-users). Used
    only to normalise the behaviour half ("this host is 1 of N"); never a
    per-entity baseline. A ``FeatureGap`` when the reader is unavailable.
    """

    model_config = ConfigDict(extra="forbid")

    endpoints: dict[str, Any] | FeatureGap = Field(
        description="ADOM-wide endpoint count snapshot, verbatim — or the gap marker"
    )
    endusers: dict[str, Any] | FeatureGap = Field(
        description="ADOM-wide end-user count snapshot, verbatim — or the gap marker"
    )
    ranked_endpoint_total: int = Field(
        default=0,
        description="Endpoints carrying a numeric risk_score used to build the "
        "percentile distribution (the real denominator behind risk_percentile)",
    )


class HuntResult(BaseModel):
    """Output of the ``hunt`` skill.

    A proactive sweep: the ``sweep`` half (where an indicator/TTP/filter
    appears across the estate, verbatim matched rows + SOAR reputation) and
    the ``behavior`` half (one entity's FAZ-provided behavioural signals,
    anomaly-scored by percentile). Which halves run depends on the subject;
    an unused half is a ``FeatureGap``. Every section degrades independently;
    the top-level ``warnings`` aggregate the nested ones with a prefix.

    Slot cost: the sweep runs up to ``max_sweep_searches`` logview searches
    (one per swept log type, capped); the behaviour half's UEBA/alert reads
    are plain GETs. Windows are capped to 7-day for the slot-consuming
    sweep. See the handler docstring.
    """

    model_config = ConfigDict(extra="forbid")

    subject_type: Literal["indicator", "entity", "hypothesis"]
    headline: str = Field(
        description="Deterministic one-line rollup (subject + match/anomaly "
        "counts) — derived, no inference"
    )
    sweep: HuntSweep | FeatureGap = Field(
        description="The hunt half: estate sweep for the indicator/TTP/filter — "
        "or the gap marker for a pure entity subject with no sweep pivot"
    )
    behavior: EntityBehavior | FeatureGap = Field(
        description="The behaviour half: one entity's percentile-calibrated "
        "anomaly profile — or the gap marker for a non-entity subject"
    )
    estate: EstateContext | FeatureGap = Field(
        description="Estate-scale denominators for the window (context) — or the "
        "gap marker when disabled/unavailable"
    )
    time_range: str
    warnings: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------- #
# investigate_deep (Analysis)                                           #
# --------------------------------------------------------------------- #


class DeepInvestigateParams(BaseModel):
    """Parameters for the ``investigate_deep`` skill.

    Exactly one subject is required: a reactive ``incident_id`` XOR
    ``alert_id`` (which runs the full backward+forward pass), or a bare
    ``entity`` (an ``epid:N`` / ``euid:N`` / an IP) for the forward-only
    blast-radius case (no incident to trace backward from).
    """

    model_config = ConfigDict(extra="forbid")

    adom: str | None = None
    alert_id: str | None = None
    incident_id: str | None = None
    entity: str | None = Field(
        default=None,
        description="Forward-only subject when there is no incident: an "
        "endpoint id ('epid:1001'), an end-user id ('euid:42'), or a bare "
        "IPv4/IPv6 address. Mutually exclusive with alert_id/incident_id.",
    )
    time_range: str = Field(
        default="7-day",
        description="Window for the base investigation, the root-cause ordering "
        "and every forward lateral search. Windows wider than 7 days are "
        "capped to 7-day (the forward searches consume slots); the cap is "
        "reported in warnings.",
    )
    detail_level: Literal["standard", "extended"] = Field(
        default="standard",
        description="Indicator-enrichment detail, passed through to the base "
        "investigate composition (reactive subjects only)",
    )
    include_threat_landscape: bool = Field(
        default=True,
        description="Include the FortiView top-threats context in the base investigate",
    )
    impact_logtypes: list[str] = Field(
        default_factory=lambda: ["traffic", "dns", "app-ctrl", "dlp"],
        min_length=1,
        description="Log types swept per entity in the forward (impact) pass. "
        "Each (entity, logtype) pair is one logview search slot; the total "
        "fan-out is capped by max_lateral_searches.",
    )
    max_lateral_searches: int = Field(
        default=8,
        ge=1,
        le=20,
        description="Hard cap on forward lateral log_search calls (slots). When "
        "the entity×logtype matrix exceeds it, the excess is dropped and named "
        "in warnings — never silently truncated.",
    )
    lateral_limit: int = Field(
        default=100, ge=1, le=1000, description="Max rows per forward lateral search"
    )
    include_impact: bool = Field(
        default=True, description="Run the forward (blast-radius) pass at all"
    )

    @model_validator(mode="after")
    def _exactly_one_subject(self) -> "DeepInvestigateParams":
        subjects = [self.alert_id, self.incident_id, self.entity]
        provided = [s for s in subjects if s]
        if len(provided) != 1:
            raise ValueError('provide exactly one of "alert_id", "incident_id" or "entity"')
        return self


class RootCauseEvent(BaseModel):
    """One dated event on the backward root-cause chain, verbatim-sourced.

    Deterministic: every event is an observation lifted from an alert or a
    triggering-log row the subject already carries — its timestamp and a
    reference to the source record. No attribution, no inferred causality;
    the chain is only the time ordering to the earliest signal.
    """

    model_config = ConfigDict(extra="forbid")

    timestamp: int | str
    source: Literal["incident", "alert", "log"]
    reference: str = Field(description="The source record's id (incid/alertid/logid), verbatim")
    description: str = Field(description="Derived one-liner from fields present on the record")


class RootCause(BaseModel):
    """The backward (root-cause) section: a time-ordered chain to the
    earliest observed signal. Degrades to a ``FeatureGap`` when the subject
    carries no timestamped events to order."""

    model_config = ConfigDict(extra="forbid")

    chain: list[RootCauseEvent] = Field(
        description="Events ordered oldest-first; chain[0] is the earliest signal"
    )
    earliest_signal: RootCauseEvent | None = Field(
        default=None, description="Convenience copy of chain[0] (None when the chain is empty)"
    )
    event_count: int


class EntityImpact(BaseModel):
    """The forward blast-radius for one traced entity.

    ``lateral_activity`` maps each swept log type to its verbatim rows (or a
    ``FeatureGap`` when that search failed or was dropped by the fan-out
    cap). ``pivot`` names the exact filter clause the searches ran on, so
    the fan-out is auditable and never a guess.
    """

    model_config = ConfigDict(extra="forbid")

    entity_type: Literal["endpoint", "enduser", "ip"]
    entity_ref: str = Field(description="epid/euid/ip that identifies this entity, verbatim")
    pivot: str | None = Field(
        default=None, description="The srcip/user filter clause the lateral searches ran on"
    )
    lateral_activity: dict[str, list[dict[str, Any]] | FeatureGap] = Field(
        default_factory=dict,
        description="Per-logtype verbatim rows the entity touched — or a gap marker per type",
    )
    assets: AssetLookupResult | FeatureGap = Field(
        description="UEBA asset profile for the entity's endpoint(s) — or the gap marker"
    )
    counts: dict[str, int] = Field(
        default_factory=dict, description="Row count per available lateral section"
    )


class Impact(BaseModel):
    """The forward (impact) section: what the subject's entities touched.

    Degrades to a ``FeatureGap`` when the subject carries no traceable
    entity (no epid/euid/ip); otherwise one ``EntityImpact`` per entity,
    each of whose sub-sections degrades independently.
    """

    model_config = ConfigDict(extra="forbid")

    entities: list[EntityImpact]
    entity_count: int
    lateral_searches_run: int = Field(description="Forward log_search slots actually consumed")
    lateral_searches_dropped: int = Field(
        description="Entity×logtype pairs skipped by the max_lateral_searches cap"
    )


class DeepInvestigation(BaseModel):
    """Output of the ``investigate_deep`` skill.

    A reactive deep dive: the Wave-2 ``investigate`` result as the base
    bundle, plus a backward ``root_cause`` chain (time-ordered to the
    earliest signal, deterministic — no attribution) and a forward
    ``impact`` blast-radius (lateral log activity + affected assets per
    traced entity). Every section degrades independently to a
    ``FeatureGap``; the top-level ``warnings`` aggregate the nested ones
    with a section prefix.

    For a bare ``entity`` subject there is no incident to trace, so
    ``base`` and ``root_cause`` are gaps and only the forward ``impact``
    pass runs.

    Slot cost: the forward pass runs up to ``max_lateral_searches`` logview
    searches (one per traced entity × swept log type, capped); the base
    ``investigate`` composition consumes none. See the handler docstring.
    """

    model_config = ConfigDict(extra="forbid")

    subject_type: Literal["alert", "incident", "entity"]
    headline: str = Field(
        description="Deterministic one-line rollup (base priority when reactive, "
        "plus root-cause and impact counts) — derived, no inference"
    )
    base: Investigation | FeatureGap = Field(
        description="The Wave-2 investigate bundle for a reactive subject — or the "
        "gap marker for a forward-only entity subject"
    )
    root_cause: RootCause | FeatureGap = Field(
        description="Backward chain to the earliest signal — or the gap marker"
    )
    impact: Impact | FeatureGap = Field(
        description="Forward blast-radius across the subject's entities — or the gap marker"
    )
    time_range: str
    warnings: list[str] = Field(default_factory=list)
