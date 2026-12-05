# FortiAnalyzer MCP Server - Internal Architecture Documentation

This document provides a deep technical understanding of how the FortiAnalyzer MCP Server is built and how all components interact.

---

## Table of Contents

1. [High-Level Architecture](#high-level-architecture)
2. [Component Overview](#component-overview)
3. [Data Flow](#data-flow)
4. [API Client Layer](#api-client-layer)
5. [MCP Tools Layer](#mcp-tools-layer)
6. [Server Implementation](#server-implementation)
7. [Configuration System](#configuration-system)
8. [Error Handling](#error-handling)
9. [Key Design Decisions](#key-design-decisions)
10. [File Reference](#file-reference)

---

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           Claude Desktop / MCP Client                    │
└─────────────────────────────────────────────────────────────────────────┘
                                      │
                                      │ stdio / HTTP
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                              MCP Server Layer                            │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                         server.py                                │   │
│  │  - FastMCP server instance                                       │   │
│  │  - Lifespan management (connect/disconnect FAZ)                  │   │
│  │  - Tool mode selection (full/dynamic)                            │   │
│  │  - HTTP/stdio transport selection                                │   │
│  └─────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                              MCP Tools Layer                             │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐   │
│  │ system_tools │ │  log_tools   │ │report_tools  │ │fortiview_    │   │
│  │              │ │              │ │              │ │    tools     │   │
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘   │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐   │
│  │ event_tools  │ │incident_tools│ │  ioc_tools   │ │  dvm_tools   │   │
│  │              │ │              │ │              │ │              │   │
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                            API Client Layer                              │
│  ┌─────────────────────────────────────────────────────────────────┐   │
│  │                      client.py (FortiAnalyzerClient)             │   │
│  │  - Connection management (connect/disconnect)                    │   │
│  │  - Authentication (API token or username/password)               │   │
│  │  - Generic CRUD operations (get/add/set/update/delete/execute)   │   │
│  │  - Raw request handling for non-standard APIs (_raw_request)     │   │
│  │  - Response parsing and error handling                           │   │
│  └─────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
                                      │
                                      │ HTTPS / JSON-RPC
                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                         FortiAnalyzer Appliance                          │
│                           /jsonrpc endpoint                              │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Component Overview

### Directory Structure

```
src/fortianalyzer_mcp/
├── __init__.py           # Package initialization
├── __main__.py           # Entry point for `python -m fortianalyzer_mcp`
├── server.py             # MCP server implementation (643 lines)
├── api/
│   ├── __init__.py
│   └── client.py         # FortiAnalyzer API client (1835 lines)
├── tools/
│   ├── __init__.py       # Tool exports
│   ├── system_tools.py   # System/ADOM tools
│   ├── log_tools.py      # Log search tools
│   ├── report_tools.py   # Report generation tools
│   ├── fortiview_tools.py # FortiView analytics
│   ├── event_tools.py    # Alert management
│   ├── incident_tools.py # Incident management
│   ├── ioc_tools.py      # IOC analysis
│   ├── pcap_tools.py     # PCAP search/download
│   ├── traffic_tools.py  # Policy traffic analysis
│   ├── soar_tools.py     # SOAR indicator readers
│   ├── ueba_tools.py     # UEBA endpoint/end-user readers
│   └── dvm_tools.py      # Device management
├── skills/               # Skills layer (beta, FAZ_SKILLS_ENABLED — RFC #44)
│   ├── catalog.py        # SkillSpec registry + machine-readable catalogue
│   ├── dispatcher.py     # faz_skill(skill, params) dispatcher tool
│   ├── handlers.py       # Orchestrations composed from the raw tools
│   └── models.py         # Versioned pydantic parameter/output schemas
├── masking/              # Reversible data masking (beta, MASKING_ENABLED — RFC #40)
│   ├── fields.py         # Verified field allowlist + type/composite tables
│   ├── fpe_engine.py     # FF3-1 format-preserving token engine
│   ├── unmask.py         # Tool-argument unmasking (tokens → real values)
│   └── wrapper.py        # Tool-boundary output masking + install_masking patch
└── utils/
    ├── __init__.py
    ├── config.py         # Settings/configuration
    ├── errors.py         # Exception classes
    ├── log_clock.py      # FAZ time-basis handling
    ├── responses.py      # Shared response helpers
    ├── time_range.py     # Time-range parsing (single source of truth)
    └── validation.py     # Input validation and log sanitization
```

---

### Optional Layers (beta, flag-gated)

- **Skills layer** (`skills/`, `FAZ_SKILLS_ENABLED`): registers exactly one extra tool, `faz_skill`, which validates parameters against per-skill pydantic models, runs an orchestration over the raw tool functions, and validates the output schema before returning (validation failure is a skill error, never a malformed passthrough). Composition-root only — zero edits to existing tool modules.
- **Masking layer** (`masking/`, `MASKING_ENABLED`): `install_masking` patches `mcp.tool` before tool modules import, so every registered tool unmasks its arguments on the way in and masks its result on the way out at the OUTERMOST call boundary only (a contextvar guard keeps nested tool-to-tool calls bare). Deterministic FF3-1 tokens, fail-closed placeholders, response-scoped free-text substitution. Module docstrings in `masking/` carry the full design record.

---

## Data Flow

### Request Flow (Claude → FortiAnalyzer)

```
1. User asks Claude: "Show me top bandwidth consumers"

2. Claude Desktop invokes MCP tool: get_fortiview_data(view_name="top-sources")
   └─> tools/fortiview_tools.py

3. Tool function calls API client method:
   └─> client.fortiview_run() then client.fortiview_fetch()

4. API client builds JSON-RPC request:
   {
     "method": "add",
     "params": [{"url": "/fortiview/adom/root/top-sources/run", ...}],
     "session": "abc123",
     "id": 1,
     "jsonrpc": "2.0"
   }

5. Request sent via pyfmg library to FortiAnalyzer /jsonrpc

6. Response parsed, errors handled, data returned up the chain

7. Claude receives structured response, formats for user
```

### Two-Step TID Workflow

Several FortiAnalyzer APIs use asynchronous task-based operations:

```
Step 1: Start Operation (returns TID)
┌────────────┐      ┌─────────────────┐      ┌──────────────┐
│ MCP Tool   │ ───► │ client.*_run()  │ ───► │ FortiAnalyzer│
│            │ ◄─── │                 │ ◄─── │              │
└────────────┘      └─────────────────┘      └──────────────┘
                         {"tid": 12345}

Step 2: Fetch Results (using TID)
┌────────────┐      ┌─────────────────┐      ┌──────────────┐
│ MCP Tool   │ ───► │ client.*_fetch()│ ───► │ FortiAnalyzer│
│            │ ◄─── │                 │ ◄─── │              │
└────────────┘      └─────────────────┘      └──────────────┘
                         {"data": [...]}

APIs using TID workflow:
- Log Search: logsearch_start → logsearch_fetch
- FortiView: fortiview_run → fortiview_fetch
- Reports: report_run → report_fetch → report_get_data
- IOC Rescan: ioc_rescan_run → ioc_rescan_status
```

---

## API Client Layer

### File: `api/client.py`

The `FortiAnalyzerClient` class is the core API interface. It wraps the `pyfmg` library (which was originally for FortiManager but works with FortiAnalyzer).

#### Key Design Patterns

**1. Two Request Methods:**

```python
# Standard pyfmg methods (for simple APIs)
async def get(self, url, **kwargs):
    fmg = self._ensure_connected()
    code, response = fmg.get(url, **kwargs)
    return self._handle_response(code, response, f"GET {url}")

# Raw request method (for complex APIs like LogView, Reports)
async def _raw_request(self, method, url, **kwargs):
    # Builds JSON-RPC manually
    # Handles non-standard response formats
    # Used for: logsearch, fortiview, reports, events, incidents, ioc
```

**Why two methods?**
- pyfmg's built-in methods expect standard FortiManager response format
- FortiAnalyzer's LogView/Report APIs return different formats
- `_raw_request` handles these variations

**2. Response Format Handling:**

FortiAnalyzer returns different response formats:

```python
# Format 1: Standard (dvmdb, sys, task)
{"result": [{"status": {"code": 0}, "data": [...]}]}

# Format 2: LogView/FortiView
{"result": {"percentage": 100, "data": [...]}}

# Format 3: Empty (no running reports)
{"jsonrpc": "2.0", "id": 2}  # No "result" field!

# The _raw_request method handles all three
```

**3. Authentication:**

```python
# API Token (preferred)
FortiManager(host, apikey=token, ...)

# Username/Password (fallback)
FortiManager(host, username, password, ...)
```

#### API Methods by Category

| Category | Methods | Notes |
|----------|---------|-------|
| DVMDB | `list_adoms`, `get_adom`, `list_devices`, `get_device`, `list_device_vdoms`, `list_device_groups` | Uses standard `get()` |
| DVM | `add_device`, `delete_device`, `add_device_list`, `delete_device_list` | Uses `execute()` |
| LogView | `logsearch_start`, `logsearch_fetch`, `logsearch_count`, `logsearch_cancel`, `get_logfields`, `get_logstats`, `get_logfiles_state`, `get_pcapfile` | Uses `_raw_request()` |
| FortiView | `fortiview_run`, `fortiview_fetch` | Uses `_raw_request()` |
| Reports | `get_report_layouts`, `report_run`, `report_fetch`, `report_get_data`, `report_get_state`, `get_report_schedules`, `create_report_schedule`, `get_running_reports` | Uses `_raw_request()` |
| Events | `get_alerts`, `get_alerts_count`, `acknowledge_alerts`, `unacknowledge_alerts`, `get_alert_logs`, `get_alert_extra_details`, `add_alert_comment`, `get_alert_incident_stats` | Uses `_raw_request()` |
| Incidents | `get_incidents`, `get_incident`, `get_incidents_count`, `create_incident`, `update_incident`, `get_incident_stats` | Uses `_raw_request()` |
| IOC | `get_ioc_license_state`, `acknowledge_ioc_events`, `ioc_rescan_run`, `ioc_rescan_status`, `get_ioc_rescan_history` | Uses `_raw_request()` |
| System | `get_system_status`, `get_ha_status` | Uses standard `get()` |
| Tasks | `list_tasks`, `get_task`, `get_task_line` | Uses standard `get()` |

---

## MCP Tools Layer

### File: `tools/*.py`

Each tool file contains:
1. `@mcp.tool()` decorated async functions
2. Helper functions (e.g., time parsing, ID lookup)
3. Docstrings that become tool descriptions for Claude

#### Tool Pattern

```python
@mcp.tool()
async def tool_name(
    param1: str,
    param2: str = "default",
    adom: str = "root",
) -> dict[str, Any]:
    """Tool description shown to Claude.

    Args:
        param1: Description
        param2: Description
        adom: ADOM name

    Returns:
        dict with result
    """
    try:
        client = _get_client()  # Get global FAZ client

        # Call API method(s)
        result = await client.some_method(...)

        # Process/simplify result
        return {
            "status": "success",
            "data": result,
        }
    except Exception as e:
        logger.error(f"Failed: {e}")
        return {"status": "error", "message": str(e)}
```

#### Helper Functions

**Time Parsing (`_parse_time_range`):**
```python
# Converts user-friendly formats to API format
"1-hour"  → {"start": "2024-12-05 09:00:00", "end": "2024-12-05 10:00:00"}
"7-day"   → {"start": "2024-11-28 10:00:00", "end": "2024-12-05 10:00:00"}
"custom"  → "2024-01-01 00:00:00|2024-01-02 00:00:00"
```

**Layout/Template Lookup:**
```python
# Reports use layout-id (integer), but users provide title (string)
async def _get_layout_id_by_title(client, adom, title):
    result = await client.get_report_layouts(adom=adom)
    for layout in result.get("data", []):
        if layout.get("title", "").lower() == title.lower():
            return layout.get("layout-id")
    return None
```

**Schedule Lookup:**
```python
# Read only. A layout with a schedule runs through it; a layout without
# one runs through the run request's schedule-param. Nothing is created.
async def _check_schedule_exists(client, adom, layout_id):
    schedules = await client.get_report_schedules(adom, layout_id)
    return {"exists": bool(schedules.get("data"))}
```

---

## Server Implementation

### File: `server.py`

#### Initialization Sequence

```python
# 1. Load settings from environment
settings = get_settings()
settings.configure_logging()

# 2. Create FastMCP server instance
mcp = FastMCP(
    "FortiAnalyzer API Server",
    stateless_http=True,
    lifespan=server_lifespan,
)

# 3. Register tools based on mode
if settings.FAZ_TOOL_MODE == "dynamic":
    register_dynamic_tools(mcp)  # Only 3 discovery tools
else:
    # Import all tool modules (74 tools)
    from fortianalyzer_mcp.tools import (
        dvm_tools, event_tools, fortiview_tools,
        incident_tools, ioc_tools, log_tools,
        pcap_tools, report_tools, soar_tools,
        system_tools, traffic_tools, ueba_tools,
    )
```

#### Server Modes

**stdio mode (Claude Desktop):**
```python
def run_stdio():
    async def stdio_main():
        global faz_client
        faz_client = FortiAnalyzerClient.from_settings(settings)
        await faz_client.connect()
        await mcp.run_stdio_async()
        await faz_client.disconnect()

    asyncio.run(stdio_main())
```

**HTTP mode (Docker):**
```python
def run_http():
    # Create Starlette app with:
    # - /health endpoint for Docker health checks
    # - / mounted to MCP's streamable HTTP app
    # - Lifespan manages FAZ connection
    app = Starlette(routes=[...], lifespan=app_lifespan)
    uvicorn.run(app, host=..., port=...)
```

#### Tool Modes

**Full Mode (default):**
- All 74 tools loaded (75 with the skills dispatcher enabled)
- ~50K+ tokens context
- Best for large context windows

**Dynamic Mode:**
- Only 3 tools loaded:
  - `find_fortianalyzer_tool(operation)` - Search for tools
  - `execute_advanced_tool(tool_name, parameters)` - Run any tool
  - `list_fortianalyzer_categories()` - Show categories
- ~3K tokens context
- 97% reduction

---

## Configuration System

### File: `utils/config.py`

Uses Pydantic Settings for configuration management:

```python
class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        case_sensitive=True,
    )

    # Required
    FORTIANALYZER_HOST: str

    # Auth (one required)
    FORTIANALYZER_API_TOKEN: str | None = None
    FORTIANALYZER_USERNAME: str | None = None
    FORTIANALYZER_PASSWORD: str | None = None

    # Optional with defaults
    FORTIANALYZER_VERIFY_SSL: bool = True
    FORTIANALYZER_TIMEOUT: int = 30
    LOG_LEVEL: Literal["DEBUG", "INFO", ...] = "INFO"
    FAZ_TOOL_MODE: Literal["full", "dynamic"] = "full"
    MCP_SERVER_MODE: Literal["http", "stdio", "auto"] = "auto"
```

**Singleton Pattern:**
```python
@lru_cache()
def get_settings() -> Settings:
    return Settings()  # Cached, only created once
```

---

## Error Handling

### File: `utils/errors.py`

**Exception Hierarchy:**
```
FortiAnalyzerError (base)
├── AuthenticationError     # Login failed, token expired
├── ConnectionError         # Network issues
├── APIError               # Generic API errors
├── ResourceNotFoundError  # Object not found (-4)
├── PermissionError        # Access denied (-3)
├── TimeoutError           # Request timeout (-11)
├── ValidationError        # Invalid parameters (-5)
└── WorkspaceError         # Workspace locked (-8, -9)
```

**Error Code Mapping:**
```python
ERROR_CODE_MAP = {
    -1: APIError,           # Internal error
    -2: AuthenticationError, # Invalid session
    -3: PermissionError,     # Permission denied
    -4: ResourceNotFoundError,
    -5: ValidationError,
    -20: AuthenticationError, # Invalid credentials
    -21: AuthenticationError, # Token expired
    ...
}
```

---

## Log Investigation Response Contract

`query_logs` returns one of **four** shapes, chosen by which aggregation
parameter was passed (they are mutually exclusive; passing two is
`error="conflicting_aggregation"`). `fetch_more_logs` only ever returns the
rows shape.

### Rows (no aggregation) — `query_logs` and `fetch_more_logs`

- `status`, `count`, `logs`
- `total`, `total_is_known` — the handle's **first-page Baseline total** (per ADR-0002),
  held fixed for every page so it does not wobble as the appliance re-counts a frozen
  window; `total_is_known=false` when no baseline was captured or the baseline is a
  floor. `fetch_more_logs` never promotes a later page's count into `total`
- `total_is_lower_bound`, `page_total_is_lower_bound` (the latter on `fetch_more_logs`) —
  true when that figure came from a page that filled. A logsearch stops once it has the
  rows for the page it was asked for, so a full page's `total-count` covers only the
  part of the window read by then (#148; 7.6.7, 24 h of traffic: about 252,500 on a
  full page where the window held 1,284,942). The figure is still reported, with a
  warning pointing at `count_only`; a full page pages on `full_page_heuristic`, and a
  floor is never compared for drift. A page that did not fill read to the end of the
  window, so its count is exact
- `page_total` — the raw FAZ `total-count` observed for the current page's re-run search
  (the live per-page figure; equals `total` on page 0)
- `initial_total` — the baseline `total` was derived from
- `total_count_stability` — `single_observation` (page 0) | `stable` (page == baseline) |
  `drifted` (page != baseline, same frozen window) | `unknown` (no comparable count)
- `total_drift_detected`, `total_delta` — drift flag and `page_total - initial_total`
  (when both known); a drift adds a warning that the broad total is non-exact and row
  offsets may shift, and emits a redacted `logger.info` drift event
- `has_more_basis` — which figure `has_more` was paged against: `stable_total` |
  `best_effort_max_observed_total` (drift → `max(initial, page_total)`) |
  `best_effort_page_total` (no baseline, this page has a count) | `full_page_heuristic`.
  Distinct from `total_count_stability` and may differ (e.g. a later page omitting the
  count is `stability=unknown` yet `basis=stable_total`)
- A handle is bound to its ADOM — `fetch_more_logs` with a differing `adom` returns
  `error="adom_mismatch"` (a cross-ADOM baseline/page comparison is meaningless)
- `has_more`, `next_offset` — `next_offset = offset + count` while paging, `null`
  once `has_more` is false or a page returns `count == 0` (the count==0 guard
  prevents an infinite paging loop against an inconsistent total)
- `offset`, `limit` — the clamped values actually used (`limit` is bounded to `[1, 1000]`)
- `warnings` — deterministic advisories: clamped limit, unknown total, undetected
  timezone, or a high-volume result set
  (`has_more and total >= max(10*limit, 10000)`) that should aggregate with
  `query_logs(group_by=…)` / `query_logs(sample_by=[…])` instead of paging
- `time_range`, `timezone`, `time_basis` — the resolved `{start, end}` window and
  the FAZ timezone the naive timestamps are interpreted in
- `fields_returned` — the keys each row actually carries after projection.
  Reported **even for a zero-row page**, since that is exactly when the caller
  has nothing else to tell it what is queryable next. Projection selects,
  never renames, and selects top-level keys only
- `tid` — a **reusable pagination handle**, not the single-use appliance task id

### `group_by` — exact, appliance-aggregated

- `group_by` — the canonical dimension, after alias resolution
- `groups` — the appliance's own rows for that dimension
- `group_source` — `"fortiview:<view>"`, naming the surface that counted it
- `is_exact` — always `true` here. `group_by` refuses anything it cannot
  answer exactly rather than falling back to a sample, so the dimension must
  have a native FortiView surface **and** that surface must serve the
  requested `logtype` (a view aggregates its own log source, so answering
  across that boundary would describe another population). The two refusals
  are `error="unsupported_group_dimension"` (no surface at all) and
  `error="group_dimension_logtype_mismatch"` (a surface, but for other logs);
  both name `sample_by`
- `group_limit`, `groups_truncated` — `limit` caps the number of *groups* on
  this path, and a full-length ranking says so. This does not weaken
  `is_exact`: what may be missing is groups, not accuracy
- `filters` only on the field the view was measured to accept
  (`VIEW_FILTER_FIELDS` in `query/groups.py`): the grouped field for `srcip`,
  `dstip`, `policyid` and `dstcountry`, `threat` for `attack` and `threat`,
  none for `catdesc`. Any other field, and a raw `filter` string, get
  `error="unsupported_view_filter"`, since a view that silently ignored the
  filter would return an unfiltered top-N under `is_exact: true`
- plus `adom`, `logtype`, `time_range`, `timezone`, `warnings`

### `sample_by` — bounded, one row scan

- `sample_by` — the dimensions requested (a list; one scan yields several
  independent breakdowns, deliberately not a cross-tab)
- `breakdowns` — `{dimension: [{"value", "hits"}, ...]}`, `top_n` per dimension
  (`top_n=0` keeps every bucket)
- `is_exact` / `analysis_mode` (`"exact"` | `"bounded_sample"`) — exact only
  when the appliance's own total equals the rows actually scanned and the page
  was not capped
- `total_hits`, `total_hits_is_known`, `total_hit_source`, `observed_hits`
- `log_limit_per_slice`, `slices_scanned`, `truncated_slices`, `recommendation`
- plus `adom`, `logtype`, `filter`, `time_range`, `timezone`, `warnings`

### `count_only`

- `total`, `total_is_known`, `count_source` (`"logsearch_total_count"`)
- plus `adom`, `logtype`, `filter`, `time_range`, `timezone`, `warnings`

A logsearch stops once it has the rows for the page it was asked for, and its
`total-count` then covers only the part of the window read by then (#148). So the
count is taken from a page asked for at `COUNT_ONLY_OFFSET`, which no window
reaches: the page cannot fill, the search reads the whole window, and
`total-count` is the count. `total_is_known` is false if that page comes back
with rows.

Every error path (across `query_logs`, `fetch_more_logs`, and
`analyze_policy_traffic`) returns one envelope built by
`utils/responses.py::error_response`:
`{status:"error", error:<machine code>, message, operation, retry_count}` plus
`adom`/`logtype`/`tid` where relevant. `retry_count` is the number of transient
request retries `client._execute_resilient` performed (0 on non-retry paths).
`message` is redacted (secrets masked) and length-bounded.

`analyze_policy_traffic` (which replaced `get_policy_traffic_profile`,
`get_policy_port_analysis` and `get_policy_protocol_summary` in 2.12.0) adds
top-level `adom`/`time_range`/`timezone` and a
per-policy `filter`, plus per-policy `total_hits`, `total_hits_is_known`, and
`total_hit_source` (`"logsearch_total-count"` when every slice reported a total,
`"observed_rows"` when any slice did not). The analysis window is resolved
**once** at tool entry and threaded into the slice queries, so the reported
window and the slices never drift. Like `query_logs`, each slice re-runs a fresh
search per page because the appliance `tid` is single-use. `total_hits` is the
sum of the per-slice `total-count`s those searches already return (issue #30), so
it is at least `observed_hits` by construction; a slice that times out or omits
its total leaves `total_hits_is_known` false and the result bounded. `is_exact`
is true only when every slice was fully scanned (each reported a total equal to
its rows, none truncated), so `total_hits == observed_hits`.

### Glossary

- **Pagination handle** — the reusable `tid` `query_logs` returns, backed by an
  in-process registry of the search parameters; distinct from the appliance's
  single-use logsearch task id.
- **Single-use tid** — a FortiAnalyzer logsearch task id is reaped after its first
  fetch, so paging re-runs a fresh search per page.
- **Bounded sample vs exact** — `is_exact=true` only when no queried slice reached
  the per-slice row cap (`LOG_FETCH_LIMIT`); otherwise `analysis_mode="bounded_sample"`.
- **Slice** — a fixed sub-window of a large time range, queried independently to
  stay under the appliance row cap.
- **FAZ-local time** — naive `time_range` bounds and log timestamps are interpreted
  in the FortiAnalyzer system timezone, not the client's.

---

## Key Design Decisions

### 1. Why pyfmg instead of raw httpx/requests?

- pyfmg handles session management automatically
- Manages authentication token refresh
- Already proven for FortiManager/FortiAnalyzer
- We extended it with `_raw_request` for non-standard APIs

### 2. Why async when pyfmg is sync?

- FastMCP requires async tools
- Allows future migration to async HTTP client
- Current implementation wraps sync pyfmg calls
- No blocking issues because FAZ API calls are I/O bound

### 3. Why global client instead of per-request?

```python
faz_client: FortiAnalyzerClient | None = None

def get_faz_client():
    return faz_client
```

- FortiAnalyzer sessions are expensive to create
- API tokens maintain persistent sessions
- Client initialized once at server start
- All tools share the same authenticated session

### 4. Why separate `_raw_request` method?

- pyfmg expects FortiManager response format
- FortiAnalyzer LogView/Reports return different formats
- `_raw_request` handles:
  - Manual JSON-RPC construction
  - Multiple response format parsing
  - Empty response handling (no `result` field)

### 5. Report Workflow Complexity

FortiAnalyzer reports require:
1. **Layout** (report definition) - read-only blueprints
2. **Schedule** (looked up, never created; a layout without one runs through `schedule-param`)
3. **Run** (starts generation, returns TID)
4. **Poll** (check progress via `get_running_reports`)
5. **Download** (get data as base64 ZIP)

We abstracted this into `run_and_wait_report` + `save_report`.

---

## File Reference

| File | Lines | Purpose |
|------|-------|---------|
| `server.py` | 519 | MCP server, modes, tool registration |
| `api/client.py` | 1451 | FortiAnalyzer API client |
| `tools/report_tools.py` | 828 | Report generation |
| `tools/log_tools.py` | 700 | Log search |
| `tools/fortiview_tools.py` | 500 | FortiView analytics |
| `tools/system_tools.py` | 400 | System/ADOM/device |
| `tools/dvm_tools.py` | 450 | Device management |
| `tools/event_tools.py` | 300 | Alert management |
| `tools/incident_tools.py` | 300 | Incident management |
| `tools/ioc_tools.py` | 300 | IOC analysis |
| `utils/config.py` | 205 | Configuration |
| `utils/errors.py` | 103 | Exceptions |

**Total: ~6,000 lines of Python code**

---

## Testing Notes

Current test coverage focuses on:
- API client connection/authentication
- Individual tool execution
- Response parsing

To run tests:
```bash
pytest tests/ -v --cov=src/fortianalyzer_mcp
```

---

## Future Improvements

1. **Connection Pooling** - Multiple FAZ connections for parallel requests
2. **Retry Logic** - Automatic retry on transient failures
3. **Caching** - Cache static data (layouts, templates)
4. **Metrics** - Prometheus metrics for monitoring
5. **WebSocket** - Real-time log streaming
