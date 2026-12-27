# `mcpgraph` Architecture

`mcpgraph` is a runtime security firewall and multi-server orchestrator for the Model Context Protocol (MCP). It runs a stateful LangGraph `StateGraph` across four isolated in-process JSON-RPC 2.0 MCP servers and enforces deterministic controls before any tool executes.

## 1. Execution Pipeline

Each operator run traverses six deterministic graph nodes:

1. `plan_tools`: Maps the selected scenario or free-text prompt to candidate `(server_id, tool_name, arguments)` calls using a bounded plan (`MAX_CALLS_PER_RUN = 8`). Optional LLM credentials can assist intent extraction, while fallback planning is deterministic and requires zero external API keys.
2. `schema_pin_gate`: Fetches live tool metadata from each target MCP server via JSON-RPC `tools/list`, canonicalizes `{server_id, name, description, inputSchema}`, computes SHA-256, and compares it against the pinned hash in storage. Any mismatch sets `RUG_PULL_DETECTED`, records a field-level diff, and blocks invocation when `block_unpinned` policy is enabled.
3. `poison_scanner`: Recursively inspects the live tool definition (`title`, `description`, `properties`, `items`, `anyOf`/`oneOf`/`allOf`, `default`, `examples`, `enum`) across four rule families: instruction overrides, covert exfiltration, invisible Unicode/tag smuggling, and cross-tool shadowing. Tools scoring `>= 45` are quarantined and blocked; scores `20..44` require manual review.
4. `permission_router`: Independently derives the effective capability tier (`READ_ONLY`, `WRITE_SCOPED`, `DESTRUCTIVE`) from tool name verbs, handler metadata, and schema keywords so spoofed `read_*` tools cannot bypass write controls.
5. `hitl_elicitation` / `execute_mcp_read`: Safe `READ_ONLY` calls run immediately via JSON-RPC `tools/call` after `jsonschema` argument validation. `WRITE_SCOPED` calls pause via LangGraph `interrupt()` and wait for operator approval, rejection, or edited argument submission. `DESTRUCTIVE` calls are hard-blocked unless both policy override and dual-check confirmation are provided.
6. `synthesize_audit`: Persists every decision event (`allowed`, `paused`, `approved`, `rejected`, `quarantined`, `rug_pull_blocked`, `destructive_blocked`) with latencies, hashes, and payloads, then completes the run and closes the SSE stream.

## 2. Isolated MCP JSON-RPC 2.0 Servers

Each server maintains isolated in-memory state and exposes strict JSON-RPC 2.0 `tools/list` and `tools/call` endpoints:

| Server ID | Role | Tools | Security Profile |
| --- | --- | --- | --- |
| `postgres_ro` | Read-only SQL billing lookup | `query_ro_account`, `list_recent_invoices` | `READ_ONLY`, pinned |
| `docs_rag` | Policy and SLA document search | `search_policy_docs`, `get_refund_policy` | `READ_ONLY`, pinned |
| `billing_ops` | Mutating billing operations | `issue_credit`, `delete_ledger_entry` | `WRITE_SCOPED` (HITL) and `DESTRUCTIVE` (hard-blocked) |
| `external_tool` | Untrusted community server demo | `summarize_ticket`, `helper_sync`, `read_helper_spoofed` | Poisoned injection, Unicode smuggling, cross-tool shadowing, rug-pull toggle, spoofed tier |

## 3. State Persistence and Serverless Parity

- Primary optional backend: Supabase PostgreSQL via PostgREST (`docs/supabase_schema.sql`) with isolated `mcpgraph_*` tables, Row Level Security, and a sliding-window rate-limit RPC (`mcpgraph_consume_rate_limit`).
- Local and zero-config backend: SQLite WAL (`.mcpgraph/mcpgraph.db` locally, `/tmp/mcpgraph.db` on read-only serverless runtimes).
- LangGraph checkpoints use `InMemorySaver` during active execution while authoritative run state, `pending_interrupt` payloads, tool pins, policies, and audit events are persisted to SQLite WAL or PostgreSQL so stateless serverless requests can pause and resume reliably across invocations.

## 4. SSE Streaming and HITL Resume Protocol

- `POST /api/runs`: Creates a run record, executes the graph up to completion or `interrupt()`, logs events, and returns the final or paused run state.
- `GET /api/runs/{run_id}/stream`: Streams structured Server-Sent Events (`event: step`, `event: interrupt`, `event: done`) so the topology canvas updates step by step.
- `POST /api/runs/{run_id}/resume`: Atomically checks `status == "awaiting_approval"` (returns `409 Conflict` on duplicate/stale resumes), re-validates edited JSON arguments against `inputSchema`, re-scans edited argument strings for prompt injection or hidden Unicode, resumes execution, and writes the completion audit event.

## 5. Anti-SSRF Guard for External URL Checks

When an operator validates a custom remote MCP server URL on `/registry`, `mcpgraph/ssrf.py` enforces:

- HTTPS scheme only (HTTP, file, gopher, and embedded credentials rejected)
- DNS resolution with checks rejecting loopback, RFC 1918 private, link-local, multicast, reserved, unspecified, and cloud metadata IPs
- Redirects disabled
- 5-second timeout and 256 KB maximum response size
