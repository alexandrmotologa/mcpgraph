<p align="center">
  <img src="docs/images/logo.png?raw=true" alt="mcpgraph Sentinel Lynx logo" width="130" style="border-radius: 24px;" />
</p>

<h1 align="center">mcpgraph</h1>

<p align="center">
  Visual multi-MCP orchestrator and runtime security firewall built with LangGraph, Python 3.12, FastAPI, PostgreSQL, and Next.js.
</p>

<p align="center">
  <a href="https://mcpgraph.vercel.app"><img src="https://img.shields.io/badge/Live_Demo-Vercel-38BDF8?style=flat-square&logo=vercel&logoColor=white" alt="Live Demo" /></a>
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/LangGraph-StateGraph-10B981?style=flat-square" alt="LangGraph" />
  <img src="https://img.shields.io/badge/FastAPI-SSE-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Next.js-15-0F172A?style=flat-square&logo=nextdotjs&logoColor=white" alt="Next.js 15" />
  <img src="https://img.shields.io/badge/MCP-JSON--RPC%202.0-38BDF8?style=flat-square" alt="MCP JSON-RPC 2.0" />
  <img src="https://img.shields.io/badge/License-MIT-94A3B8?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <img src="docs/images/mcpgraph_demo.gif?raw=true" alt="mcpgraph live execution walkthrough" width="100%" />
</p>

`mcpgraph` orchestrates four isolated Model Context Protocol (MCP) JSON-RPC 2.0 servers (`postgres_ro`, `docs_rag`, `billing_ops`, and `external_tool`) inside a stateful LangGraph `StateGraph`. Before any tool runs, the firewall verifies canonical SHA-256 schema pins, scans tool definitions recursively for prompt injection and invisible Unicode smuggling, enforces independent read/write/destructive permission tiers, and pauses mutating calls via LangGraph `interrupt()` for human elicitation.

## What It Solves

1. **Tool poisoning in schemas:** Untrusted MCP servers can hide prompt injections, exfiltration requests, HTML tags, or invisible Unicode inside tool `description`, `default`, or nested schema fields.
2. **Rug-pull schema mutations:** A previously approved tool can alter its schema or description after review. Canonical SHA-256 pinning flags drift and computes a field-level diff before blocking execution.
3. **Unchecked mutating tools:** Separating `READ_ONLY`, `WRITE_SCOPED`, and `DESTRUCTIVE` tiers stops a read query from silently triggering ledger mutations or spoofed `read_*` handlers.
4. **Opaque multi-server execution:** Every step replays over Server-Sent Events (SSE) into a live topology graph and persists to an audit ledger.

## Screenshots

| Tool Poisoning Quarantine | HITL Elicitation Pause |
| --- | --- |
| ![Live multi-MCP topology showing external_tool quarantined](docs/images/mcpgraph_topology_quarantine.png) | ![LangGraph interrupt elicitation panel pausing billing_ops.issue_credit](docs/images/mcpgraph_topology_hitl.png) |

| Rug-Pull SHA-256 Diff & Scanner | Audit Ledger & Policy Enforcement |
| --- | --- |
| ![Registry displaying SHA-256 mismatch, structural diff, and poisoning findings](docs/images/mcpgraph_registry_rugpull.png) | ![Filterable audit ledger and firewall enforcement switches](docs/images/mcpgraph_audit_policy.png) |

## Key Capabilities

- **4 Isolated JSON-RPC 2.0 MCP Servers:** `postgres_ro` (read-only account/invoice queries reflecting approved credits), `docs_rag` (policy search), `billing_ops` (credit issuance and hard-blocked deletion), and `external_tool` (untrusted demo server with poisoned descriptions, Unicode smuggling, cross-tool shadowing, and rug-pull simulation).
- **Canonical SHA-256 Schema Pinning:** Normalizes `{server_id, name, description, inputSchema}`, detects hash drift (`RUG_PULL_DETECTED`), diffs added/removed/changed paths with visible `[U+XXXX]` markers, and requires justified operator re-pinning.
- **Multi-Rule Tool-Poisoning Scanner (`0..100`):** Recursively inspects tool titles, descriptions, parameter schemas, `default`, `examples`, and `enum` values for override phrases, covert directives, hidden markup, secret exfiltration paired with outbound sinks, zero-width/bidi/tag Unicode characters, and cross-tool shadowing by server ID or tool name.
- **Capability Tier Verification:** Re-derives effective permission tiers from verbs, handler metadata, and SQL/mutation indicators so spoofed `read_helper` tools are escalated to `WRITE_SCOPED` or `DESTRUCTIVE`.
- **LangGraph `interrupt()` HITL Elicitation:** Pauses before `WRITE_SCOPED` calls with target server, validated JSON arguments, risk flags, and predicted side effects. Operators can approve, reject, or edit arguments (re-validated and recursively re-scanned on resume). Atomic resume claims block concurrent double execution with `409 Conflict`, and serverless cold-start continuation executes all remaining planned calls.
- **Anti-SSRF URL Guard:** External MCP URL validation restricts traffic to HTTPS, resolves DNS, rejects loopback/private/link-local/CGNAT/metadata and IPv4-mapped IPv6 addresses, reports all violations together, disables redirects, and caps bodies at 256 KB.
- **Dual Storage Parity:** Runs out of the box on SQLite WAL with optional Supabase PostgreSQL persistence via PostgREST (`docs/supabase_schema.sql`), plus live policy recalculation on `/api/registry` and `search`-aware CSV/JSON audit exports.
- **Deterministic Execution:** Runs with zero external LLM API keys. Planning, schema pinning, poisoning scanning, tier checks, and HITL gates are strictly deterministic, and `/api/health` reports `llm_mode: "deterministic"`.

## Ecosystem Positioning (`0% Overlap`)

| Companion Project | Primary Responsibility | Clear Boundary vs `mcpgraph` |
| --- | --- | --- |
| [mcp-studio](https://github.com/alexandrmotologa/mcp-studio) | Desktop IDE for inspecting a single MCP server and exporting configs | Single-server dev workbench; no multi-server LangGraph firewall or HITL write gates |
| [mcpui](https://github.com/alexandrmotologa/mcpui) | `ui://` schema-to-widget compiler and sandboxed React bridge | Widget rendering protocol; no tool poisoning scanner or schema pinning |
| [toolcraft](https://github.com/alexandrmotologa/toolcraft) | Go compiler converting OpenAPI specs into MCP servers | Build-time server generator; not a runtime orchestrator |
| [toolheal](https://github.com/alexandrmotologa/toolheal) | Go middleware repairing malformed tool-call arguments | Argument repair proxy; no rug-pull pinning, poisoning scans, or HITL elicitation |
| [agentspec](https://github.com/alexandrmotologa/agentspec) | Compiler from OpenAPI into Claude tools and Bedrock Action Groups | Static spec compiler; unrelated to live MCP runtime security |
| [graphops](https://github.com/alexandrmotologa/graphops) | Customer-support refund supervisor runtime in LangGraph | Single-domain support FSM; no multi-MCP JSON-RPC firewall or schema pinning |
| [n8n-nodes-guardrails](https://github.com/alexandrmotologa/n8n-nodes-guardrails) | n8n node for PII masking and prompt-injection checks | Message-payload guardrail; no MCP schema scanning or LangGraph orchestration |
| [agentgate](https://github.com/alexandrmotologa/agentgate) | Go pre-execution evidence gate and side-effect shadow harness | General action harness; no MCP JSON-RPC discovery or tool-poisoning scanner |
| [poisonprobe](https://github.com/alexandrmotologa/poisonprobe) | Go auditor for fine-tuning training dataset poisoning | Offline dataset auditor; not a runtime MCP tool-schema firewall |
| [guardjail](https://github.com/alexandrmotologa/guardjail) | Go/WASM filter for prompt injection and credential leaks | Text-stream filter; no canonical SHA-256 schema pinning or HITL write gates |
| [guardmesh](https://github.com/alexandrmotologa/guardmesh) | Enterprise AI governance gateway and EU AI Act auditor | LLM traffic governance; no multi-MCP LangGraph orchestration |
| [a2amesh](https://github.com/alexandrmotologa/a2amesh) | Agent2Agent federation gateway and JWS AgentCard registry | A2A federation layer; not a multi-MCP tool security firewall |
| `mcpgraph` | Visual multi-MCP LangGraph orchestrator and security firewall | Dedicated runtime firewall across 4 isolated MCP JSON-RPC 2.0 servers |

## Local Development

### Prerequisites

- Python 3.12+
- Node.js 20+

### 1. Python Backend

```bash
python -m venv .venv
source .venv/bin/activate  # On Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install pytest ruff
uvicorn mcpgraph.server:app --reload --port 8000
```

### 2. Next.js Console

```bash
npm install
npm run dev
```

Open `http://localhost:3000`. The dev server proxies `/api/*` to `http://127.0.0.1:8000`.

### 3. Optional Supabase PostgreSQL

1. Copy `.env.example` to `.env`.
2. Execute `docs/supabase_schema.sql` against your PostgreSQL database.
3. Set `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`.

When those variables are unset, `mcpgraph` persists all pins, runs, policies, and audit events to local SQLite WAL (`.mcpgraph/mcpgraph.db`).

## Verification Commands

```bash
pytest -q
ruff check mcpgraph api tests
npm run typecheck
npm run lint
npm run build
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [MCP Security Rules](docs/MCP_SECURITY_RULES.md)
- [Supabase Schema](docs/supabase_schema.sql)
- [Master Plan](MASTER_PLAN.md)

## License

MIT. See [LICENSE](LICENSE).
