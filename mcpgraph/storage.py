"""Dual persistence layer: optional Supabase Postgres (PostgREST) + SQLite WAL fallback."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from mcpgraph.config import Settings
from mcpgraph.mcp_servers import McpServerSpec
from mcpgraph.models import PolicyConfig, PolicyUpdateRequest
from mcpgraph.pinning import canonicalize_tool_def, compute_pin_diff, compute_schema_hash
from mcpgraph.scanner import scan_tool_definition


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class Storage:
    """Thread-safe persistence supporting SQLite WAL locally and Supabase PostgREST optionally."""

    def __init__(self, settings: Settings, servers: dict[str, McpServerSpec]) -> None:
        self.settings = settings
        self.servers = servers
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self._http: httpx.Client | None = None
        if settings.uses_supabase:
            self._http = httpx.Client(
                base_url=settings.supabase_url,
                headers={
                    "apikey": settings.supabase_service_role_key,
                    "Authorization": f"Bearer {settings.supabase_service_role_key}",
                    "Content-Type": "application/json",
                },
                timeout=8.0,
            )
        else:
            db_path = Path(settings.db_path)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            self._conn = conn
            self._init_sqlite_schema()
        self.seed_defaults()

    @property
    def backend_name(self) -> str:
        return "supabase_postgres" if self.settings.uses_supabase else "sqlite_wal"

    def _init_sqlite_schema(self) -> None:
        assert self._conn is not None
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS mcpgraph_servers (
                    server_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    transport TEXT NOT NULL,
                    trust_status TEXT NOT NULL,
                    endpoint_label TEXT NOT NULL,
                    description TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mcpgraph_tool_pins (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    declared_tier TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    tier_spoofed INTEGER NOT NULL DEFAULT 0,
                    canonical_schema TEXT NOT NULL,
                    pinned_hash TEXT NOT NULL,
                    current_hash TEXT NOT NULL,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    findings TEXT NOT NULL DEFAULT '[]',
                    pin_diff TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'TRUSTED',
                    rug_pull_simulated INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    UNIQUE(workspace_id, server_id, tool_name)
                );
                CREATE TABLE IF NOT EXISTS mcpgraph_runs (
                    run_id TEXT PRIMARY KEY,
                    workspace_id TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    active_node TEXT NOT NULL,
                    pending_interrupt TEXT,
                    result_summary TEXT NOT NULL DEFAULT '',
                    planned_calls TEXT NOT NULL DEFAULT '[]',
                    tool_outputs TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mcpgraph_events (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    workspace_id TEXT NOT NULL,
                    step_index INTEGER NOT NULL,
                    node_name TEXT NOT NULL,
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    payload TEXT NOT NULL DEFAULT '{}',
                    latency_ms REAL NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mcpgraph_policies (
                    workspace_id TEXT PRIMARY KEY,
                    block_unpinned INTEGER NOT NULL DEFAULT 1,
                    require_hitl_writes INTEGER NOT NULL DEFAULT 1,
                    strict_unicode_guard INTEGER NOT NULL DEFAULT 1,
                    allow_destructive_override INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mcpgraph_rate_limits (
                    bucket_key TEXT PRIMARY KEY,
                    window_start REAL NOT NULL,
                    request_count INTEGER NOT NULL
                );
                """
            )
            self._conn.commit()

    def _sb_select(self, table: str, params: dict[str, str]) -> list[dict[str, Any]]:
        assert self._http is not None
        resp = self._http.get(f"/rest/v1/{table}", params=params)
        resp.raise_for_status()
        return resp.json()

    def _sb_upsert(self, table: str, payload: dict[str, Any] | list[dict[str, Any]], on_conflict: str) -> None:
        assert self._http is not None
        resp = self._http.post(
            f"/rest/v1/{table}",
            params={"on_conflict": on_conflict},
            headers={"Prefer": "resolution=merge-duplicates,return=minimal"},
            json=payload,
        )
        resp.raise_for_status()

    def _sb_patch(self, table: str, params: dict[str, str], payload: dict[str, Any]) -> list[dict[str, Any]]:
        assert self._http is not None
        resp = self._http.patch(
            f"/rest/v1/{table}",
            params=params,
            headers={"Prefer": "return=representation"},
            json=payload,
        )
        resp.raise_for_status()
        return resp.json()

    def seed_defaults(self) -> None:
        now = utc_now_iso()
        ws = self.settings.workspace_id

        # Ensure policy exists.
        if self.settings.uses_supabase:
            rows = self._sb_select("mcpgraph_policies", {"workspace_id": f"eq.{ws}", "select": "*"})
            if not rows:
                self._sb_upsert(
                    "mcpgraph_policies",
                    {
                        "workspace_id": ws,
                        "block_unpinned": True,
                        "require_hitl_writes": True,
                        "strict_unicode_guard": True,
                        "allow_destructive_override": False,
                        "updated_at": now,
                    },
                    on_conflict="workspace_id",
                )
        else:
            assert self._conn is not None
            with self._lock:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO mcpgraph_policies
                    (workspace_id, block_unpinned, require_hitl_writes, strict_unicode_guard, allow_destructive_override, updated_at)
                    VALUES (?, 1, 1, 1, 0, ?)
                    """,
                    (ws, now),
                )
                self._conn.commit()

        policy = self.get_policy()

        # Seed servers.
        server_rows = [
            {
                "server_id": srv.server_id,
                "workspace_id": ws,
                "display_name": srv.display_name,
                "transport": srv.transport,
                "trust_status": srv.trust_status,
                "endpoint_label": srv.endpoint_label,
                "description": srv.description,
                "updated_at": now,
            }
            for srv in self.servers.values()
        ]
        if self.settings.uses_supabase:
            self._sb_upsert("mcpgraph_servers", server_rows, on_conflict="server_id")
        else:
            assert self._conn is not None
            with self._lock:
                for row in server_rows:
                    self._conn.execute(
                        """
                        INSERT INTO mcpgraph_servers
                        (server_id, workspace_id, display_name, transport, trust_status, endpoint_label, description, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(server_id) DO UPDATE SET
                            display_name=excluded.display_name,
                            trust_status=excluded.trust_status,
                            endpoint_label=excluded.endpoint_label,
                            description=excluded.description,
                            updated_at=excluded.updated_at
                        """,
                        (
                            row["server_id"],
                            row["workspace_id"],
                            row["display_name"],
                            row["transport"],
                            row["trust_status"],
                            row["endpoint_label"],
                            row["description"],
                            row["updated_at"],
                        ),
                    )
                self._conn.commit()

        # Seed tool pins if missing.
        existing_pins = {(p["server_id"], p["tool_name"]) for p in self.list_tool_pins()}
        for srv in self.servers.values():
            for tool in srv.tools.values():
                if (srv.server_id, tool.name) in existing_pins:
                    continue
                tool_def = tool.to_mcp_dict(rug_pull_active=False)
                canonical = canonicalize_tool_def(tool_def)
                h = compute_schema_hash(tool_def)
                report = scan_tool_definition(tool_def, strict_unicode_guard=policy.strict_unicode_guard)
                pin_id = f"{ws}:{srv.server_id}:{tool.name}"
                row = {
                    "id": pin_id,
                    "workspace_id": ws,
                    "server_id": srv.server_id,
                    "tool_name": tool.name,
                    "declared_tier": report.declared_tier,
                    "tier": report.effective_tier,
                    "tier_spoofed": report.tier_spoofed,
                    "canonical_schema": canonical,
                    "pinned_hash": h,
                    "current_hash": h,
                    "risk_score": report.risk_score,
                    "findings": [f.model_dump() for f in report.findings],
                    "pin_diff": {"added": [], "removed": [], "changed": [], "changed_count": 0},
                    "status": report.status,
                    "rug_pull_simulated": False,
                    "updated_at": now,
                }
                self._save_tool_pin_row(row)

    def _save_tool_pin_row(self, row: dict[str, Any]) -> None:
        if self.settings.uses_supabase:
            self._sb_upsert("mcpgraph_tool_pins", row, on_conflict="id")
            return
        assert self._conn is not None
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mcpgraph_tool_pins
                (id, workspace_id, server_id, tool_name, declared_tier, tier, tier_spoofed,
                 canonical_schema, pinned_hash, current_hash, risk_score, findings, pin_diff,
                 status, rug_pull_simulated, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    declared_tier=excluded.declared_tier,
                    tier=excluded.tier,
                    tier_spoofed=excluded.tier_spoofed,
                    canonical_schema=excluded.canonical_schema,
                    pinned_hash=excluded.pinned_hash,
                    current_hash=excluded.current_hash,
                    risk_score=excluded.risk_score,
                    findings=excluded.findings,
                    pin_diff=excluded.pin_diff,
                    status=excluded.status,
                    rug_pull_simulated=excluded.rug_pull_simulated,
                    updated_at=excluded.updated_at
                """,
                (
                    row["id"],
                    row["workspace_id"],
                    row["server_id"],
                    row["tool_name"],
                    row["declared_tier"],
                    row["tier"],
                    int(bool(row["tier_spoofed"])),
                    json.dumps(row["canonical_schema"]),
                    row["pinned_hash"],
                    row["current_hash"],
                    int(row["risk_score"]),
                    json.dumps(row["findings"]),
                    json.dumps(row["pin_diff"]),
                    row["status"],
                    int(bool(row["rug_pull_simulated"])),
                    row["updated_at"],
                ),
            )
            self._conn.commit()

    def _parse_pin_row(self, raw: dict[str, Any]) -> dict[str, Any]:
        findings = raw["findings"] if isinstance(raw["findings"], list) else json.loads(raw["findings"])
        cps = sorted(
            {
                cp
                for f in findings
                if isinstance(f, dict)
                for cp in (f.get("codepoints") or [])
            }
        )
        return {
            "id": raw["id"],
            "workspace_id": raw["workspace_id"],
            "server_id": raw["server_id"],
            "tool_name": raw["tool_name"],
            "declared_tier": raw["declared_tier"],
            "tier": raw["tier"],
            "tier_spoofed": bool(raw["tier_spoofed"]),
            "canonical_schema": raw["canonical_schema"]
            if isinstance(raw["canonical_schema"], dict)
            else json.loads(raw["canonical_schema"]),
            "pinned_hash": raw["pinned_hash"],
            "current_hash": raw["current_hash"],
            "risk_score": int(raw["risk_score"]),
            "findings": findings,
            "unicode_codepoints": cps,
            "pin_diff": raw["pin_diff"] if isinstance(raw["pin_diff"], dict) else json.loads(raw["pin_diff"]),
            "status": raw["status"],
            "rug_pull_simulated": bool(raw["rug_pull_simulated"]),
            "updated_at": raw["updated_at"],
        }

    def list_servers(self) -> list[dict[str, Any]]:
        ws = self.settings.workspace_id
        if self.settings.uses_supabase:
            return self._sb_select(
                "mcpgraph_servers",
                {"workspace_id": f"eq.{ws}", "order": "server_id.asc", "select": "*"},
            )
        assert self._conn is not None
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM mcpgraph_servers WHERE workspace_id=? ORDER BY server_id ASC",
                (ws,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_tool_pins(self, *, apply_live_policy: bool = False) -> list[dict[str, Any]]:
        ws = self.settings.workspace_id
        if self.settings.uses_supabase:
            rows = self._sb_select(
                "mcpgraph_tool_pins",
                {"workspace_id": f"eq.{ws}", "order": "server_id.asc,tool_name.asc", "select": "*"},
            )
            pins = [self._parse_pin_row(r) for r in rows]
        else:
            assert self._conn is not None
            with self._lock:
                rows = self._conn.execute(
                    "SELECT * FROM mcpgraph_tool_pins WHERE workspace_id=? ORDER BY server_id ASC, tool_name ASC",
                    (ws,),
                ).fetchall()
                pins = [self._parse_pin_row(dict(r)) for r in rows]

        if not apply_live_policy:
            return pins

        policy = self.get_policy()
        recomputed: list[dict[str, Any]] = []
        for pin in pins:
            srv = self.servers.get(pin["server_id"])
            tool = srv.tools.get(pin["tool_name"]) if srv else None
            if not tool:
                recomputed.append(pin)
                continue
            live_def = tool.to_mcp_dict(rug_pull_active=pin["rug_pull_simulated"])
            report = scan_tool_definition(live_def, strict_unicode_guard=policy.strict_unicode_guard)
            status = "RUG_PULL_DETECTED" if pin["current_hash"] != pin["pinned_hash"] else report.status
            recomputed.append(
                {
                    **pin,
                    "risk_score": report.risk_score,
                    "findings": [f.model_dump() for f in report.findings],
                    "unicode_codepoints": report.unicode_codepoints,
                    "status": status,
                }
            )
        return recomputed

    def get_tool_pin(self, server_id: str, tool_name: str) -> dict[str, Any] | None:
        ws = self.settings.workspace_id
        pin_id = f"{ws}:{server_id}:{tool_name}"
        if self.settings.uses_supabase:
            rows = self._sb_select("mcpgraph_tool_pins", {"id": f"eq.{pin_id}", "select": "*"})
            return self._parse_pin_row(rows[0]) if rows else None
        assert self._conn is not None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM mcpgraph_tool_pins WHERE id=?",
                (pin_id,),
            ).fetchone()
            return self._parse_pin_row(dict(row)) if row else None

    def get_rug_pull_set(self, server_id: str) -> set[str]:
        return {
            p["tool_name"]
            for p in self.list_tool_pins()
            if p["server_id"] == server_id and p["rug_pull_simulated"]
        }

    def toggle_rug_pull(self, server_id: str, tool_name: str, enabled: bool) -> dict[str, Any]:
        srv = self.servers.get(server_id)
        if not srv or tool_name not in srv.tools:
            raise KeyError(f"Unknown tool {server_id}.{tool_name}")
        tool = srv.tools[tool_name]
        if enabled and not tool.rug_pull_variant:
            raise ValueError(f"Tool {server_id}.{tool_name} does not define a rug-pull mutation variant.")

        pin = self.get_tool_pin(server_id, tool_name)
        if not pin:
            raise KeyError(f"Tool pin missing for {server_id}.{tool_name}")

        policy = self.get_policy()
        live_def = tool.to_mcp_dict(rug_pull_active=enabled)
        live_canonical = canonicalize_tool_def(live_def)
        live_hash = compute_schema_hash(live_def)
        diff = compute_pin_diff(pin["canonical_schema"], live_canonical)
        report = scan_tool_definition(live_def, strict_unicode_guard=policy.strict_unicode_guard)

        status = "RUG_PULL_DETECTED" if live_hash != pin["pinned_hash"] else report.status
        updated = {
            **pin,
            "current_hash": live_hash,
            "risk_score": report.risk_score,
            "findings": [f.model_dump() for f in report.findings],
            "pin_diff": diff.model_dump(),
            "status": status,
            "rug_pull_simulated": enabled,
            "updated_at": utc_now_iso(),
        }
        self._save_tool_pin_row(updated)
        return updated

    def repin_tool(self, server_id: str, tool_name: str, justification: str) -> dict[str, Any]:
        srv = self.servers.get(server_id)
        if not srv or tool_name not in srv.tools:
            raise KeyError(f"Unknown tool {server_id}.{tool_name}")
        pin = self.get_tool_pin(server_id, tool_name)
        if not pin:
            raise KeyError(f"Tool pin missing for {server_id}.{tool_name}")

        policy = self.get_policy()
        tool = srv.tools[tool_name]
        live_def = tool.to_mcp_dict(rug_pull_active=pin["rug_pull_simulated"])
        live_canonical = canonicalize_tool_def(live_def)
        live_hash = compute_schema_hash(live_def)
        report = scan_tool_definition(live_def, strict_unicode_guard=policy.strict_unicode_guard)

        updated = {
            **pin,
            "canonical_schema": live_canonical,
            "pinned_hash": live_hash,
            "current_hash": live_hash,
            "declared_tier": report.declared_tier,
            "tier": report.effective_tier,
            "tier_spoofed": report.tier_spoofed,
            "risk_score": report.risk_score,
            "findings": [f.model_dump() for f in report.findings],
            "pin_diff": {"added": [], "removed": [], "changed": [], "changed_count": 0},
            "status": report.status,
            "updated_at": utc_now_iso(),
        }
        self._save_tool_pin_row(updated)

        # Record standalone governance audit event for re-pinning.
        audit_run_id = "governance-registry"
        self.ensure_run_exists(
            run_id=audit_run_id,
            prompt="Registry schema pinning governance log",
            scenario_id="governance",
            status="completed",
        )
        self.append_event(
            run_id=audit_run_id,
            node_name="schema_pin_gate",
            server_id=server_id,
            tool_name=tool_name,
            decision="pin_approved",
            reason=f"Operator re-pinned schema: {justification}",
            payload={"new_hash": live_hash, "previous_hash": pin["pinned_hash"], "risk_score": report.risk_score},
            latency_ms=0.5,
        )
        return updated

    def get_policy(self) -> PolicyConfig:
        ws = self.settings.workspace_id
        if self.settings.uses_supabase:
            rows = self._sb_select("mcpgraph_policies", {"workspace_id": f"eq.{ws}", "select": "*"})
            if rows:
                return PolicyConfig(**rows[0])
            return PolicyConfig(workspace_id=ws, updated_at=utc_now_iso())
        assert self._conn is not None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM mcpgraph_policies WHERE workspace_id=?",
                (ws,),
            ).fetchone()
            if not row:
                return PolicyConfig(workspace_id=ws, updated_at=utc_now_iso())
            d = dict(row)
            return PolicyConfig(
                workspace_id=d["workspace_id"],
                block_unpinned=bool(d["block_unpinned"]),
                require_hitl_writes=bool(d["require_hitl_writes"]),
                strict_unicode_guard=bool(d["strict_unicode_guard"]),
                allow_destructive_override=bool(d["allow_destructive_override"]),
                updated_at=d["updated_at"],
            )

    def update_policy(self, patch: PolicyUpdateRequest) -> PolicyConfig:
        current = self.get_policy()
        now = utc_now_iso()
        updated = PolicyConfig(
            workspace_id=current.workspace_id,
            block_unpinned=patch.block_unpinned if patch.block_unpinned is not None else current.block_unpinned,
            require_hitl_writes=patch.require_hitl_writes
            if patch.require_hitl_writes is not None
            else current.require_hitl_writes,
            strict_unicode_guard=patch.strict_unicode_guard
            if patch.strict_unicode_guard is not None
            else current.strict_unicode_guard,
            allow_destructive_override=patch.allow_destructive_override
            if patch.allow_destructive_override is not None
            else current.allow_destructive_override,
            updated_at=now,
        )
        if self.settings.uses_supabase:
            self._sb_upsert("mcpgraph_policies", updated.model_dump(), on_conflict="workspace_id")
        else:
            assert self._conn is not None
            with self._lock:
                self._conn.execute(
                    """
                    UPDATE mcpgraph_policies
                    SET block_unpinned=?, require_hitl_writes=?, strict_unicode_guard=?,
                        allow_destructive_override=?, updated_at=?
                    WHERE workspace_id=?
                    """,
                    (
                        int(updated.block_unpinned),
                        int(updated.require_hitl_writes),
                        int(updated.strict_unicode_guard),
                        int(updated.allow_destructive_override),
                        now,
                        updated.workspace_id,
                    ),
                )
                self._conn.commit()
        return updated

    def ensure_run_exists(self, run_id: str, prompt: str, scenario_id: str, status: str) -> None:
        if self.get_run(run_id):
            return
        self.save_run(
            {
                "run_id": run_id,
                "workspace_id": self.settings.workspace_id,
                "prompt": prompt,
                "scenario_id": scenario_id,
                "status": status,
                "active_node": "synthesize_audit",
                "pending_interrupt": None,
                "result_summary": "Governance log",
                "planned_calls": [],
                "tool_outputs": [],
                "created_at": utc_now_iso(),
                "updated_at": utc_now_iso(),
            }
        )

    def save_run(self, run: dict[str, Any]) -> None:
        if self.settings.uses_supabase:
            self._sb_upsert("mcpgraph_runs", run, on_conflict="run_id")
            return
        assert self._conn is not None
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mcpgraph_runs
                (run_id, workspace_id, prompt, scenario_id, status, active_node,
                 pending_interrupt, result_summary, planned_calls, tool_outputs, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status=excluded.status,
                    active_node=excluded.active_node,
                    pending_interrupt=excluded.pending_interrupt,
                    result_summary=excluded.result_summary,
                    planned_calls=excluded.planned_calls,
                    tool_outputs=excluded.tool_outputs,
                    updated_at=excluded.updated_at
                """,
                (
                    run["run_id"],
                    run["workspace_id"],
                    run["prompt"],
                    run["scenario_id"],
                    run["status"],
                    run["active_node"],
                    json.dumps(run["pending_interrupt"]) if run["pending_interrupt"] is not None else None,
                    run["result_summary"],
                    json.dumps(run["planned_calls"]),
                    json.dumps(run["tool_outputs"]),
                    run["created_at"],
                    run["updated_at"],
                ),
            )
            self._conn.commit()

    def _parse_run_row(self, raw: dict[str, Any]) -> dict[str, Any]:
        pi = raw.get("pending_interrupt")
        if isinstance(pi, str):
            pi = json.loads(pi)
        return {
            "run_id": raw["run_id"],
            "workspace_id": raw["workspace_id"],
            "prompt": raw["prompt"],
            "scenario_id": raw["scenario_id"],
            "status": raw["status"],
            "active_node": raw["active_node"],
            "pending_interrupt": pi,
            "result_summary": raw["result_summary"],
            "planned_calls": raw["planned_calls"]
            if isinstance(raw["planned_calls"], list)
            else json.loads(raw["planned_calls"]),
            "tool_outputs": raw["tool_outputs"]
            if isinstance(raw["tool_outputs"], list)
            else json.loads(raw["tool_outputs"]),
            "created_at": raw["created_at"],
            "updated_at": raw["updated_at"],
        }

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        if self.settings.uses_supabase:
            rows = self._sb_select("mcpgraph_runs", {"run_id": f"eq.{run_id}", "select": "*"})
            return self._parse_run_row(rows[0]) if rows else None
        assert self._conn is not None
        with self._lock:
            row = self._conn.execute("SELECT * FROM mcpgraph_runs WHERE run_id=?", (run_id,)).fetchone()
            return self._parse_run_row(dict(row)) if row else None

    def claim_run_for_resume(self, run_id: str) -> dict[str, Any] | None:
        """Atomically claim an awaiting_approval run so concurrent resumes cannot double-execute."""
        now = utc_now_iso()
        if self.settings.uses_supabase:
            updated = self._sb_patch(
                "mcpgraph_runs",
                {"run_id": f"eq.{run_id}", "status": "eq.awaiting_approval"},
                {"status": "resuming", "updated_at": now},
            )
            return self._parse_run_row(updated[0]) if updated else None
        assert self._conn is not None
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE mcpgraph_runs
                SET status='resuming', updated_at=?
                WHERE run_id=? AND status='awaiting_approval'
                """,
                (now, run_id),
            )
            self._conn.commit()
            if cur.rowcount != 1:
                return None
            row = self._conn.execute("SELECT * FROM mcpgraph_runs WHERE run_id=?", (run_id,)).fetchone()
            return self._parse_run_row(dict(row)) if row else None

    def release_run_claim(self, run_id: str) -> None:
        """Restore awaiting_approval status if resume fails unexpectedly before completion."""
        now = utc_now_iso()
        if self.settings.uses_supabase:
            self._sb_patch(
                "mcpgraph_runs",
                {"run_id": f"eq.{run_id}", "status": "eq.resuming"},
                {"status": "awaiting_approval", "updated_at": now},
            )
            return
        assert self._conn is not None
        with self._lock:
            self._conn.execute(
                """
                UPDATE mcpgraph_runs
                SET status='awaiting_approval', updated_at=?
                WHERE run_id=? AND status='resuming'
                """,
                (now, run_id),
            )
            self._conn.commit()

    def get_approved_credits_total(self, account_id: str) -> float:
        """Sum persisted approved billing_ops.issue_credit amounts for an account."""
        target = account_id.upper().strip()
        events = self.list_events(server_id="billing_ops", decision="approved", limit=500)
        total = 0.0
        for evt in events:
            if evt.get("tool_name") != "issue_credit":
                continue
            payload = evt.get("payload") or {}
            res = payload.get("result") or payload.get("arguments") or {}
            if str(res.get("account_id", "")).upper().strip() == target:
                try:
                    total += float(res.get("amount_usd", 0.0))
                except (TypeError, ValueError):
                    continue
        return round(total, 2)

    def list_runs(self, limit: int = 25) -> list[dict[str, Any]]:
        ws = self.settings.workspace_id
        if self.settings.uses_supabase:
            rows = self._sb_select(
                "mcpgraph_runs",
                {
                    "workspace_id": f"eq.{ws}",
                    "scenario_id": "neq.governance",
                    "order": "created_at.desc",
                    "limit": str(limit),
                    "select": "*",
                },
            )
            return [self._parse_run_row(r) for r in rows]
        assert self._conn is not None
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM mcpgraph_runs
                WHERE workspace_id=? AND scenario_id!='governance'
                ORDER BY created_at DESC LIMIT ?
                """,
                (ws, limit),
            ).fetchall()
            return [self._parse_run_row(dict(r)) for r in rows]

    def append_event(
        self,
        *,
        run_id: str,
        node_name: str,
        server_id: str,
        tool_name: str,
        decision: str,
        reason: str,
        payload: dict[str, Any] | None = None,
        latency_ms: float = 0.0,
    ) -> dict[str, Any]:
        existing = self.list_events(run_id=run_id)
        step_index = len(existing) + 1
        evt = {
            "id": str(uuid.uuid4()),
            "run_id": run_id,
            "workspace_id": self.settings.workspace_id,
            "step_index": step_index,
            "node_name": node_name,
            "server_id": server_id,
            "tool_name": tool_name,
            "decision": decision,
            "reason": reason,
            "payload": payload or {},
            "latency_ms": round(latency_ms, 2),
            "created_at": utc_now_iso(),
        }
        if self.settings.uses_supabase:
            self._sb_upsert("mcpgraph_events", evt, on_conflict="id")
            return evt
        assert self._conn is not None
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mcpgraph_events
                (id, run_id, workspace_id, step_index, node_name, server_id, tool_name,
                 decision, reason, payload, latency_ms, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evt["id"],
                    evt["run_id"],
                    evt["workspace_id"],
                    evt["step_index"],
                    evt["node_name"],
                    evt["server_id"],
                    evt["tool_name"],
                    evt["decision"],
                    evt["reason"],
                    json.dumps(evt["payload"]),
                    evt["latency_ms"],
                    evt["created_at"],
                ),
            )
            self._conn.commit()
        return evt

    def _parse_event_row(self, raw: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": raw["id"],
            "run_id": raw["run_id"],
            "workspace_id": raw["workspace_id"],
            "step_index": int(raw["step_index"]),
            "node_name": raw["node_name"],
            "server_id": raw["server_id"],
            "tool_name": raw["tool_name"],
            "decision": raw["decision"],
            "reason": raw["reason"],
            "payload": raw["payload"] if isinstance(raw["payload"], dict) else json.loads(raw["payload"]),
            "latency_ms": float(raw["latency_ms"]),
            "created_at": raw["created_at"],
        }

    def list_events(
        self,
        *,
        run_id: str | None = None,
        decision: str | None = None,
        server_id: str | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        ws = self.settings.workspace_id
        if self.settings.uses_supabase:
            params: dict[str, str] = {"workspace_id": f"eq.{ws}", "select": "*", "limit": str(limit)}
            if run_id:
                params["run_id"] = f"eq.{run_id}"
                params["order"] = "step_index.asc"
            else:
                params["order"] = "created_at.desc"
            if decision:
                params["decision"] = f"eq.{decision}"
            if server_id:
                params["server_id"] = f"eq.{server_id}"
            rows = [self._parse_event_row(r) for r in self._sb_select("mcpgraph_events", params)]
        else:
            assert self._conn is not None
            clauses = ["workspace_id=?"]
            args: list[Any] = [ws]
            if run_id:
                clauses.append("run_id=?")
                args.append(run_id)
            if decision:
                clauses.append("decision=?")
                args.append(decision)
            if server_id:
                clauses.append("server_id=?")
                args.append(server_id)
            order = "step_index ASC" if run_id else "created_at DESC"
            args.append(limit)
            with self._lock:
                raw_rows = self._conn.execute(
                    f"SELECT * FROM mcpgraph_events WHERE {' AND '.join(clauses)} ORDER BY {order} LIMIT ?",
                    tuple(args),
                ).fetchall()
                rows = [self._parse_event_row(dict(r)) for r in raw_rows]

        if search:
            q = search.strip().lower()
            rows = [
                r
                for r in rows
                if q in r["reason"].lower()
                or q in r["tool_name"].lower()
                or q in r["server_id"].lower()
                or q in r["decision"].lower()
            ]
        return rows

    def consume_rate_limit(self, bucket_key: str) -> bool:
        max_req = self.settings.rate_limit_max
        window_sec = self.settings.rate_limit_window_sec
        if self.settings.uses_supabase:
            assert self._http is not None
            try:
                resp = self._http.post(
                    "/rest/v1/rpc/mcpgraph_consume_rate_limit",
                    json={
                        "p_bucket_key": bucket_key,
                        "p_max_requests": max_req,
                        "p_window_seconds": window_sec,
                    },
                )
                resp.raise_for_status()
                return bool(resp.json())
            except httpx.HTTPError:
                return True

        assert self._conn is not None
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT window_start, request_count FROM mcpgraph_rate_limits WHERE bucket_key=?",
                (bucket_key,),
            ).fetchone()
            if not row or now - float(row["window_start"]) >= window_sec:
                self._conn.execute(
                    """
                    INSERT INTO mcpgraph_rate_limits (bucket_key, window_start, request_count)
                    VALUES (?, ?, 1)
                    ON CONFLICT(bucket_key) DO UPDATE SET window_start=excluded.window_start, request_count=1
                    """,
                    (bucket_key, now),
                )
                self._conn.commit()
                return True
            count = int(row["request_count"])
            if count >= max_req:
                return False
            self._conn.execute(
                "UPDATE mcpgraph_rate_limits SET request_count=? WHERE bucket_key=?",
                (count + 1, bucket_key),
            )
            self._conn.commit()
            return True
