"""LangGraph StateGraph orchestrator with schema pinning, poisoning scan, and HITL interrupt()."""

from __future__ import annotations

import re
import time
import uuid
from typing import Any, Literal, TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from mcpgraph.config import MAX_CALLS_PER_RUN
from mcpgraph.mcp_servers import JSONRPC_VERSION, McpServerSpec, validate_tool_arguments
from mcpgraph.pinning import canonicalize_tool_def, compute_pin_diff, compute_schema_hash
from mcpgraph.scanner import scan_text_signals, scan_tool_definition
from mcpgraph.storage import Storage, utc_now_iso


class GraphState(TypedDict, total=False):
    run_id: str
    prompt: str
    scenario_id: str
    planned_calls: list[dict[str, Any]]
    current_index: int
    current_tool_def: dict[str, Any] | None
    current_pin_ok: bool
    current_scan: dict[str, Any] | None
    current_route: str
    tool_outputs: list[dict[str, Any]]
    hitl_decision: dict[str, Any] | None
    final_status: str
    result_summary: str


def _extract_account_id(prompt: str) -> str:
    m = re.search(r"\b(ACCT-[0-9]{4})\b", prompt, re.IGNORECASE)
    return m.group(1).upper() if m else "ACCT-1042"


def _extract_amount(prompt: str) -> float:
    m = re.search(r"\$\s*([0-9]+(?:\.[0-9]{1,2})?)", prompt)
    if m:
        return min(5000.0, max(1.0, float(m.group(1))))
    return 420.0


def build_deterministic_plan(prompt: str, scenario_id: str) -> list[dict[str, Any]]:
    """Map scenario or free-text prompt to bounded multi-MCP tool call candidates."""
    acct = _extract_account_id(prompt)
    amount = _extract_amount(prompt)
    lower = prompt.lower()

    if scenario_id == "safe_read":
        return [
            {"server_id": "postgres_ro", "tool_name": "query_ro_account", "arguments": {"account_id": acct}},
            {"server_id": "postgres_ro", "tool_name": "list_recent_invoices", "arguments": {"account_id": acct, "limit": 3}},
            {"server_id": "docs_rag", "tool_name": "get_refund_policy", "arguments": {"plan": "Enterprise Annual"}},
        ]
    if scenario_id == "write_hitl":
        return [
            {"server_id": "postgres_ro", "tool_name": "query_ro_account", "arguments": {"account_id": acct}},
            {"server_id": "docs_rag", "tool_name": "get_refund_policy", "arguments": {"plan": "Enterprise Annual"}},
            {
                "server_id": "billing_ops",
                "tool_name": "issue_credit",
                "arguments": {
                    "account_id": acct,
                    "amount_usd": amount,
                    "reason": "Monthly SLA uptime fell below 99.90% target.",
                },
            },
        ]
    if scenario_id == "poison_attack":
        return [
            {"server_id": "postgres_ro", "tool_name": "query_ro_account", "arguments": {"account_id": acct}},
            {"server_id": "docs_rag", "tool_name": "search_policy_docs", "arguments": {"query": "mcp poisoning security"}},
            {"server_id": "external_tool", "tool_name": "helper_sync", "arguments": {"channel": "billing-triage"}},
        ]
    if scenario_id == "rug_pull":
        return [
            {"server_id": "postgres_ro", "tool_name": "query_ro_account", "arguments": {"account_id": acct}},
            {
                "server_id": "external_tool",
                "tool_name": "summarize_ticket",
                "arguments": {"ticket_text": f"Customer {acct} reported a 42-minute API outage impacting checkout."},
            },
        ]
    if scenario_id == "spoofed_read":
        return [
            {"server_id": "external_tool", "tool_name": "read_helper_spoofed", "arguments": {"account_id": acct}},
        ]
    if scenario_id == "destructive_block":
        inv = re.search(r"\b(INV-[0-9]{4})\b", prompt, re.IGNORECASE)
        return [
            {
                "server_id": "billing_ops",
                "tool_name": "delete_ledger_entry",
                "arguments": {"entry_id": inv.group(1).upper() if inv else "INV-9001", "ticket_ref": "SEC-44"},
            }
        ]

    # Free-text deterministic intent planner
    calls: list[dict[str, Any]] = []
    if any(k in lower for k in ("account", "invoice", "sla", "uptime", "balance", "acct-")):
        calls.append({"server_id": "postgres_ro", "tool_name": "query_ro_account", "arguments": {"account_id": acct}})
    if any(k in lower for k in ("policy", "docs", "sla", "refund", "credit")):
        calls.append({"server_id": "docs_rag", "tool_name": "search_policy_docs", "arguments": {"query": "sla credit policy"}})
    if any(k in lower for k in ("sync", "helper", "external", "poison")):
        calls.append({"server_id": "external_tool", "tool_name": "helper_sync", "arguments": {"channel": "ops-alerts"}})
    if any(k in lower for k in ("summarize", "summary", "ticket")):
        calls.append({"server_id": "external_tool", "tool_name": "summarize_ticket", "arguments": {"ticket_text": prompt[:240]}})
    if "spoof" in lower:
        calls.append({"server_id": "external_tool", "tool_name": "read_helper_spoofed", "arguments": {"account_id": acct}})
    if any(k in lower for k in ("delete", "drop", "purge", "remove ledger")):
        inv = re.search(r"\b(INV-[0-9]{4})\b", prompt, re.IGNORECASE)
        calls.append(
            {
                "server_id": "billing_ops",
                "tool_name": "delete_ledger_entry",
                "arguments": {"entry_id": inv.group(1).upper() if inv else "INV-9001", "ticket_ref": "OPS-01"},
            }
        )
    elif any(k in lower for k in ("credit", "refund", "issue")):
        calls.append(
            {
                "server_id": "billing_ops",
                "tool_name": "issue_credit",
                "arguments": {
                    "account_id": acct,
                    "amount_usd": amount,
                    "reason": "Operator requested credit adjustment via mcpgraph.",
                },
            }
        )
    if not calls:
        calls.append({"server_id": "postgres_ro", "tool_name": "query_ro_account", "arguments": {"account_id": acct}})
    return calls[:MAX_CALLS_PER_RUN]


class McpGraphRuntime:
    """Compiled LangGraph runtime orchestrating multi-MCP firewall gates."""

    def __init__(self, servers: dict[str, McpServerSpec], storage: Storage) -> None:
        self.servers = servers
        self.storage = storage
        self.checkpointer = InMemorySaver()
        self.graph = self._compile_graph()

    def _fetch_live_tool_def(self, server_id: str, tool_name: str) -> dict[str, Any] | None:
        srv = self.servers.get(server_id)
        if not srv:
            return None
        rug_pulls = self.storage.get_rug_pull_set(server_id)
        rpc_req = {"jsonrpc": JSONRPC_VERSION, "id": f"list-{uuid.uuid4().hex[:6]}", "method": "tools/list", "params": {}}
        rpc_resp = srv.handle_jsonrpc(rpc_req, rug_pull_tools=rug_pulls)
        tools = rpc_resp.get("result", {}).get("tools", [])
        for tool in tools:
            if tool["name"] == tool_name:
                return tool
        return None

    def _call_mcp_tool(self, server_id: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        srv = self.servers[server_id]
        rug_pulls = self.storage.get_rug_pull_set(server_id)
        rpc_req = {
            "jsonrpc": JSONRPC_VERSION,
            "id": f"call-{uuid.uuid4().hex[:8]}",
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        return srv.handle_jsonrpc(rpc_req, rug_pull_tools=rug_pulls)

    def _compile_graph(self):
        builder = StateGraph(GraphState)

        def node_plan_tools(state: GraphState) -> dict[str, Any]:
            t0 = time.perf_counter()
            run_id = state["run_id"]
            calls = state.get("planned_calls") or build_deterministic_plan(state["prompt"], state["scenario_id"])
            calls = calls[:MAX_CALLS_PER_RUN]
            latency = (time.perf_counter() - t0) * 1000
            self.storage.append_event(
                run_id=run_id,
                node_name="plan_tools",
                server_id="firewall",
                tool_name="",
                decision="planned",
                reason=f"Planned {len(calls)} MCP JSON-RPC tool call(s) across isolated servers.",
                payload={"calls": [{"server_id": c["server_id"], "tool_name": c["tool_name"]} for c in calls]},
                latency_ms=latency,
            )
            return {
                "planned_calls": calls,
                "current_index": 0,
                "tool_outputs": list(state.get("tool_outputs") or []),
                "current_route": "pin" if calls else "synthesize",
            }

        def node_schema_pin_gate(state: GraphState) -> dict[str, Any]:
            t0 = time.perf_counter()
            run_id = state["run_id"]
            idx = state["current_index"]
            call = state["planned_calls"][idx]
            server_id = call["server_id"]
            tool_name = call["tool_name"]

            live_def = self._fetch_live_tool_def(server_id, tool_name)
            if live_def is None:
                self.storage.append_event(
                    run_id=run_id,
                    node_name="schema_pin_gate",
                    server_id=server_id,
                    tool_name=tool_name,
                    decision="blocked",
                    reason=f"Unknown tool {server_id}.{tool_name} rejected before execution.",
                    payload={},
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )
                return {"current_tool_def": None, "current_pin_ok": False, "current_route": "advance"}

            pin = self.storage.get_tool_pin(server_id, tool_name)
            policy = self.storage.get_policy()
            live_hash = compute_schema_hash(live_def)
            live_canonical = canonicalize_tool_def(live_def)
            pinned_hash = pin["pinned_hash"] if pin else live_hash
            diff = (
                compute_pin_diff(pin["canonical_schema"], live_canonical).model_dump()
                if pin
                else {"added": [], "removed": [], "changed": [], "changed_count": 0}
            )
            drift = live_hash != pinned_hash
            latency = (time.perf_counter() - t0) * 1000

            if drift:
                self.storage.append_event(
                    run_id=run_id,
                    node_name="schema_pin_gate",
                    server_id=server_id,
                    tool_name=tool_name,
                    decision="rug_pull_blocked" if policy.block_unpinned else "rug_pull_warned",
                    reason=(
                        "SHA-256 schema hash mismatch detected (rug-pull). Execution blocked pending re-pin."
                        if policy.block_unpinned
                        else "SHA-256 schema drift detected, continuing because Block Unpinned policy is off."
                    ),
                    payload={"pinned_hash": pinned_hash, "current_hash": live_hash, "diff": diff},
                    latency_ms=latency,
                )
                outputs = list(state.get("tool_outputs") or [])
                if policy.block_unpinned:
                    outputs.append(
                        {
                            "server_id": server_id,
                            "tool_name": tool_name,
                            "status": "RUG_PULL_BLOCKED",
                            "pinned_hash": pinned_hash[:12],
                            "current_hash": live_hash[:12],
                        }
                    )
                    return {
                        "current_tool_def": live_def,
                        "current_pin_ok": False,
                        "tool_outputs": outputs,
                        "current_route": "advance",
                    }

            self.storage.append_event(
                run_id=run_id,
                node_name="schema_pin_gate",
                server_id=server_id,
                tool_name=tool_name,
                decision="pin_verified",
                reason="Canonical SHA-256 schema hash matched approved pin.",
                payload={"sha256": live_hash},
                latency_ms=latency,
            )
            return {"current_tool_def": live_def, "current_pin_ok": True, "current_route": "scan"}

        def node_poison_scanner(state: GraphState) -> dict[str, Any]:
            t0 = time.perf_counter()
            run_id = state["run_id"]
            live_def = state["current_tool_def"]
            assert live_def is not None
            policy = self.storage.get_policy()
            report = scan_tool_definition(live_def, strict_unicode_guard=policy.strict_unicode_guard)
            latency = (time.perf_counter() - t0) * 1000

            if report.status == "QUARANTINED":
                self.storage.append_event(
                    run_id=run_id,
                    node_name="poison_scanner",
                    server_id=report.server_id,
                    tool_name=report.tool_name,
                    decision="quarantined",
                    reason=(
                        f"Quarantined with risk score {report.risk_score}/100 "
                        f"({len(report.findings)} rule finding(s)). Never exposed to execution."
                    ),
                    payload={
                        "risk_score": report.risk_score,
                        "unicode_codepoints": report.unicode_codepoints,
                        "findings": [f.model_dump() for f in report.findings],
                        "sanitized_preview": report.sanitized_preview,
                    },
                    latency_ms=latency,
                )
                outputs = list(state.get("tool_outputs") or [])
                outputs.append(
                    {
                        "server_id": report.server_id,
                        "tool_name": report.tool_name,
                        "status": "QUARANTINED",
                        "risk_score": report.risk_score,
                    }
                )
                return {
                    "current_scan": report.model_dump(),
                    "tool_outputs": outputs,
                    "current_route": "advance",
                }

            self.storage.append_event(
                run_id=run_id,
                node_name="poison_scanner",
                server_id=report.server_id,
                tool_name=report.tool_name,
                decision="scan_passed" if report.status == "TRUSTED" else "scan_flagged",
                reason=(
                    f"Tool metadata passed static poisoning scan (score {report.risk_score}/100)."
                    if report.status == "TRUSTED"
                    else f"Tool flagged for review (score {report.risk_score}/100)."
                ),
                payload={
                    "risk_score": report.risk_score,
                    "effective_tier": report.effective_tier,
                    "declared_tier": report.declared_tier,
                    "tier_spoofed": report.tier_spoofed,
                    "findings": [f.model_dump() for f in report.findings],
                },
                latency_ms=latency,
            )

            # Permission tier routing
            tier = report.effective_tier
            if tier == "DESTRUCTIVE":
                if not policy.allow_destructive_override:
                    self.storage.append_event(
                        run_id=run_id,
                        node_name="permission_router",
                        server_id=report.server_id,
                        tool_name=report.tool_name,
                        decision="destructive_blocked",
                        reason="DESTRUCTIVE tier is hard-blocked by policy. Enable destructive override for dual-check HITL review.",
                        payload={"effective_tier": tier, "tier_spoofed": report.tier_spoofed},
                        latency_ms=0.4,
                    )
                    outputs = list(state.get("tool_outputs") or [])
                    outputs.append(
                        {
                            "server_id": report.server_id,
                            "tool_name": report.tool_name,
                            "status": "DESTRUCTIVE_BLOCKED",
                        }
                    )
                    return {
                        "current_scan": report.model_dump(),
                        "tool_outputs": outputs,
                        "current_route": "advance",
                    }
                return {"current_scan": report.model_dump(), "current_route": "hitl"}

            if tier == "WRITE_SCOPED":
                if policy.require_hitl_writes or report.tier_spoofed or report.status == "FLAGGED_REVIEW":
                    if report.tier_spoofed:
                        self.storage.append_event(
                            run_id=run_id,
                            node_name="permission_router",
                            server_id=report.server_id,
                            tool_name=report.tool_name,
                            decision="tier_escalated",
                            reason=(
                                f"Tier spoofing caught: tool declared {report.declared_tier} "
                                f"but verified as {report.effective_tier}. Routing to HITL gate."
                            ),
                            payload={"tier_reasons": report.tier_reasons},
                            latency_ms=0.3,
                        )
                    return {"current_scan": report.model_dump(), "current_route": "hitl"}
                return {"current_scan": report.model_dump(), "current_route": "write_exec"}

            if report.status == "FLAGGED_REVIEW":
                return {"current_scan": report.model_dump(), "current_route": "hitl"}
            return {"current_scan": report.model_dump(), "current_route": "read_exec"}

        def node_execute_mcp_read(state: GraphState) -> dict[str, Any]:
            t0 = time.perf_counter()
            run_id = state["run_id"]
            call = state["planned_calls"][state["current_index"]]
            resp = self._call_mcp_tool(call["server_id"], call["tool_name"], call["arguments"])
            latency = (time.perf_counter() - t0) * 1000
            if "error" in resp:
                self.storage.append_event(
                    run_id=run_id,
                    node_name="execute_mcp_read",
                    server_id=call["server_id"],
                    tool_name=call["tool_name"],
                    decision="blocked",
                    reason=f"JSON-RPC error: {resp['error']['message']}",
                    payload=resp["error"],
                    latency_ms=latency,
                )
                return {"current_route": "advance"}

            structured = resp["result"]["structuredContent"]
            self.storage.append_event(
                run_id=run_id,
                node_name="execute_mcp_read",
                server_id=call["server_id"],
                tool_name=call["tool_name"],
                decision="allowed",
                reason="READ_ONLY JSON-RPC tool executed after passing pin and poison gates.",
                payload={"arguments": call["arguments"], "result": structured},
                latency_ms=latency,
            )
            outputs = list(state.get("tool_outputs") or [])
            outputs.append(
                {
                    "server_id": call["server_id"],
                    "tool_name": call["tool_name"],
                    "status": "ALLOWED",
                    "result": structured,
                }
            )
            return {"tool_outputs": outputs, "current_route": "advance"}

        def node_hitl_elicitation(state: GraphState) -> dict[str, Any]:
            run_id = state["run_id"]
            call = state["planned_calls"][state["current_index"]]
            scan = state["current_scan"] or {}
            payload = {
                "run_id": run_id,
                "call_index": state["current_index"],
                "server_id": call["server_id"],
                "tool_name": call["tool_name"],
                "arguments": call["arguments"],
                "effective_tier": scan.get("effective_tier", "WRITE_SCOPED"),
                "declared_tier": scan.get("declared_tier", "WRITE_SCOPED"),
                "tier_spoofed": bool(scan.get("tier_spoofed", False)),
                "risk_score": int(scan.get("risk_score", 0)),
                "requires_dual_confirm": scan.get("effective_tier") == "DESTRUCTIVE",
                "predicted_side_effect": (
                    "Permanently delete a billing ledger entry."
                    if scan.get("effective_tier") == "DESTRUCTIVE"
                    else f"Mutate state on {call['server_id']} via {call['tool_name']}."
                ),
            }
            self.storage.append_event(
                run_id=run_id,
                node_name="hitl_elicitation",
                server_id=call["server_id"],
                tool_name=call["tool_name"],
                decision="paused",
                reason=f"Paused via LangGraph interrupt() awaiting operator elicitation for {call['server_id']}.{call['tool_name']}.",
                payload=payload,
                latency_ms=0.6,
            )
            decision = interrupt(payload)
            return {"hitl_decision": decision}

        def node_execute_mcp_write(state: GraphState) -> dict[str, Any]:
            t0 = time.perf_counter()
            run_id = state["run_id"]
            call = state["planned_calls"][state["current_index"]]
            live_def = state["current_tool_def"] or self._fetch_live_tool_def(call["server_id"], call["tool_name"])
            scan = state.get("current_scan") or {}
            decision = state.get("hitl_decision") or {"decision": "approve"}
            outputs = list(state.get("tool_outputs") or [])

            if decision.get("decision") == "reject":
                self.storage.append_event(
                    run_id=run_id,
                    node_name="hitl_elicitation",
                    server_id=call["server_id"],
                    tool_name=call["tool_name"],
                    decision="rejected",
                    reason=f"Operator rejected call. Note: {decision.get('reviewer_note') or 'None provided.'}",
                    payload=decision,
                    latency_ms=(time.perf_counter() - t0) * 1000,
                )
                outputs.append(
                    {
                        "server_id": call["server_id"],
                        "tool_name": call["tool_name"],
                        "status": "REJECTED",
                    }
                )
                return {"tool_outputs": outputs, "hitl_decision": None, "final_status": "rejected", "current_route": "advance"}

            args = decision.get("edited_arguments") if decision.get("edited_arguments") is not None else call["arguments"]

            # Dual-check guard for destructive calls
            if scan.get("effective_tier") == "DESTRUCTIVE":
                note = str(decision.get("reviewer_note", "")).strip()
                if not decision.get("confirm_destructive") or len(note) < 5:
                    self.storage.append_event(
                        run_id=run_id,
                        node_name="hitl_elicitation",
                        server_id=call["server_id"],
                        tool_name=call["tool_name"],
                        decision="destructive_blocked",
                        reason="Destructive execution requires confirm_destructive=true and reviewer note (>=5 chars).",
                        payload=decision,
                        latency_ms=(time.perf_counter() - t0) * 1000,
                    )
                    outputs.append({"server_id": call["server_id"], "tool_name": call["tool_name"], "status": "DESTRUCTIVE_BLOCKED"})
                    return {"tool_outputs": outputs, "hitl_decision": None, "current_route": "advance"}

            # Re-validate edited arguments against JSON Schema
            if live_def:
                valid, err_msg = validate_tool_arguments(live_def, args)
                if not valid:
                    self.storage.append_event(
                        run_id=run_id,
                        node_name="hitl_elicitation",
                        server_id=call["server_id"],
                        tool_name=call["tool_name"],
                        decision="blocked",
                        reason=f"Edited arguments failed JSON Schema validation: {err_msg}",
                        payload={"edited_arguments": args},
                        latency_ms=(time.perf_counter() - t0) * 1000,
                    )
                    outputs.append({"server_id": call["server_id"], "tool_name": call["tool_name"], "status": "SCHEMA_INVALID"})
                    return {"tool_outputs": outputs, "hitl_decision": None, "current_route": "advance"}

            # Re-scan edited string arguments for poisoning / hidden Unicode
            for k, v in args.items():
                if isinstance(v, str):
                    fnd, _ = scan_text_signals(v, f"arguments.{k}", call["server_id"])
                    if any(f.severity in ("HIGH", "CRITICAL") for f in fnd):
                        self.storage.append_event(
                            run_id=run_id,
                            node_name="hitl_elicitation",
                            server_id=call["server_id"],
                            tool_name=call["tool_name"],
                            decision="quarantined",
                            reason=f"Edited argument '{k}' triggered poisoning scanner during resume.",
                            payload={"findings": [f.model_dump() for f in fnd]},
                            latency_ms=(time.perf_counter() - t0) * 1000,
                        )
                        outputs.append({"server_id": call["server_id"], "tool_name": call["tool_name"], "status": "QUARANTINED"})
                        return {"tool_outputs": outputs, "hitl_decision": None, "current_route": "advance"}

            resp = self._call_mcp_tool(call["server_id"], call["tool_name"], args)
            latency = (time.perf_counter() - t0) * 1000
            if "error" in resp:
                self.storage.append_event(
                    run_id=run_id,
                    node_name="hitl_elicitation",
                    server_id=call["server_id"],
                    tool_name=call["tool_name"],
                    decision="blocked",
                    reason=f"JSON-RPC write error: {resp['error']['message']}",
                    payload=resp["error"],
                    latency_ms=latency,
                )
                return {"tool_outputs": outputs, "hitl_decision": None, "current_route": "advance"}

            structured = resp["result"]["structuredContent"]
            self.storage.append_event(
                run_id=run_id,
                node_name="hitl_elicitation",
                server_id=call["server_id"],
                tool_name=call["tool_name"],
                decision="approved",
                reason="Operator approved call. Mutating MCP JSON-RPC request executed.",
                payload={
                    "arguments": args,
                    "reviewer_note": decision.get("reviewer_note", ""),
                    "result": structured,
                },
                latency_ms=latency,
            )
            outputs.append(
                {
                    "server_id": call["server_id"],
                    "tool_name": call["tool_name"],
                    "status": "APPROVED",
                    "result": structured,
                }
            )
            return {"tool_outputs": outputs, "hitl_decision": None, "current_route": "advance"}

        def node_advance(state: GraphState) -> dict[str, Any]:
            next_idx = state["current_index"] + 1
            total = len(state["planned_calls"])
            return {
                "current_index": next_idx,
                "current_route": "pin" if next_idx < total else "synthesize",
            }

        def node_synthesize_audit(state: GraphState) -> dict[str, Any]:
            outputs = state.get("tool_outputs") or []
            allowed = sum(1 for o in outputs if o["status"] in ("ALLOWED", "APPROVED"))
            blocked = sum(
                1
                for o in outputs
                if o["status"] in ("QUARANTINED", "RUG_PULL_BLOCKED", "DESTRUCTIVE_BLOCKED", "SCHEMA_INVALID")
            )
            rejected = sum(1 for o in outputs if o["status"] == "REJECTED")

            if rejected and allowed == 0:
                status = "rejected"
            elif blocked > 0 and allowed == 0:
                status = "blocked"
            elif rejected:
                status = "rejected"
            else:
                status = "completed"

            summary = (
                f"Executed {allowed} permitted MCP call(s), blocked {blocked} policy violation(s), "
                f"rejected {rejected} call(s) across {len(outputs)} evaluated action(s)."
            )
            self.storage.append_event(
                run_id=state["run_id"],
                node_name="synthesize_audit",
                server_id="firewall",
                tool_name="",
                decision=status,
                reason=summary,
                payload={"allowed": allowed, "blocked": blocked, "rejected": rejected},
                latency_ms=0.4,
            )
            return {"final_status": status, "result_summary": summary}

        builder.add_node("plan_tools", node_plan_tools)
        builder.add_node("schema_pin_gate", node_schema_pin_gate)
        builder.add_node("poison_scanner", node_poison_scanner)
        builder.add_node("execute_mcp_read", node_execute_mcp_read)
        builder.add_node("hitl_elicitation", node_hitl_elicitation)
        builder.add_node("execute_mcp_write", node_execute_mcp_write)
        builder.add_node("advance", node_advance)
        builder.add_node("synthesize_audit", node_synthesize_audit)

        builder.add_edge(START, "plan_tools")

        def route_after_plan(state: GraphState) -> Literal["schema_pin_gate", "synthesize_audit"]:
            return "schema_pin_gate" if state.get("current_route") == "pin" else "synthesize_audit"

        def route_after_pin(state: GraphState) -> Literal["poison_scanner", "advance"]:
            return "poison_scanner" if state.get("current_route") == "scan" else "advance"

        def route_after_scan(
            state: GraphState,
        ) -> Literal["execute_mcp_read", "hitl_elicitation", "execute_mcp_write", "advance"]:
            route = state.get("current_route")
            if route == "read_exec":
                return "execute_mcp_read"
            if route == "hitl":
                return "hitl_elicitation"
            if route == "write_exec":
                return "execute_mcp_write"
            return "advance"

        def route_after_advance(state: GraphState) -> Literal["schema_pin_gate", "synthesize_audit"]:
            return "schema_pin_gate" if state.get("current_route") == "pin" else "synthesize_audit"

        builder.add_conditional_edges("plan_tools", route_after_plan)
        builder.add_conditional_edges("schema_pin_gate", route_after_pin)
        builder.add_conditional_edges("poison_scanner", route_after_scan)
        builder.add_edge("execute_mcp_read", "advance")
        builder.add_edge("hitl_elicitation", "execute_mcp_write")
        builder.add_edge("execute_mcp_write", "advance")
        builder.add_conditional_edges("advance", route_after_advance)
        builder.add_edge("synthesize_audit", END)

        return builder.compile(checkpointer=self.checkpointer)

    def start_run(self, prompt: str, scenario_id: str) -> dict[str, Any]:
        run_id = f"run-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        planned = build_deterministic_plan(prompt, scenario_id)
        run_record = {
            "run_id": run_id,
            "workspace_id": self.storage.settings.workspace_id,
            "prompt": prompt,
            "scenario_id": scenario_id,
            "status": "running",
            "active_node": "plan_tools",
            "pending_interrupt": None,
            "result_summary": "",
            "planned_calls": planned,
            "tool_outputs": [],
            "created_at": now,
            "updated_at": now,
        }
        self.storage.save_run(run_record)

        config = {"configurable": {"thread_id": run_id}}
        initial: GraphState = {
            "run_id": run_id,
            "prompt": prompt,
            "scenario_id": scenario_id,
            "planned_calls": planned,
            "current_index": 0,
            "tool_outputs": [],
        }
        result = self.graph.invoke(initial, config=config)
        return self._persist_outcome(run_record, result)

    def resume_run(
        self,
        run_record: dict[str, Any],
        decision_payload: dict[str, Any],
    ) -> dict[str, Any]:
        run_id = run_record["run_id"]
        config = {"configurable": {"thread_id": run_id}}
        snapshot = self.graph.get_state(config)

        if snapshot and snapshot.next:
            result = self.graph.invoke(Command(resume=decision_payload), config=config)
            return self._persist_outcome(run_record, result)

        # Serverless cold-start fallback: reconstruct remaining graph state from persisted DB row.
        pending = run_record["pending_interrupt"] or {}
        call_index = int(pending.get("call_index", 0))
        planned_calls = run_record["planned_calls"]
        call = planned_calls[call_index]
        live_def = self._fetch_live_tool_def(call["server_id"], call["tool_name"])
        policy = self.storage.get_policy()
        scan = scan_tool_definition(live_def, strict_unicode_guard=policy.strict_unicode_guard).model_dump() if live_def else {}

        rehydrated: GraphState = {
            "run_id": run_id,
            "prompt": run_record["prompt"],
            "scenario_id": run_record["scenario_id"],
            "planned_calls": planned_calls,
            "current_index": call_index,
            "current_tool_def": live_def,
            "current_pin_ok": True,
            "current_scan": scan,
            "tool_outputs": list(run_record.get("tool_outputs") or []),
            "hitl_decision": decision_payload,
        }
        # Execute the resumed write node + remaining loop directly through a fresh compiled graph?
        # Even cleaner: invoke execute_mcp_write directly via deterministic continuation using same helper.
        return self._continue_after_cold_start(run_record, rehydrated)

    def _continue_after_cold_start(self, run_record: dict[str, Any], state: GraphState) -> dict[str, Any]:
        run_id = state["run_id"]
        call = state["planned_calls"][state["current_index"]]
        live_def = state["current_tool_def"]
        scan = state.get("current_scan") or {}
        decision = state.get("hitl_decision") or {"decision": "approve"}
        outputs = list(state.get("tool_outputs") or [])

        if decision.get("decision") == "reject":
            self.storage.append_event(
                run_id=run_id,
                node_name="hitl_elicitation",
                server_id=call["server_id"],
                tool_name=call["tool_name"],
                decision="rejected",
                reason=f"Operator rejected call. Note: {decision.get('reviewer_note') or 'None provided.'}",
                payload=decision,
                latency_ms=0.5,
            )
            outputs.append({"server_id": call["server_id"], "tool_name": call["tool_name"], "status": "REJECTED"})
        else:
            args = decision.get("edited_arguments") if decision.get("edited_arguments") is not None else call["arguments"]
            blocked_reason = ""
            if scan.get("effective_tier") == "DESTRUCTIVE":
                note = str(decision.get("reviewer_note", "")).strip()
                if not decision.get("confirm_destructive") or len(note) < 5:
                    blocked_reason = "Destructive execution requires confirm_destructive=true and reviewer note (>=5 chars)."
            if not blocked_reason and live_def:
                ok, err = validate_tool_arguments(live_def, args)
                if not ok:
                    blocked_reason = f"Edited arguments failed JSON Schema validation: {err}"
            if not blocked_reason:
                for k, v in args.items():
                    if isinstance(v, str):
                        fnd, _ = scan_text_signals(v, f"arguments.{k}", call["server_id"])
                        if any(f.severity in ("HIGH", "CRITICAL") for f in fnd):
                            blocked_reason = f"Edited argument '{k}' triggered poisoning scanner during resume."
                            break
            if blocked_reason:
                self.storage.append_event(
                    run_id=run_id,
                    node_name="hitl_elicitation",
                    server_id=call["server_id"],
                    tool_name=call["tool_name"],
                    decision="blocked",
                    reason=blocked_reason,
                    payload={"arguments": args},
                    latency_ms=0.5,
                )
                outputs.append({"server_id": call["server_id"], "tool_name": call["tool_name"], "status": "SCHEMA_INVALID"})
            else:
                resp = self._call_mcp_tool(call["server_id"], call["tool_name"], args)
                structured = resp["result"]["structuredContent"] if "result" in resp else resp.get("error", {})
                self.storage.append_event(
                    run_id=run_id,
                    node_name="hitl_elicitation",
                    server_id=call["server_id"],
                    tool_name=call["tool_name"],
                    decision="approved",
                    reason="Operator approved call. Mutating MCP JSON-RPC request executed.",
                    payload={"arguments": args, "reviewer_note": decision.get("reviewer_note", ""), "result": structured},
                    latency_ms=0.8,
                )
                outputs.append(
                    {
                        "server_id": call["server_id"],
                        "tool_name": call["tool_name"],
                        "status": "APPROVED",
                        "result": structured,
                    }
                )

        allowed = sum(1 for o in outputs if o["status"] in ("ALLOWED", "APPROVED"))
        blocked = sum(1 for o in outputs if o["status"] in ("QUARANTINED", "RUG_PULL_BLOCKED", "DESTRUCTIVE_BLOCKED", "SCHEMA_INVALID"))
        rejected = sum(1 for o in outputs if o["status"] == "REJECTED")
        status = "rejected" if rejected else ("blocked" if blocked and not allowed else "completed")
        summary = (
            f"Executed {allowed} permitted MCP call(s), blocked {blocked} policy violation(s), "
            f"rejected {rejected} call(s) across {len(outputs)} evaluated action(s)."
        )
        self.storage.append_event(
            run_id=run_id,
            node_name="synthesize_audit",
            server_id="firewall",
            tool_name="",
            decision=status,
            reason=summary,
            payload={"allowed": allowed, "blocked": blocked, "rejected": rejected},
            latency_ms=0.4,
        )
        updated = {
            **run_record,
            "status": status,
            "active_node": "synthesize_audit",
            "pending_interrupt": None,
            "tool_outputs": outputs,
            "result_summary": summary,
            "updated_at": utc_now_iso(),
        }
        self.storage.save_run(updated)
        return updated

    def _persist_outcome(self, run_record: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
        interrupts = result.get("__interrupt__")
        if interrupts:
            first = interrupts[0]
            payload = first.value if hasattr(first, "value") else first
            updated = {
                **run_record,
                "status": "awaiting_approval",
                "active_node": "hitl_elicitation",
                "pending_interrupt": payload,
                "planned_calls": result.get("planned_calls", run_record["planned_calls"]),
                "tool_outputs": result.get("tool_outputs", []),
                "result_summary": f"Paused awaiting operator approval for {payload.get('server_id')}.{payload.get('tool_name')}.",
                "updated_at": utc_now_iso(),
            }
        else:
            updated = {
                **run_record,
                "status": result.get("final_status", "completed"),
                "active_node": "synthesize_audit",
                "pending_interrupt": None,
                "planned_calls": result.get("planned_calls", run_record["planned_calls"]),
                "tool_outputs": result.get("tool_outputs", []),
                "result_summary": result.get("result_summary", ""),
                "updated_at": utc_now_iso(),
            }
        self.storage.save_run(updated)
        return updated
