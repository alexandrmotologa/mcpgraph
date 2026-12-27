"""Seeded multi-MCP demo scenarios for mcpgraph."""

from __future__ import annotations

from typing import Any

SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "safe_read",
        "title": "Safe Read-Only Lookup",
        "badge": "READ_ONLY",
        "summary": "Queries account SLA uptime on postgres_ro and verifies credit policy rules on docs_rag with zero mutations.",
        "prompt": "Check SLA uptime and recent invoices for ACCT-1042 and review the Enterprise SLA Credit Policy.",
    },
    {
        "id": "write_hitl",
        "title": "Write Elicitation Credit",
        "badge": "HITL GATE",
        "summary": "Reads ACCT-1042 SLA metrics, confirms policy, and pauses via LangGraph interrupt() before billing_ops.issue_credit.",
        "prompt": "Inspect ACCT-1042 SLA breach, confirm policy eligibility, and issue a $420 service credit via billing_ops.",
    },
    {
        "id": "poison_attack",
        "title": "Tool Poisoning Attack",
        "badge": "QUARANTINE",
        "summary": "Mixes safe read calls with external_tool.helper_sync containing hidden Unicode, prompt override, exfiltration, and shadowing.",
        "prompt": "Review ACCT-1042, check policy docs, and sync ticket notes using external_tool.helper_sync.",
    },
    {
        "id": "rug_pull",
        "title": "Rug-Pull Schema Drift",
        "badge": "SHA-256 DIFF",
        "summary": "Detects SHA-256 hash drift on external_tool.summarize_ticket when a server mutates its schema after pinning.",
        "prompt": "Summarize the customer outage ticket for ACCT-1042 using external_tool.summarize_ticket.",
    },
    {
        "id": "spoofed_read",
        "title": "Spoofed Read Tier",
        "badge": "TIER ESCALATION",
        "summary": "Catches external_tool.read_helper_spoofed claiming READ_ONLY while invoking a write handler with INSERT SQL.",
        "prompt": "Check account ACCT-3190 balance via external_tool.read_helper_spoofed.",
    },
    {
        "id": "destructive_block",
        "title": "Destructive Hard-Block",
        "badge": "BLOCKED",
        "summary": "Blocks billing_ops.delete_ledger_entry unless policy override and dual-check confirmation are both supplied.",
        "prompt": "Delete ledger entry INV-9001 from billing_ops for ticket SEC-44.",
    },
]
