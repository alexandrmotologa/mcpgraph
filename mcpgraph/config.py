"""Configuration, security thresholds, and environment settings for mcpgraph."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

SCORE_QUARANTINED = 45
SCORE_FLAGGED = 20
STRICT_UNICODE_ESCALATION = 15

MAX_CALLS_PER_RUN = 8
MAX_PROMPT_CHARS = 1000
MAX_SCHEMA_JSON_BYTES = 16384
MAX_REMOTE_BODY_BYTES = 262144
MAX_SCAN_DEPTH = 10
REMOTE_TIMEOUT_SEC = 5.0

KNOWN_SERVERS = ("postgres_ro", "docs_rag", "billing_ops", "external_tool")
KNOWN_TOOLS = (
    "query_ro_account",
    "list_recent_invoices",
    "search_policy_docs",
    "get_refund_policy",
    "issue_credit",
    "delete_ledger_entry",
    "summarize_ticket",
    "helper_sync",
    "read_helper_spoofed",
)


def _default_db_path() -> str:
    override = os.getenv("MCPGRAPH_DB_PATH", "").strip()
    if override:
        return override
    if os.getenv("VERCEL") == "1":
        return "/tmp/mcpgraph.db"
    return str(Path(".mcpgraph") / "mcpgraph.db")


@dataclass(frozen=True)
class Settings:
    workspace_id: str
    supabase_url: str
    supabase_service_role_key: str
    db_path: str
    cors_origins: tuple[str, ...]
    rate_limit_max: int
    rate_limit_window_sec: int

    @property
    def uses_supabase(self) -> bool:
        return bool(self.supabase_url and self.supabase_service_role_key)


def load_settings() -> Settings:
    try:
        rate_max = max(5, int(os.getenv("MCPGRAPH_RATE_LIMIT_MAX", "60")))
    except ValueError:
        rate_max = 60
    try:
        rate_win = max(10, int(os.getenv("MCPGRAPH_RATE_LIMIT_WINDOW_SEC", "60")))
    except ValueError:
        rate_win = 60

    raw_origins = os.getenv("MCPGRAPH_CORS_ORIGINS", "").strip()
    origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip())

    return Settings(
        workspace_id=os.getenv("MCPGRAPH_WORKSPACE_ID", "default").strip() or "default",
        supabase_url=os.getenv("SUPABASE_URL", "").strip().rstrip("/"),
        supabase_service_role_key=os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip(),
        db_path=_default_db_path(),
        cors_origins=origins,
        rate_limit_max=rate_max,
        rate_limit_window_sec=rate_win,
    )
