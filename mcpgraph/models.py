"""Strict Pydantic v2 schemas for mcpgraph API, MCP JSON-RPC, and security reports."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from mcpgraph.config import MAX_PROMPT_CHARS

PermissionTier = Literal["READ_ONLY", "WRITE_SCOPED", "DESTRUCTIVE"]
PinStatus = Literal["TRUSTED", "FLAGGED_REVIEW", "QUARANTINED", "RUG_PULL_DETECTED"]
RunStatus = Literal["running", "awaiting_approval", "completed", "blocked", "rejected", "failed"]


class PoisonFinding(BaseModel):
    rule_id: str
    category: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    points: int
    field_path: str
    message: str
    evidence: str
    codepoints: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    server_id: str
    tool_name: str
    risk_score: int = Field(ge=0, le=100)
    status: Literal["TRUSTED", "FLAGGED_REVIEW", "QUARANTINED"]
    findings: list[PoisonFinding] = Field(default_factory=list)
    unicode_codepoints: list[str] = Field(default_factory=list)
    declared_tier: PermissionTier
    effective_tier: PermissionTier
    tier_spoofed: bool = False
    tier_reasons: list[str] = Field(default_factory=list)
    sanitized_preview: str = ""
    canonical_hash: str = ""


class PinDiff(BaseModel):
    added: list[str] = Field(default_factory=list)
    removed: list[str] = Field(default_factory=list)
    changed: list[dict[str, Any]] = Field(default_factory=list)
    changed_count: int = 0


class PolicyConfig(BaseModel):
    workspace_id: str = "default"
    block_unpinned: bool = True
    require_hitl_writes: bool = True
    strict_unicode_guard: bool = True
    allow_destructive_override: bool = False
    updated_at: str = ""


class PolicyUpdateRequest(BaseModel):
    block_unpinned: bool | None = None
    require_hitl_writes: bool | None = None
    strict_unicode_guard: bool | None = None
    allow_destructive_override: bool | None = None


class CreateRunRequest(BaseModel):
    prompt: str = Field(min_length=3, max_length=MAX_PROMPT_CHARS)
    scenario_id: str = Field(default="custom", max_length=64)

    @field_validator("prompt")
    @classmethod
    def strip_prompt(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Prompt must contain at least 3 non-whitespace characters.")
        return cleaned


class ResumeRunRequest(BaseModel):
    decision: Literal["approve", "reject"]
    edited_arguments: dict[str, Any] | None = None
    reviewer_note: str = Field(default="", max_length=500)
    confirm_destructive: bool = False


class RugPullToggleRequest(BaseModel):
    server_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=128)
    enabled: bool


class RePinRequest(BaseModel):
    server_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=128)
    justification: str = Field(min_length=6, max_length=400)


class ScanToolRequest(BaseModel):
    server_id: str = Field(default="custom_server", max_length=64)
    name: str = Field(min_length=1, max_length=128)
    title: str = Field(default="", max_length=200)
    description: str = Field(default="", max_length=8000)
    declared_tier: PermissionTier = "READ_ONLY"
    handler_mode: str = Field(default="read", max_length=32)
    inputSchema: dict[str, Any] = Field(default_factory=lambda: {"type": "object", "properties": {}})


class UrlCheckRequest(BaseModel):
    url: str = Field(min_length=8, max_length=512)
    probe: bool = False
