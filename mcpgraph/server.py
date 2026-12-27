"""FastAPI REST and Server-Sent Events (SSE) API for mcpgraph."""

from __future__ import annotations

import asyncio
import csv
import io
import json
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

from mcpgraph import __version__
from mcpgraph.config import MAX_SCHEMA_JSON_BYTES, load_settings
from mcpgraph.graph import McpGraphRuntime
from mcpgraph.mcp_servers import build_mcp_servers
from mcpgraph.models import (
    CreateRunRequest,
    PolicyUpdateRequest,
    RePinRequest,
    ResumeRunRequest,
    RugPullToggleRequest,
    ScanToolRequest,
    UrlCheckRequest,
)
from mcpgraph.scanner import scan_tool_definition
from mcpgraph.seed import SCENARIOS
from mcpgraph.ssrf import probe_external_mcp_url, validate_external_mcp_url
from mcpgraph.storage import Storage

settings = load_settings()
_storage_ref: list[Storage] = []


def _credit_balance_lookup(account_id: str) -> float:
    if not _storage_ref:
        return 0.0
    return _storage_ref[0].get_approved_credits_total(account_id)


servers = build_mcp_servers(credit_balance_provider=_credit_balance_lookup)
storage = Storage(settings, servers)
_storage_ref.append(storage)
runtime = McpGraphRuntime(servers, storage)

app = FastAPI(
    title="mcpgraph API",
    version=__version__,
    description="Multi-MCP LangGraph orchestrator and runtime security firewall.",
)

if settings.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Content-Type"],
    )


def _client_key(request: Request, scope: str) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "local")
    return f"{scope}:{ip}"


def _enforce_rate_limit(request: Request, scope: str) -> None:
    if not storage.consume_rate_limit(_client_key(request, scope)):
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Retry in a few seconds.")


def _csv_safe(value: Any) -> str:
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _enrich_run(run_record: dict[str, Any]) -> dict[str, Any]:
    events = storage.list_events(run_id=run_record["run_id"])
    return {**run_record, "events": events}


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": __version__,
        "storage_backend": storage.backend_name,
        "servers": len(servers),
        "llm_mode": "deterministic",
    }


@app.get("/api/scenarios")
def list_scenarios() -> dict[str, Any]:
    return {"scenarios": SCENARIOS}


@app.get("/api/servers")
def list_servers() -> dict[str, Any]:
    server_rows = storage.list_servers()
    pins = storage.list_tool_pins(apply_live_policy=True)
    enriched = []
    for srv in server_rows:
        srv_pins = [p for p in pins if p["server_id"] == srv["server_id"]]
        enriched.append(
            {
                **srv,
                "tool_count": len(srv_pins),
                "quarantined_count": sum(1 for p in srv_pins if p["status"] == "QUARANTINED"),
                "rug_pull_count": sum(1 for p in srv_pins if p["status"] == "RUG_PULL_DETECTED"),
                "tools": [
                    {
                        "tool_name": p["tool_name"],
                        "tier": p["tier"],
                        "tier_spoofed": p["tier_spoofed"],
                        "status": p["status"],
                        "risk_score": p["risk_score"],
                    }
                    for p in srv_pins
                ],
            }
        )
    return {"servers": enriched}


@app.get("/api/registry")
def list_registry() -> dict[str, Any]:
    return {
        "pins": storage.list_tool_pins(apply_live_policy=True),
        "policy": storage.get_policy().model_dump(),
    }


@app.post("/api/registry/rug-pull")
def toggle_rug_pull(body: RugPullToggleRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, "registry")
    try:
        updated = storage.toggle_rug_pull(body.server_id, body.tool_name, body.enabled)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"pin": updated}


@app.post("/api/registry/repin")
def repin_tool(body: RePinRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, "registry")
    try:
        updated = storage.repin_tool(body.server_id, body.tool_name, body.justification.strip())
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"pin": updated}


@app.post("/api/scanner/scan")
def scan_custom_tool(body: ScanToolRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, "scanner")
    serialized = json.dumps(body.model_dump(), ensure_ascii=False).encode("utf-8")
    if len(serialized) > MAX_SCHEMA_JSON_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Tool schema payload exceeds maximum size of {MAX_SCHEMA_JSON_BYTES} bytes.",
        )
    policy = storage.get_policy()
    report = scan_tool_definition(
        body.model_dump(),
        strict_unicode_guard=policy.strict_unicode_guard,
    )
    return {"report": report.model_dump()}


@app.post("/api/ssrf/check")
async def check_external_url(body: UrlCheckRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, "ssrf")
    if body.probe:
        return await probe_external_mcp_url(body.url)
    return validate_external_mcp_url(body.url)


@app.get("/api/policies")
def get_policies() -> dict[str, Any]:
    return {"policy": storage.get_policy().model_dump()}


@app.patch("/api/policies")
def patch_policies(body: PolicyUpdateRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, "policies")
    updated = storage.update_policy(body)
    return {"policy": updated.model_dump()}


@app.get("/api/runs")
def list_runs(limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    return {"runs": storage.list_runs(limit=limit)}


@app.get("/api/runs/{run_id}")
def get_run(run_id: str) -> dict[str, Any]:
    record = storage.get_run(run_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
    return {"run": _enrich_run(record)}


@app.post("/api/runs")
def create_run(body: CreateRunRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, "runs")
    record = runtime.start_run(body.prompt, body.scenario_id)
    return {"run": _enrich_run(record)}


@app.get("/api/runs/{run_id}/stream")
async def stream_run(run_id: str) -> StreamingResponse:
    record = storage.get_run(run_id)
    if not record:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    events = storage.list_events(run_id=run_id)

    async def event_gen():
        for evt in events:
            data = json.dumps(evt, ensure_ascii=False)
            yield f"event: step\ndata: {data}\n\n"
            await asyncio.sleep(0.06)
        if record["status"] == "awaiting_approval" and record.get("pending_interrupt"):
            yield f"event: interrupt\ndata: {json.dumps(record['pending_interrupt'], ensure_ascii=False)}\n\n"
        done_payload = {
            "run_id": record["run_id"],
            "status": record["status"],
            "active_node": record["active_node"],
            "result_summary": record["result_summary"],
        }
        yield f"event: done\ndata: {json.dumps(done_payload, ensure_ascii=False)}\n\n"

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/runs/{run_id}/resume")
def resume_run(run_id: str, body: ResumeRunRequest, request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, "resume")
    existing = storage.get_run(run_id)
    if not existing:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    claimed = storage.claim_run_for_resume(run_id)
    if not claimed or not claimed.get("pending_interrupt"):
        if claimed:
            storage.release_run_claim(run_id)
        raise HTTPException(
            status_code=409,
            detail=f"Run '{run_id}' is in status '{existing['status']}' and cannot be resumed.",
        )

    decision_payload = {
        "decision": body.decision,
        "edited_arguments": body.edited_arguments,
        "reviewer_note": body.reviewer_note.strip(),
        "confirm_destructive": body.confirm_destructive,
    }
    try:
        updated = runtime.resume_run(claimed, decision_payload)
    except Exception:
        storage.release_run_claim(run_id)
        raise
    return {"run": _enrich_run(updated)}


@app.get("/api/audit")
def list_audit(
    run_id: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    server_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
) -> dict[str, Any]:
    events = storage.list_events(
        run_id=run_id,
        decision=decision,
        server_id=server_id,
        search=search,
        limit=limit,
    )
    return {"events": events, "total": len(events)}


@app.get("/api/audit/export")
def export_audit(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    decision: str | None = Query(default=None),
    server_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
):
    events = storage.list_events(decision=decision, server_id=server_id, search=search, limit=500)
    if format == "json":
        return JSONResponse(
            content={"events": events, "count": len(events)},
            headers={"Content-Disposition": 'attachment; filename="mcpgraph_audit.json"'},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["created_at", "run_id", "step_index", "node_name", "server_id", "tool_name", "decision", "latency_ms", "reason"]
    )
    for evt in events:
        writer.writerow(
            [
                _csv_safe(evt["created_at"]),
                _csv_safe(evt["run_id"]),
                evt["step_index"],
                _csv_safe(evt["node_name"]),
                _csv_safe(evt["server_id"]),
                _csv_safe(evt["tool_name"]),
                _csv_safe(evt["decision"]),
                evt["latency_ms"],
                _csv_safe(evt["reason"]),
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mcpgraph_audit.csv"'},
    )
