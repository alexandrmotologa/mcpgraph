"use client";

import { Database, FileText, CreditCard, AlertTriangle, ShieldCheck, PauseCircle, ShieldAlert } from "lucide-react";
import type { AuditEvent, McpServerInfo, RunStatus } from "@/lib/types";
import { badgeClass, decisionTone } from "@/lib/format";

interface McpTopologyCanvasProps {
  servers: McpServerInfo[];
  events: AuditEvent[];
  activeNode: string;
  runStatus: RunStatus | null;
  selectedServer: string | null;
  onSelectServer: (serverId: string | null) => void;
}

const SERVER_ICONS: Record<string, typeof Database> = {
  postgres_ro: Database,
  docs_rag: FileText,
  billing_ops: CreditCard,
  external_tool: AlertTriangle,
};

const FIREWALL_STAGES = [
  { id: "plan_tools", label: "Plan" },
  { id: "schema_pin_gate", label: "SHA-256 Pin" },
  { id: "poison_scanner", label: "Poison Scan" },
  { id: "hitl_elicitation", label: "HITL Gate" },
  { id: "synthesize_audit", label: "Audit Log" },
];

function serverOutcome(serverId: string, events: AuditEvent[]): { label: string; tone: "emerald" | "amber" | "crimson" | "sky" | "slate" } {
  const srvEvents = events.filter((e) => e.server_id === serverId);
  if (srvEvents.length === 0) return { label: "Idle", tone: "slate" };
  if (srvEvents.some((e) => ["quarantined", "rug_pull_blocked", "destructive_blocked", "rejected"].includes(e.decision))) {
    const blocker = srvEvents.find((e) => ["quarantined", "rug_pull_blocked", "destructive_blocked", "rejected"].includes(e.decision));
    return {
      label:
        blocker?.decision === "rug_pull_blocked"
          ? "Rug-Pull Blocked"
          : blocker?.decision === "quarantined"
            ? "Quarantined"
            : blocker?.decision === "destructive_blocked"
              ? "Blocked"
              : "Rejected",
      tone: "crimson",
    };
  }
  if (srvEvents.some((e) => e.decision === "paused")) {
    return { label: "Paused (HITL)", tone: "amber" };
  }
  if (srvEvents.some((e) => e.decision === "approved")) {
    return { label: "Approved", tone: "emerald" };
  }
  if (srvEvents.some((e) => e.decision === "allowed")) {
    return { label: "Allowed", tone: "emerald" };
  }
  return { label: "Checked", tone: decisionTone(srvEvents[srvEvents.length - 1].decision) };
}

function edgeColor(tone: "emerald" | "amber" | "crimson" | "sky" | "slate"): string {
  switch (tone) {
    case "emerald":
      return "#10B981";
    case "amber":
      return "#F59E0B";
    case "crimson":
      return "#F43F5E";
    case "sky":
      return "#38BDF8";
    default:
      return "#263445";
  }
}

export function McpTopologyCanvas({
  servers,
  events,
  activeNode,
  runStatus,
  selectedServer,
  onSelectServer,
}: McpTopologyCanvasProps) {
  const orderedIds = ["postgres_ro", "docs_rag", "billing_ops", "external_tool"];
  const orderedServers = orderedIds
    .map((id) => servers.find((s) => s.server_id === id))
    .filter((s): s is McpServerInfo => Boolean(s));

  const stageState = (stageId: string): "active" | "done" | "paused" | "blocked" | "idle" => {
    if (events.length === 0) return "idle";
    if (stageId === "hitl_elicitation" && runStatus === "awaiting_approval") return "paused";
    if (
      stageId === "poison_scanner" &&
      events.some((e) => e.node_name === "poison_scanner" && e.decision === "quarantined")
    ) {
      return "blocked";
    }
    if (
      stageId === "schema_pin_gate" &&
      events.some((e) => e.node_name === "schema_pin_gate" && e.decision === "rug_pull_blocked")
    ) {
      return "blocked";
    }
    if (activeNode === stageId && runStatus === "running") return "active";
    if (events.some((e) => e.node_name === stageId)) return "done";
    return "idle";
  };

  return (
    <section className="panel-surface rounded-lg p-4 sm:p-5" aria-label="Multi-MCP LangGraph Topology">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="font-display text-base font-semibold text-[#F1F5F9]">
            Live Server-to-Firewall Topology
          </h2>
          <p className="mt-0.5 text-xs text-[#93A5B8]">
            Four isolated JSON-RPC 2.0 MCP servers routed through deterministic LangGraph gates.
          </p>
        </div>
        {selectedServer ? (
          <button
            type="button"
            onClick={() => onSelectServer(null)}
            className="control-nowrap rounded-md border border-[#33455C] bg-[#1A2431] px-2.5 py-1 text-xs font-medium text-[#CBD5E1] hover:border-[#38BDF8] hover:text-white transition-colors"
          >
            Clear filter
          </button>
        ) : null}
      </div>

      {/* Desktop star topology with SVG signal lines */}
      <div className="hidden md:grid md:grid-cols-[1fr_76px_210px] md:items-center md:gap-0">
        <div className="grid gap-3">
          {orderedServers.map((srv) => {
            const Icon = SERVER_ICONS[srv.server_id] ?? Database;
            const out = serverOutcome(srv.server_id, events);
            const selected = selectedServer === srv.server_id;
            return (
              <button
                key={srv.server_id}
                type="button"
                onClick={() => onSelectServer(selected ? null : srv.server_id)}
                className={`w-full rounded-md border p-3 text-left transition-colors ${
                  selected
                    ? "border-[#38BDF8] bg-[#1A2431]"
                    : "border-[#263445] bg-[#0D141D] hover:border-[#33455C] hover:bg-[#16202C]"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-[#263445] bg-[#111923] text-[#38BDF8]">
                      <Icon className="h-3.5 w-3.5" strokeWidth={1.9} />
                    </span>
                    <div className="min-w-0">
                      <div className="truncate font-display text-sm font-semibold text-[#F1F5F9]">
                        {srv.display_name}
                      </div>
                      <div className="truncate font-mono text-[11px] text-[#93A5B8]">
                        {srv.server_id}
                      </div>
                    </div>
                  </div>
                  <span
                    className={`control-nowrap rounded px-2 py-0.5 font-mono text-[11px] font-medium ${badgeClass(out.tone)}`}
                  >
                    {out.label}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {srv.tools.map((t) => (
                    <span
                      key={t.tool_name}
                      className="rounded border border-[#263445] bg-[#111923] px-1.5 py-0.5 font-mono text-[10px] text-[#CBD5E1]"
                    >
                      {t.tool_name}
                    </span>
                  ))}
                </div>
              </button>
            );
          })}
        </div>

        {/* SVG connector fan */}
        <svg
          viewBox="0 0 76 340"
          className="h-full w-full"
          preserveAspectRatio="none"
          aria-hidden="true"
        >
          {orderedServers.map((srv, idx) => {
            const y = 42 + idx * 85;
            const out = serverOutcome(srv.server_id, events);
            const stroke = edgeColor(out.tone);
            const active = out.tone !== "slate";
            return (
              <path
                key={srv.server_id}
                d={`M 0 ${y} C 38 ${y}, 38 170, 76 170`}
                fill="none"
                stroke={stroke}
                strokeWidth={active ? 2.2 : 1.3}
                strokeDasharray={out.tone === "amber" ? "5 4" : undefined}
                opacity={active ? 0.95 : 0.7}
              />
            );
          })}
        </svg>

        {/* Central Firewall Core */}
        <div className="rounded-md border border-[#33455C] bg-[#141E2B] p-3.5">
          <div className="flex items-center gap-2 text-[#F1F5F9]">
            {runStatus === "awaiting_approval" ? (
              <PauseCircle className="h-4 w-4 text-[#F59E0B]" />
            ) : runStatus === "blocked" ? (
              <ShieldAlert className="h-4 w-4 text-[#F43F5E]" />
            ) : (
              <ShieldCheck className="h-4 w-4 text-[#10B981]" />
            )}
            <span className="font-display text-sm font-semibold">LangGraph Firewall</span>
          </div>
          <p className="mt-1 font-mono text-[11px] text-[#93A5B8]">
            StateGraph runtime
          </p>

          <div className="mt-3 space-y-1.5">
            {FIREWALL_STAGES.map((stage) => {
              const st = stageState(stage.id);
              const tone =
                st === "blocked"
                  ? "crimson"
                  : st === "paused"
                    ? "amber"
                    : st === "done"
                      ? "emerald"
                      : st === "active"
                        ? "sky"
                        : "slate";
              return (
                <div
                  key={stage.id}
                  className={`flex items-center justify-between rounded px-2.5 py-1.5 text-xs font-medium ${badgeClass(tone)}`}
                >
                  <span className="control-nowrap">{stage.label}</span>
                  <span className="font-mono text-[10px] uppercase">
                    {st === "idle" ? "wait" : st}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Mobile stacked topology */}
      <div className="grid gap-2.5 md:hidden">
        {orderedServers.map((srv) => {
          const Icon = SERVER_ICONS[srv.server_id] ?? Database;
          const out = serverOutcome(srv.server_id, events);
          const selected = selectedServer === srv.server_id;
          return (
            <button
              key={srv.server_id}
              type="button"
              onClick={() => onSelectServer(selected ? null : srv.server_id)}
              className={`w-full rounded-md border p-3 text-left transition-colors ${
                selected ? "border-[#38BDF8] bg-[#1A2431]" : "border-[#263445] bg-[#0D141D]"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <Icon className="h-4 w-4 shrink-0 text-[#38BDF8]" />
                  <span className="truncate font-display text-sm font-semibold text-[#F1F5F9]">
                    {srv.display_name}
                  </span>
                </div>
                <span className={`control-nowrap rounded px-2 py-0.5 font-mono text-[10px] ${badgeClass(out.tone)}`}>
                  {out.label}
                </span>
              </div>
              <div className="mt-1.5 font-mono text-[11px] text-[#93A5B8]">{srv.server_id}</div>
            </button>
          );
        })}
        <div className="rounded-md border border-[#33455C] bg-[#141E2B] p-3">
          <div className="mb-2 font-display text-xs font-semibold text-[#F1F5F9]">
            Firewall Pipeline Stages
          </div>
          <div className="flex flex-wrap gap-1.5">
            {FIREWALL_STAGES.map((stage) => {
              const st = stageState(stage.id);
              const tone =
                st === "blocked"
                  ? "crimson"
                  : st === "paused"
                    ? "amber"
                    : st === "done"
                      ? "emerald"
                      : "slate";
              return (
                <span
                  key={stage.id}
                  className={`control-nowrap rounded px-2 py-1 font-mono text-[10px] ${badgeClass(tone)}`}
                >
                  {stage.label}
                </span>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
