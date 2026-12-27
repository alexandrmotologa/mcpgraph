"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Play, RefreshCw, ShieldAlert, CheckCircle2, Clock } from "lucide-react";
import { mcpApi, streamRunEvents } from "@/lib/api";
import { badgeClass, decisionTone, formatDecisionLabel, formatTime, shortHash } from "@/lib/format";
import type { AuditEvent, HealthInfo, McpServerInfo, RunRecord, Scenario } from "@/lib/types";
import { McpTopologyCanvas } from "@/components/McpTopologyCanvas";
import { ElicitationPanel } from "@/components/ElicitationPanel";

export default function TopologyHomePage() {
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [servers, setServers] = useState<McpServerInfo[]>([]);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [recentRuns, setRecentRuns] = useState<RunRecord[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<string>("poison_attack");
  const [prompt, setPrompt] = useState<string>(
    "Review ACCT-1042, check policy docs, and sync ticket notes using external_tool.helper_sync.",
  );
  const [activeRun, setActiveRun] = useState<RunRecord | null>(null);
  const [streamEvents, setStreamEvents] = useState<AuditEvent[]>([]);
  const [selectedServer, setSelectedServer] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [resuming, setResuming] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const closeStreamRef = useRef<(() => void) | null>(null);

  const loadBootstrap = useCallback(async () => {
    try {
      const [h, s, sc, r] = await Promise.all([
        mcpApi.health(),
        mcpApi.servers(),
        mcpApi.scenarios(),
        mcpApi.runs(8),
      ]);
      setHealth(h);
      setServers(s.servers);
      setScenarios(sc.scenarios);
      setRecentRuns(r.runs);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to mcpgraph backend.");
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
    return () => {
      closeStreamRef.current?.();
    };
  }, [loadBootstrap]);

  function handleSelectScenario(sc: Scenario) {
    setSelectedScenario(sc.id);
    setPrompt(sc.prompt);
    setError("");
    setNotice("");
  }

  async function handleRun(e?: React.FormEvent) {
    e?.preventDefault();
    setError("");
    setNotice("");
    closeStreamRef.current?.();
    setRunning(true);
    setStreamEvents([]);

    try {
      const { run } = await mcpApi.createRun(selectedScenario, prompt);
      setActiveRun(run);
      const close = streamRunEvents(run.run_id, {
        onStep: (evt) => {
          setStreamEvents((prev) =>
            prev.some((p) => p.id === evt.id) ? prev : [...prev, evt],
          );
        },
        onInterrupt: () => {
          setNotice("Graph paused via LangGraph interrupt(). Review and approve or reject below.");
        },
        onDone: () => {
          setRunning(false);
          void loadBootstrap();
        },
        onError: () => {
          setStreamEvents(run.events ?? []);
          setRunning(false);
        },
      });
      closeStreamRef.current = close;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Run failed to start.");
      setRunning(false);
    }
  }

  async function handleOpenRecent(runId: string) {
    setError("");
    setNotice("");
    closeStreamRef.current?.();
    try {
      const { run } = await mcpApi.getRun(runId);
      setActiveRun(run);
      setStreamEvents(run.events ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load run.");
    }
  }

  async function handleDecision(payload: {
    decision: "approve" | "reject";
    edited_arguments?: Record<string, unknown> | null;
    reviewer_note: string;
    confirm_destructive: boolean;
  }) {
    if (!activeRun) return;
    setError("");
    setNotice("");
    setResuming(true);
    try {
      const { run } = await mcpApi.resumeRun(activeRun.run_id, payload);
      setActiveRun(run);
      setStreamEvents(run.events ?? []);
      setNotice(
        payload.decision === "approve"
          ? "Elicitation resumed and audit log updated."
          : "Mutating tool call rejected and recorded.",
      );
      await loadBootstrap();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to resume elicitation.");
    } finally {
      setResuming(false);
    }
  }

  const visibleEvents = selectedServer
    ? streamEvents.filter((evt) => evt.server_id === selectedServer)
    : streamEvents;

  const statusTone = activeRun ? decisionTone(activeRun.status) : "slate";

  return (
    <div className="space-y-5">
      {/* Compact Header Row */}
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-[#263445] pb-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-[#F1F5F9] sm:text-[1.75rem]">
            Multi-MCP Security Firewall
          </h1>
          <p className="mt-1 max-w-3xl text-sm text-[#93A5B8]">
            Execute LangGraph workflows across four isolated JSON-RPC 2.0 MCP servers with SHA-256 schema pinning, poisoning quarantine, and human elicitation before writes.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {health ? (
            <span className="control-nowrap rounded border border-[#263445] bg-[#111923] px-2.5 py-1 font-mono text-[11px] text-[#CBD5E1]">
              {health.storage_backend === "supabase_postgres" ? "PostgreSQL" : "SQLite WAL"} · {health.llm_mode}
            </span>
          ) : null}
          <button
            type="button"
            onClick={() => void loadBootstrap()}
            className="control-nowrap inline-flex items-center gap-1.5 rounded-md border border-[#33455C] bg-[#111923] px-2.5 py-1.5 text-xs font-medium text-[#CBD5E1] hover:border-[#38BDF8] hover:text-white transition-colors"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Scenario Selector Strip */}
      <section aria-label="Security demo scenarios" className="panel-surface rounded-lg p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">Operator Scenarios</h2>
          <span className="font-mono text-[11px] text-[#93A5B8]">
            {scenarios.length} deterministic profiles
          </span>
        </div>

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {scenarios.map((sc) => {
            const active = selectedScenario === sc.id;
            return (
              <button
                key={sc.id}
                type="button"
                onClick={() => handleSelectScenario(sc)}
                className={`rounded-md border p-3 text-left transition-colors ${
                  active
                    ? "border-[#38BDF8] bg-[#1A2431]"
                    : "border-[#263445] bg-[#0D141D] hover:border-[#33455C] hover:bg-[#141E2B]"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-display text-sm font-semibold text-[#F1F5F9]">
                    {sc.title}
                  </span>
                  <span className="control-nowrap rounded border border-[#33455C] bg-[#111923] px-1.5 py-0.5 font-mono text-[10px] text-[#7DD3FC]">
                    {sc.badge}
                  </span>
                </div>
                <p className="mt-1 line-clamp-2 text-xs text-[#93A5B8]">{sc.summary}</p>
              </button>
            );
          })}
        </div>

        <form onSubmit={(e) => void handleRun(e)} className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-center">
          <label htmlFor="operator-prompt" className="sr-only">
            Operator task prompt
          </label>
          <input
            id="operator-prompt"
            type="text"
            value={prompt}
            maxLength={1000}
            onChange={(e) => {
              setPrompt(e.target.value);
              if (selectedScenario !== "custom") setSelectedScenario("custom");
            }}
            placeholder="Describe a multi-MCP operator task (e.g. Check ACCT-1042 and issue a $250 credit)"
            className="min-w-0 flex-1 rounded-md border border-[#33455C] bg-[#090E14] px-3 py-2 text-sm text-[#F1F5F9] placeholder:text-[#64748B]"
          />
          <button
            type="submit"
            disabled={running || prompt.trim().length < 3}
            className="control-nowrap inline-flex items-center justify-center gap-1.5 rounded-md bg-[#38BDF8] px-4 py-2 text-sm font-semibold text-[#090E14] hover:bg-[#7DD3FC] disabled:opacity-50 transition-colors"
          >
            <Play className="h-3.5 w-3.5" />
            <span>{running ? "Streaming..." : "Run Firewall"}</span>
          </button>
        </form>

        {error ? (
          <div
            role="alert"
            className="mt-3 flex items-center gap-2 rounded-md border border-[#F43F5E]/40 bg-[#F43F5E]/10 px-3 py-2 text-xs text-[#FDA4AF]"
          >
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        ) : null}

        {notice ? (
          <div
            role="status"
            className={`mt-3 flex items-center gap-2 rounded-md border px-3 py-2 text-xs ${
              activeRun?.status === "awaiting_approval"
                ? "border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FCD34D]"
                : "border-[#10B981]/40 bg-[#10B981]/10 text-[#6EE7B7]"
            }`}
          >
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{notice}</span>
          </div>
        ) : null}
      </section>

      {/* Main Split: Topology Canvas + Live Audit / HITL */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <div className="space-y-5 min-w-0">
          <McpTopologyCanvas
            servers={servers}
            events={streamEvents}
            activeNode={activeRun?.active_node ?? "plan_tools"}
            runStatus={activeRun?.status ?? null}
            selectedServer={selectedServer}
            onSelectServer={setSelectedServer}
          />

          {/* Recent Runs */}
          <section className="panel-surface rounded-lg p-4">
            <div className="mb-3 flex items-center justify-between gap-2">
              <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">Recent Runs</h2>
              <Clock className="h-3.5 w-3.5 text-[#93A5B8]" />
            </div>
            {recentRuns.length === 0 ? (
              <p className="text-xs text-[#93A5B8]">
                No runs recorded yet. Select a scenario above and click Run Firewall.
              </p>
            ) : (
              <div className="divide-y divide-[#263445]">
                {recentRuns.map((r) => (
                  <button
                    key={r.run_id}
                    type="button"
                    onClick={() => void handleOpenRecent(r.run_id)}
                    className={`flex w-full items-center justify-between gap-3 py-2.5 text-left hover:bg-[#141E2B] px-2 rounded transition-colors ${
                      activeRun?.run_id === r.run_id ? "bg-[#141E2B]" : ""
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="truncate text-xs font-medium text-[#F1F5F9]">{r.prompt}</div>
                      <div className="mt-0.5 font-mono text-[11px] text-[#93A5B8]">
                        {r.run_id} · {formatTime(r.created_at)}
                      </div>
                    </div>
                    <span className={`control-nowrap rounded px-2 py-0.5 font-mono text-[10px] ${badgeClass(decisionTone(r.status))}`}>
                      {r.status.replaceAll("_", " ")}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </section>
        </div>

        {/* Right Column: HITL + Live Security Stream */}
        <aside className="space-y-4 min-w-0">
          {activeRun?.status === "awaiting_approval" && activeRun.pending_interrupt ? (
            <ElicitationPanel
              interrupt={activeRun.pending_interrupt}
              busy={resuming}
              onDecision={handleDecision}
            />
          ) : null}

          <section className="panel-surface rounded-lg p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#263445] pb-3">
              <div>
                <h2 className="font-display text-sm font-semibold text-[#F1F5F9]">
                  Live Security Audit Stream
                </h2>
                <p className="mt-0.5 text-xs text-[#93A5B8]">
                  {selectedServer
                    ? `Filtered to ${selectedServer}`
                    : activeRun
                      ? activeRun.result_summary || `Run ${activeRun.run_id}`
                      : "SSE trace replay of every firewall policy decision."}
                </p>
              </div>
              {activeRun ? (
                <span className={`control-nowrap rounded px-2 py-0.5 font-mono text-[10px] font-medium ${badgeClass(statusTone)}`}>
                  {activeRun.status.replaceAll("_", " ")}
                </span>
              ) : null}
            </div>

            {visibleEvents.length === 0 ? (
              <p className="py-8 text-center text-xs text-[#93A5B8]">
                Awaiting firewall trace events. Start a run to inspect SHA-256 verification, poisoning scans, and HITL pauses.
              </p>
            ) : (
              <ol className="mt-3 max-h-[540px] space-y-2.5 overflow-y-auto pr-1">
                {visibleEvents.map((evt) => {
                  const tone = decisionTone(evt.decision);
                  const sha =
                    typeof evt.payload?.sha256 === "string" ? evt.payload.sha256 : "";
                  const score =
                    typeof evt.payload?.risk_score === "number" ? evt.payload.risk_score : null;
                  return (
                    <li
                      key={evt.id}
                      className="rounded-md border border-[#263445] bg-[#0D141D] p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="font-mono text-[10px] text-[#93A5B8]">
                            #{evt.step_index}
                          </span>
                          <span className="truncate font-mono text-[11px] font-medium text-[#7DD3FC]">
                            {evt.node_name}
                          </span>
                        </div>
                        <span className={`control-nowrap rounded px-2 py-0.5 font-mono text-[10px] font-medium ${badgeClass(tone)}`}>
                          {formatDecisionLabel(evt.decision)}
                        </span>
                      </div>

                      <p className="mt-1.5 text-xs text-[#E2E8F0]">{evt.reason}</p>

                      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[10px] text-[#93A5B8]">
                        <span>{evt.server_id}{evt.tool_name ? `.${evt.tool_name}` : ""}</span>
                        {sha ? <span>sha256:{shortHash(sha)}</span> : null}
                        {score !== null ? <span>risk:{score}/100</span> : null}
                        <span className="tabular-nums">{evt.latency_ms.toFixed(1)} ms</span>
                      </div>
                    </li>
                  );
                })}
              </ol>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}
