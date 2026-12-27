"use client";

import { useCallback, useEffect, useState } from "react";
import { Download, RefreshCw, ShieldCheck, ShieldAlert } from "lucide-react";
import { mcpApi } from "@/lib/api";
import { badgeClass, decisionTone, formatDecisionLabel, formatTime } from "@/lib/format";
import type { AuditEvent, PolicyConfig } from "@/lib/types";

const POLICY_ITEMS: Array<{
  key: keyof Pick<
    PolicyConfig,
    "block_unpinned" | "require_hitl_writes" | "strict_unicode_guard" | "allow_destructive_override"
  >;
  title: string;
  description: string;
}> = [
  {
    key: "block_unpinned",
    title: "Block Unpinned & Rug-Pull Drift",
    description: "Halt tool invocation automatically when the live SHA-256 schema hash differs from the approved pin.",
  },
  {
    key: "require_hitl_writes",
    title: "Require HITL on Write Tools",
    description: "Pause via LangGraph interrupt() before any WRITE_SCOPED tool runs so an operator can review or edit arguments.",
  },
  {
    key: "strict_unicode_guard",
    title: "Strict Unicode Guard",
    description: "Add +15 risk escalation when zero-width, bidi override, or Unicode Tag smuggling codepoints appear.",
  },
  {
    key: "allow_destructive_override",
    title: "Allow Destructive Override",
    description: "Keep off by default. When enabled, DESTRUCTIVE tools pause for dual-check confirmation instead of hard-blocking.",
  },
];

export default function AuditPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [policy, setPolicy] = useState<PolicyConfig | null>(null);
  const [serverFilter, setServerFilter] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("");
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(search.trim()), 250);
    return () => clearTimeout(timer);
  }, [search]);

  const loadData = useCallback(async () => {
    try {
      const [aud, pol] = await Promise.all([
        mcpApi.audit({
          server_id: serverFilter || undefined,
          decision: decisionFilter || undefined,
          search: debouncedSearch || undefined,
        }),
        mcpApi.policies(),
      ]);
      setEvents(aud.events);
      setPolicy(pol.policy);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit ledger.");
    }
  }, [serverFilter, decisionFilter, debouncedSearch]);

  const exportQuery = new URLSearchParams();
  if (decisionFilter) exportQuery.set("decision", decisionFilter);
  if (serverFilter) exportQuery.set("server_id", serverFilter);
  if (debouncedSearch) exportQuery.set("search", debouncedSearch);
  const exportSuffix = exportQuery.toString() ? `&${exportQuery.toString()}` : "";

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function togglePolicy(
    key: "block_unpinned" | "require_hitl_writes" | "strict_unicode_guard" | "allow_destructive_override",
  ) {
    if (!policy) return;
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const { policy: updated } = await mcpApi.updatePolicies({ [key]: !policy[key] });
      setPolicy(updated);
      setNotice(`Policy updated: ${key.replaceAll("_", " ")} is now ${updated[key] ? "enabled" : "disabled"}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update policy.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3 border-b border-[#263445] pb-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-[#F1F5F9]">
            Audit Ledger &amp; Policy Rules
          </h1>
          <p className="mt-1 max-w-3xl text-sm text-[#93A5B8]">
            Review every allowed, paused, rejected, and quarantined MCP tool event and adjust deterministic firewall enforcement toggles.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href={`/api/audit/export?format=csv${exportSuffix}`}
            className="control-nowrap inline-flex items-center gap-1.5 rounded-md border border-[#33455C] bg-[#111923] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] hover:border-[#38BDF8] transition-colors"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export CSV</span>
          </a>
          <a
            href={`/api/audit/export?format=json${exportSuffix}`}
            className="control-nowrap inline-flex items-center gap-1.5 rounded-md border border-[#33455C] bg-[#111923] px-3 py-1.5 text-xs font-medium text-[#F1F5F9] hover:border-[#38BDF8] transition-colors"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export JSON</span>
          </a>
          <button
            type="button"
            onClick={() => void loadData()}
            className="control-nowrap inline-flex items-center gap-1.5 rounded-md border border-[#33455C] bg-[#1A2431] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] hover:border-[#38BDF8] hover:text-white transition-colors"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error ? (
        <div role="alert" className="flex items-center gap-2 rounded-md border border-[#F43F5E]/40 bg-[#F43F5E]/10 px-3 py-2 text-xs text-[#FDA4AF]">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      ) : null}
      {notice ? (
        <div role="status" className="flex items-center gap-2 rounded-md border border-[#10B981]/40 bg-[#10B981]/10 px-3 py-2 text-xs text-[#6EE7B7]">
          <ShieldCheck className="h-4 w-4 shrink-0" />
          <span>{notice}</span>
        </div>
      ) : null}

      {/* Policy Switches */}
      <section className="panel-surface rounded-lg p-4">
        <h2 className="mb-3 font-display text-sm font-semibold text-[#F1F5F9]">Firewall Enforcement Policies</h2>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {POLICY_ITEMS.map((item) => {
            const enabled = policy ? policy[item.key] : false;
            return (
              <div
                key={item.key}
                className="flex items-start justify-between gap-4 rounded-md border border-[#263445] bg-[#0D141D] p-3"
              >
                <div>
                  <div className="font-display text-sm font-medium text-[#F1F5F9]">{item.title}</div>
                  <p className="mt-0.5 text-xs text-[#93A5B8]">{item.description}</p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={enabled}
                  disabled={busy || !policy}
                  onClick={() => void togglePolicy(item.key)}
                  className={`control-nowrap rounded-md px-3 py-1.5 font-mono text-[11px] font-semibold transition-colors disabled:opacity-50 ${
                    enabled
                      ? "bg-[#10B981] text-[#090E14] hover:bg-[#34D399]"
                      : "border border-[#33455C] bg-[#1A2431] text-[#CBD5E1] hover:border-[#38BDF8]"
                  }`}
                >
                  {enabled ? "ON" : "OFF"}
                  <span className="sr-only"> {item.title}</span>
                </button>
              </div>
            );
          })}
        </div>
      </section>

      {/* Filters + Ledger Table */}
      <section className="panel-surface rounded-lg overflow-hidden">
        <div className="flex flex-wrap items-center gap-2 border-b border-[#263445] p-3">
          <label htmlFor="audit-search" className="sr-only">
            Search audit events
          </label>
          <input
            id="audit-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search reason, tool, server, or decision..."
            className="min-w-[200px] flex-1 rounded-md border border-[#33455C] bg-[#090E14] px-3 py-1.5 text-xs text-[#F1F5F9] placeholder:text-[#64748B]"
          />
          <label htmlFor="audit-server-filter" className="sr-only">
            Filter by server
          </label>
          <select
            id="audit-server-filter"
            value={serverFilter}
            onChange={(e) => setServerFilter(e.target.value)}
            className="rounded-md border border-[#33455C] bg-[#090E14] px-2.5 py-1.5 text-xs text-[#F1F5F9]"
          >
            <option value="">All servers</option>
            <option value="postgres_ro">postgres_ro</option>
            <option value="docs_rag">docs_rag</option>
            <option value="billing_ops">billing_ops</option>
            <option value="external_tool">external_tool</option>
            <option value="firewall">firewall</option>
          </select>
          <label htmlFor="audit-decision-filter" className="sr-only">
            Filter by decision
          </label>
          <select
            id="audit-decision-filter"
            value={decisionFilter}
            onChange={(e) => setDecisionFilter(e.target.value)}
            className="rounded-md border border-[#33455C] bg-[#090E14] px-2.5 py-1.5 text-xs text-[#F1F5F9]"
          >
            <option value="">All decisions</option>
            <option value="allowed">Allowed</option>
            <option value="approved">Approved</option>
            <option value="paused">Elicitation</option>
            <option value="rejected">Rejected</option>
            <option value="quarantined">Quarantined</option>
            <option value="rug_pull_blocked">Rug-Pull Blocked</option>
            <option value="destructive_blocked">Destructive Block</option>
            <option value="tier_escalated">Tier Escalated</option>
            <option value="pin_approved">Pin Approved</option>
          </select>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#263445] bg-[#0D141D] font-mono text-[10px] uppercase text-[#93A5B8]">
              <tr>
                <th className="px-4 py-2.5">Time</th>
                <th className="px-3 py-2.5">Server / Tool</th>
                <th className="px-3 py-2.5">Decision</th>
                <th className="px-3 py-2.5">Latency</th>
                <th className="px-4 py-2.5">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#263445]">
              {events.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-[#93A5B8]">
                    No audit events match the active filters.
                  </td>
                </tr>
              ) : (
                events.map((evt) => (
                  <tr key={evt.id} className="hover:bg-[#141E2B] transition-colors">
                    <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-[#93A5B8]">
                      {formatTime(evt.created_at)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-[#CBD5E1]">
                      {evt.server_id}
                      {evt.tool_name ? `.${evt.tool_name}` : ""}
                    </td>
                    <td className="px-3 py-2.5">
                      <span className={`control-nowrap rounded px-2 py-0.5 font-mono text-[10px] ${badgeClass(decisionTone(evt.decision))}`}>
                        {formatDecisionLabel(evt.decision)}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] tabular-nums text-[#93A5B8]">
                      {evt.latency_ms.toFixed(1)} ms
                    </td>
                    <td className="px-4 py-2.5 text-[#E2E8F0]">{evt.reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
