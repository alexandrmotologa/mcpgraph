"use client";

import { useState, useEffect } from "react";
import { PauseCircle, CheckCircle2, XCircle, AlertTriangle } from "lucide-react";
import type { PendingInterrupt } from "@/lib/types";

interface ElicitationPanelProps {
  interrupt: PendingInterrupt;
  busy: boolean;
  onDecision: (payload: {
    decision: "approve" | "reject";
    edited_arguments?: Record<string, unknown> | null;
    reviewer_note: string;
    confirm_destructive: boolean;
  }) => Promise<void>;
}

export function ElicitationPanel({ interrupt, busy, onDecision }: ElicitationPanelProps) {
  const [argsText, setArgsText] = useState(() => JSON.stringify(interrupt.arguments, null, 2));
  const [note, setNote] = useState("");
  const [confirmDestructive, setConfirmDestructive] = useState(false);
  const [parseError, setParseError] = useState("");

  useEffect(() => {
    setArgsText(JSON.stringify(interrupt.arguments, null, 2));
    setNote("");
    setConfirmDestructive(false);
    setParseError("");
  }, [interrupt]);

  async function submit(decision: "approve" | "reject") {
    setParseError("");
    let edited: Record<string, unknown> | null = null;
    if (decision === "approve") {
      try {
        const parsed = JSON.parse(argsText) as unknown;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          setParseError("Arguments must be a valid JSON object.");
          return;
        }
        edited = parsed as Record<string, unknown>;
      } catch (err) {
        setParseError(err instanceof Error ? err.message : "Invalid JSON syntax.");
        return;
      }
      if (interrupt.requires_dual_confirm && (!confirmDestructive || note.trim().length < 5)) {
        setParseError("Destructive actions require dual confirmation and a reviewer note (at least 5 characters).");
        return;
      }
    }

    await onDecision({
      decision,
      edited_arguments: edited,
      reviewer_note: note.trim(),
      confirm_destructive: confirmDestructive,
    });
  }

  return (
    <div
      role="region"
      aria-label="Human-in-the-Loop Elicitation Required"
      className="rounded-lg border border-[#F59E0B]/50 bg-[#181611] p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-[#FCD34D]">
          <PauseCircle className="h-4 w-4 shrink-0" />
          <h3 className="font-display text-sm font-semibold">Elicitation Required</h3>
        </div>
        <span className="control-nowrap rounded border border-[#F59E0B]/40 bg-[#F59E0B]/15 px-2 py-0.5 font-mono text-[10px] font-medium text-[#FCD34D]">
          {interrupt.effective_tier}
        </span>
      </div>

      <p className="mt-2 text-xs text-[#E2E8F0]">{interrupt.predicted_side_effect}</p>

      <div className="mt-2.5 flex flex-wrap gap-2 font-mono text-[11px] text-[#CBD5E1]">
        <span className="rounded border border-[#263445] bg-[#111923] px-2 py-0.5">
          {interrupt.server_id}.{interrupt.tool_name}
        </span>
        <span className="rounded border border-[#263445] bg-[#111923] px-2 py-0.5">
          Risk {interrupt.risk_score}/100
        </span>
        {interrupt.tier_spoofed ? (
          <span className="inline-flex items-center gap-1 rounded border border-[#F43F5E]/40 bg-[#F43F5E]/15 px-2 py-0.5 text-[#FDA4AF]">
            <AlertTriangle className="h-3 w-3" />
            Declared {interrupt.declared_tier}
          </span>
        ) : null}
      </div>

      <label className="mt-3 block text-xs font-medium text-[#CBD5E1]" htmlFor="hitl-args">
        Validated JSON Arguments (re-checked and re-scanned on resume)
      </label>
      <textarea
        id="hitl-args"
        rows={5}
        value={argsText}
        onChange={(e) => setArgsText(e.target.value)}
        className="mt-1 w-full rounded-md border border-[#33455C] bg-[#090E14] p-2.5 font-mono text-xs text-[#F1F5F9]"
        spellCheck={false}
      />

      <label className="mt-2.5 block text-xs font-medium text-[#CBD5E1]" htmlFor="hitl-note">
        Reviewer Note
      </label>
      <input
        id="hitl-note"
        type="text"
        value={note}
        onChange={(e) => setNote(e.target.value)}
        placeholder="Reason for approving or rejecting this call"
        className="mt-1 w-full rounded-md border border-[#33455C] bg-[#090E14] px-2.5 py-1.5 text-xs text-[#F1F5F9] placeholder:text-[#64748B]"
      />

      {interrupt.requires_dual_confirm ? (
        <label className="mt-2.5 flex items-start gap-2 text-xs text-[#FDA4AF]">
          <input
            type="checkbox"
            checked={confirmDestructive}
            onChange={(e) => setConfirmDestructive(e.target.checked)}
            className="mt-0.5 accent-[#F43F5E]"
          />
          <span>I confirm this destructive ledger operation is authorized and irreversible.</span>
        </label>
      ) : null}

      {parseError ? (
        <p role="alert" className="mt-2 text-xs text-[#FDA4AF]">
          {parseError}
        </p>
      ) : null}

      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          disabled={busy}
          onClick={() => void submit("approve")}
          className="control-nowrap inline-flex items-center gap-1.5 rounded-md bg-[#10B981] px-3 py-1.5 text-xs font-semibold text-[#090E14] hover:bg-[#34D399] disabled:opacity-50 transition-colors"
        >
          <CheckCircle2 className="h-3.5 w-3.5" />
          <span>{busy ? "Resuming..." : "Approve & Resume"}</span>
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => void submit("reject")}
          className="control-nowrap inline-flex items-center gap-1.5 rounded-md border border-[#F43F5E]/50 bg-[#F43F5E]/15 px-3 py-1.5 text-xs font-semibold text-[#FDA4AF] hover:bg-[#F43F5E]/25 disabled:opacity-50 transition-colors"
        >
          <XCircle className="h-3.5 w-3.5" />
          <span>Reject Call</span>
        </button>
      </div>
    </div>
  );
}
