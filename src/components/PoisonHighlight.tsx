"use client";

import type { PoisonFinding } from "@/lib/types";
import { badgeClass } from "@/lib/format";

export function PoisonHighlight({
  findings,
  unicodeCodepoints = [],
}: {
  findings: PoisonFinding[];
  unicodeCodepoints?: string[];
}) {
  if (findings.length === 0) {
    return (
      <p className="text-xs text-[#6EE7B7]">
        Zero poisoning, exfiltration, Unicode smuggling, or cross-tool shadowing rules triggered.
      </p>
    );
  }

  return (
    <div className="space-y-2">
      {unicodeCodepoints.length > 0 ? (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11px] font-medium text-[#FDA4AF]">Hidden Unicode:</span>
          {unicodeCodepoints.map((cp) => (
            <span
              key={cp}
              className="control-nowrap rounded border border-[#F43F5E]/40 bg-[#F43F5E]/15 px-1.5 py-0.5 font-mono text-[10px] text-[#FDA4AF]"
            >
              {cp}
            </span>
          ))}
        </div>
      ) : null}

      {findings.map((f, idx) => {
        const tone = f.severity === "CRITICAL" || f.severity === "HIGH" ? "crimson" : f.severity === "MEDIUM" ? "amber" : "sky";
        return (
          <div
            key={`${f.rule_id}-${f.field_path}-${idx}`}
            className="rounded-md border border-[#263445] bg-[#0D141D] p-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className={`control-nowrap rounded px-1.5 py-0.5 font-mono text-[10px] ${badgeClass(tone)}`}>
                  {f.rule_id}
                </span>
                <span className="text-xs font-medium text-[#F1F5F9]">{f.category}</span>
              </div>
              <span className="font-mono text-[11px] text-[#93A5B8]">+{f.points} pts</span>
            </div>
            <p className="mt-1 text-xs text-[#CBD5E1]">{f.message}</p>
            <div className="mt-1.5 rounded border border-[#263445] bg-[#090E14] px-2 py-1 font-mono text-[11px] text-[#FDA4AF] break-words">
              <span className="text-[#93A5B8]">{f.field_path}: </span>
              {f.evidence}
            </div>
          </div>
        );
      })}
    </div>
  );
}
