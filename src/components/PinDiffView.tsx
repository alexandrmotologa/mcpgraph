"use client";

import type { PinDiff } from "@/lib/types";
import { visualizeInvisibleUnicode } from "@/lib/format";

function formatDiffValue(value: unknown): string {
  const raw = typeof value === "string" ? value : JSON.stringify(value);
  return visualizeInvisibleUnicode(raw ?? "");
}

export function PinDiffView({ diff }: { diff: PinDiff }) {
  if (!diff || diff.changed_count === 0) {
    return (
      <p className="text-xs text-[#93A5B8]">
        No structural drift detected since the approved SHA-256 baseline pin.
      </p>
    );
  }

  return (
    <div className="space-y-2 font-mono text-[11px]">
      {diff.added.map((path) => (
        <div
          key={`add-${path}`}
          className="rounded border border-[#10B981]/35 bg-[#10B981]/10 px-2.5 py-1.5 text-[#6EE7B7]"
        >
          + Added field: {path}
        </div>
      ))}
      {diff.removed.map((path) => (
        <div
          key={`rem-${path}`}
          className="rounded border border-[#F43F5E]/35 bg-[#F43F5E]/10 px-2.5 py-1.5 text-[#FDA4AF]"
        >
          - Removed field: {path}
        </div>
      ))}
      {diff.changed.map((item) => (
        <div
          key={`chg-${item.path}`}
          className="rounded border border-[#F59E0B]/35 bg-[#F59E0B]/10 p-2.5 text-[#FCD34D]"
        >
          <div className="font-semibold">~ Modified: {item.path}</div>
          <div className="mt-1 text-[#FDA4AF] break-all">
            before: {formatDiffValue(item.before)}
          </div>
          <div className="mt-0.5 text-[#6EE7B7] break-all">
            after: {formatDiffValue(item.after)}
          </div>
        </div>
      ))}
    </div>
  );
}
