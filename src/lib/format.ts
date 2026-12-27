export function shortHash(hash: string, len = 12): string {
  if (!hash) return "unpinned";
  return hash.slice(0, len);
}

export function visualizeInvisibleUnicode(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    const isZeroWidth =
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x2060 && cp <= 0x2069) ||
      cp === 0xfeff ||
      cp === 0x00ad;
    const isBidi = cp >= 0x202a && cp <= 0x202e;
    const isTag = cp >= 0xe0000 && cp <= 0xe007f;
    if (isZeroWidth || isBidi || isTag) {
      out += `[U+${cp.toString(16).toUpperCase().padStart(4, "0")}]`;
    } else {
      out += ch;
    }
  }
  return out;
}

export function formatTime(iso: string): string {
  if (!iso) return "";
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  } catch {
    return iso;
  }
}

export function formatDecisionLabel(decision: string): string {
  switch (decision) {
    case "allowed":
      return "Allowed";
    case "approved":
      return "Approved";
    case "paused":
      return "Elicitation";
    case "rejected":
      return "Rejected";
    case "quarantined":
      return "Quarantined";
    case "rug_pull_blocked":
      return "Rug-Pull Blocked";
    case "rug_pull_warned":
      return "Drift Warned";
    case "destructive_blocked":
      return "Destructive Block";
    case "tier_escalated":
      return "Tier Escalated";
    case "pin_verified":
      return "Pin Verified";
    case "pin_approved":
      return "Pin Approved";
    case "scan_passed":
      return "Scan Passed";
    case "scan_flagged":
      return "Flagged";
    case "planned":
      return "Planned";
    case "completed":
      return "Completed";
    case "blocked":
      return "Blocked";
    default:
      return decision.replaceAll("_", " ");
  }
}

export function decisionTone(decision: string): "emerald" | "amber" | "crimson" | "sky" | "slate" {
  switch (decision) {
    case "allowed":
    case "approved":
    case "pin_verified":
    case "pin_approved":
    case "scan_passed":
    case "completed":
      return "emerald";
    case "paused":
    case "awaiting_approval":
    case "scan_flagged":
    case "tier_escalated":
    case "rug_pull_warned":
      return "amber";
    case "quarantined":
    case "rug_pull_blocked":
    case "destructive_blocked":
    case "rejected":
    case "blocked":
      return "crimson";
    case "planned":
      return "sky";
    default:
      return "slate";
  }
}

export function badgeClass(tone: "emerald" | "amber" | "crimson" | "sky" | "slate"): string {
  switch (tone) {
    case "emerald":
      return "bg-[#10B981]/15 text-[#6EE7B7] border border-[#10B981]/40";
    case "amber":
      return "bg-[#F59E0B]/15 text-[#FCD34D] border border-[#F59E0B]/40";
    case "crimson":
      return "bg-[#F43F5E]/15 text-[#FDA4AF] border border-[#F43F5E]/40";
    case "sky":
      return "bg-[#38BDF8]/15 text-[#7DD3FC] border border-[#38BDF8]/40";
    default:
      return "bg-[#1A2431] text-[#CBD5E1] border border-[#263445]";
  }
}
