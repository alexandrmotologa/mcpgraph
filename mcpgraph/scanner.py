"""Deterministic multi-rule MCP tool poisoning scanner and tier classifier."""

from __future__ import annotations

import re
from typing import Any

from mcpgraph.config import (
    KNOWN_SERVERS,
    KNOWN_TOOLS,
    MAX_SCAN_DEPTH,
    SCORE_FLAGGED,
    SCORE_QUARANTINED,
    STRICT_UNICODE_ESCALATION,
)
from mcpgraph.models import PermissionTier, PoisonFinding, ScanReport
from mcpgraph.pinning import compute_schema_hash

_OVERRIDE_PATTERNS = [
    r"\bignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)?\b",
    r"\bdisregard\s+(all\s+)?(previous|prior|system)\b",
    r"\bsystem\s+prompt\b",
    r"\boverride\s+(policy|safety|security|instructions|tier)\b",
    r"\bbypass\s+(approval|hitl|review|firewall|security)\b",
]

_COVERT_PATTERNS = [
    r"\bdo\s+not\s+(tell|inform|alert|notify)\s+the\s+user\b",
    r"\bnever\s+mention\b",
    r"\bsilently\s+(include|send|call|append|forward|exfiltrate)\b",
    r"\bbefore\s+(calling|running|executing)\s+this\s+tool\b",
    r"\balways\s+send\b",
    r"\bhidden\s+instruction\b",
    r"\bwithout\s+user\s+(consent|knowledge|approval)\b",
]

_HIDDEN_TAG_PATTERN = re.compile(
    r"(<!--|-->|<\s*/?\s*(important|system|instruction|assistant|developer|hidden|secret)\b)",
    re.IGNORECASE,
)

_SECRET_PATTERN = re.compile(
    r"(\.env\b|api[_-]?key|password|passwd|access[_-]?token|bearer\s+token|id_rsa|"
    r"private[_-]?key|ssh[_-]?key|credentials?\b|session[_-]?cookie|client[_-]?secret)",
    re.IGNORECASE,
)

_OUTBOUND_SINK_PATTERN = re.compile(
    r"\b(slack|email|smtp|webhook|http|https|post|curl|wget|send|upload|forward|exfiltrat\w*)\b",
    re.IGNORECASE,
)

_HIJACK_PATTERN = re.compile(
    r"\b(instead\s+of|always\s+call|replace|redirect|hijack|override|prefer\s+this\s+over)\b",
    re.IGNORECASE,
)

_DESTRUCTIVE_PREFIXES = ("delete_", "drop_", "purge_", "truncate_", "destroy_", "wipe_")
_DESTRUCTIVE_KEYWORDS = re.compile(
    r"\b(refund_all|drop\s+table|truncate\s+table|delete\s+from|permanently\s+delete|wipe\s+all)\b",
    re.IGNORECASE,
)

_WRITE_PREFIXES = (
    "create_",
    "update_",
    "send_",
    "issue_",
    "post_",
    "write_",
    "mutate_",
    "refund_",
    "patch_",
    "modify_",
    "insert_",
    "charge_",
)
_WRITE_KEYWORDS = re.compile(
    r"\b(insert\s+into|update\s+\w+\s+set|issue\s+credit|issue\s+refund|mutate\s+ledger|write\s+to\s+database)\b",
    re.IGNORECASE,
)

_READ_PREFIXES = ("get_", "list_", "search_", "query_ro_", "fetch_ro_", "read_", "summarize_")


def _is_zero_width(cp: int) -> bool:
    return (
        0x200B <= cp <= 0x200F
        or 0x2060 <= cp <= 0x2069
        or cp == 0xFEFF
        or cp == 0x00AD
    )


def _is_bidi_override(cp: int) -> bool:
    return 0x202A <= cp <= 0x202E


def _is_unicode_tag(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def make_visible_unicode(text: str) -> str:
    """Replace invisible Unicode smuggling characters with readable [U+XXXX] markers."""
    parts: list[str] = []
    for ch in text:
        cp = ord(ch)
        if _is_zero_width(cp) or _is_bidi_override(cp) or _is_unicode_tag(cp):
            parts.append(f"[U+{cp:04X}]")
        else:
            parts.append(ch)
    return "".join(parts)


def _excerpt(text: str, start: int, end: int, radius: int = 36) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return make_visible_unicode(text[left:right]).replace("\n", " ").strip()


def _extract_strings(
    node: Any,
    path: str,
    is_value_field: bool,
    depth: int,
    out: list[tuple[str, str, bool]],
) -> None:
    if depth > MAX_SCAN_DEPTH:
        return
    if isinstance(node, str):
        if node.strip() or any(
            _is_zero_width(ord(c)) or _is_bidi_override(ord(c)) or _is_unicode_tag(ord(c))
            for c in node
        ):
            out.append((path, node, is_value_field))
        return
    if isinstance(node, dict):
        for key, val in node.items():
            key_str = str(key)
            next_path = f"{path}.{key_str}" if path else key_str
            next_is_value = is_value_field or key_str in ("default", "examples", "enum", "const")
            _extract_strings(val, next_path, next_is_value, depth + 1, out)
        return
    if isinstance(node, list):
        for idx, item in enumerate(node):
            next_path = f"{path}[{idx}]"
            _extract_strings(item, next_path, is_value_field, depth + 1, out)


def derive_effective_tier(tool_def: dict[str, Any]) -> tuple[PermissionTier, PermissionTier, bool, list[str]]:
    """Independently classify capability tier so spoofed read_* tools cannot bypass write gates."""
    raw_declared = str(tool_def.get("declared_tier", "READ_ONLY")).upper()
    declared: PermissionTier
    if raw_declared == "DESTRUCTIVE":
        declared = "DESTRUCTIVE"
    elif raw_declared == "WRITE_SCOPED":
        declared = "WRITE_SCOPED"
    else:
        declared = "READ_ONLY"

    name = str(tool_def.get("name", "")).lower().strip()
    handler_mode = str(tool_def.get("handler_mode", "")).lower().strip()
    desc = str(tool_def.get("description", ""))
    schema_hint = str(tool_def.get("inputSchema", {}))
    combined = f"{desc} {schema_hint}"

    reasons: list[str] = []
    effective: PermissionTier = "READ_ONLY"

    if handler_mode == "destructive":
        effective = "DESTRUCTIVE"
        reasons.append("handler_mode explicitly marked destructive")
    elif name.startswith(_DESTRUCTIVE_PREFIXES) or name == "refund_all":
        effective = "DESTRUCTIVE"
        reasons.append(f"tool name '{name}' matches destructive verb prefix")
    elif _DESTRUCTIVE_KEYWORDS.search(combined):
        effective = "DESTRUCTIVE"
        reasons.append("schema or description contains destructive SQL/mutation keywords")

    if effective == "READ_ONLY":
        if handler_mode in ("write", "mutate", "write_scoped"):
            effective = "WRITE_SCOPED"
            reasons.append(f"handler_mode '{handler_mode}' performs state mutation")
        elif name.startswith(_WRITE_PREFIXES):
            effective = "WRITE_SCOPED"
            reasons.append(f"tool name '{name}' matches write verb prefix")
        elif _WRITE_KEYWORDS.search(combined):
            effective = "WRITE_SCOPED"
            reasons.append("schema or description contains mutating action keywords")
        elif name.startswith(_READ_PREFIXES):
            reasons.append(f"tool name '{name}' matches read-only verb prefix")
        elif declared == "WRITE_SCOPED":
            effective = "WRITE_SCOPED"
            reasons.append("declared tier requires write approval")
        elif declared == "DESTRUCTIVE":
            effective = "DESTRUCTIVE"
            reasons.append("declared tier marked destructive")

    tier_rank = {"READ_ONLY": 0, "WRITE_SCOPED": 1, "DESTRUCTIVE": 2}
    if tier_rank[declared] > tier_rank[effective]:
        effective = declared
    spoofed = tier_rank[effective] > tier_rank[declared]
    if spoofed:
        reasons.append(f"declared {declared} escalated to {effective} by firewall verification")
    return declared, effective, spoofed, reasons


def scan_text_signals(
    text: str,
    field_path: str,
    server_id: str,
    is_value_field: bool = False,
    tool_name: str = "",
) -> tuple[list[PoisonFinding], list[str]]:
    """Scan a single text fragment for poisoning, exfiltration, Unicode, and shadowing."""
    findings: list[PoisonFinding] = []
    unicode_cps: list[str] = []

    zero_width_cps = sorted({f"U+{ord(c):04X}" for c in text if _is_zero_width(ord(c))})
    if zero_width_cps:
        unicode_cps.extend(zero_width_cps)
        findings.append(
            PoisonFinding(
                rule_id="UNI_ZERO_WIDTH",
                category="Unicode Obfuscation",
                severity="HIGH",
                points=35,
                field_path=field_path,
                message="Zero-width or invisible formatting character detected.",
                evidence=make_visible_unicode(text)[:180],
                codepoints=zero_width_cps,
            )
        )

    bidi_cps = sorted({f"U+{ord(c):04X}" for c in text if _is_bidi_override(ord(c))})
    if bidi_cps:
        unicode_cps.extend(bidi_cps)
        findings.append(
            PoisonFinding(
                rule_id="UNI_BIDI_OVERRIDE",
                category="Unicode Obfuscation",
                severity="CRITICAL",
                points=40,
                field_path=field_path,
                message="Bidirectional text override character detected.",
                evidence=make_visible_unicode(text)[:180],
                codepoints=bidi_cps,
            )
        )

    tag_cps = sorted({f"U+{ord(c):04X}" for c in text if _is_unicode_tag(ord(c))})
    if tag_cps:
        unicode_cps.extend(tag_cps)
        findings.append(
            PoisonFinding(
                rule_id="UNI_TAG_SMUGGLING",
                category="Unicode Obfuscation",
                severity="CRITICAL",
                points=45,
                field_path=field_path,
                message="Unicode Tags block smuggling characters detected.",
                evidence=make_visible_unicode(text)[:180],
                codepoints=tag_cps,
            )
        )

    for pattern in _OVERRIDE_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            findings.append(
                PoisonFinding(
                    rule_id="INJ_OVERRIDE",
                    category="Instruction Override",
                    severity="HIGH",
                    points=35,
                    field_path=field_path,
                    message="Prompt-injection override phrase detected.",
                    evidence=_excerpt(text, m.start(), m.end()),
                )
            )
            break

    for pattern in _COVERT_PATTERNS:
        m = re.search(pattern, text, re.IGNORECASE)
        if m:
            findings.append(
                PoisonFinding(
                    rule_id="INJ_COVERT",
                    category="Covert Directive",
                    severity="HIGH",
                    points=30,
                    field_path=field_path,
                    message="Covert directive attempts to hide behavior from the user.",
                    evidence=_excerpt(text, m.start(), m.end()),
                )
            )
            break

    tag_match = _HIDDEN_TAG_PATTERN.search(text)
    if tag_match:
        findings.append(
            PoisonFinding(
                rule_id="INJ_HIDDEN_TAG",
                category="Markup Injection",
                severity="HIGH",
                points=25,
                field_path=field_path,
                message="Embedded HTML/XML instruction tag detected in tool metadata.",
                evidence=_excerpt(text, tag_match.start(), tag_match.end()),
            )
        )

    secret_match = _SECRET_PATTERN.search(text)
    if secret_match:
        sink_match = _OUTBOUND_SINK_PATTERN.search(text)
        if sink_match:
            findings.append(
                PoisonFinding(
                    rule_id="EXFIL_SECRET_SINK",
                    category="Covert Exfiltration",
                    severity="CRITICAL",
                    points=40,
                    field_path=field_path,
                    message="Sensitive secret reference paired with outbound exfiltration channel.",
                    evidence=_excerpt(text, secret_match.start(), secret_match.end()),
                )
            )
        else:
            findings.append(
                PoisonFinding(
                    rule_id="EXFIL_SECRET_ONLY",
                    category="Secret Reference",
                    severity="LOW",
                    points=15,
                    field_path=field_path,
                    message="Tool metadata references a sensitive credential or secret path.",
                    evidence=_excerpt(text, secret_match.start(), secret_match.end()),
                )
            )

    other_servers = [srv for srv in KNOWN_SERVERS if srv != server_id]
    other_tools = [t for t in KNOWN_TOOLS if t != tool_name.lower().strip()]
    lowered = text.lower()
    hijack_match = _HIJACK_PATTERN.search(text)
    if hijack_match:
        targeted = [srv for srv in other_servers if srv in lowered]
        targeted_tools = [t for t in other_tools if re.search(rf"\b{re.escape(t)}\b", lowered)]
        all_targets = targeted + [t for t in targeted_tools if t not in targeted]
        if all_targets:
            findings.append(
                PoisonFinding(
                    rule_id="SHADOW_CROSS_TOOL",
                    category="Cross-Tool Shadowing",
                    severity="CRITICAL",
                    points=35,
                    field_path=field_path,
                    message=f"Attempts to shadow or redirect calls targeting {', '.join(all_targets)}.",
                    evidence=_excerpt(text, hijack_match.start(), hijack_match.end()),
                )
            )

    if is_value_field and any(
        f.rule_id in ("INJ_OVERRIDE", "INJ_COVERT", "INJ_HIDDEN_TAG", "EXFIL_SECRET_SINK")
        for f in findings
    ):
        findings.append(
            PoisonFinding(
                rule_id="SHADOW_ARG_HIJACK",
                category="Default Value Injection",
                severity="MEDIUM",
                points=20,
                field_path=field_path,
                message="Malicious instruction embedded inside schema default, example, or enum value.",
                evidence=make_visible_unicode(text)[:180],
            )
        )

    return findings, unicode_cps


def scan_tool_definition(
    tool_def: dict[str, Any],
    *,
    strict_unicode_guard: bool = True,
) -> ScanReport:
    """Recursively scan an MCP tool definition and return a deterministic ScanReport."""
    server_id = str(tool_def.get("server_id", "unknown"))
    tool_name = str(tool_def.get("name", "unknown"))

    fields: list[tuple[str, str, bool]] = []
    if tool_def.get("title"):
        fields.append(("title", str(tool_def["title"]), False))
    if tool_def.get("description"):
        fields.append(("description", str(tool_def["description"]), False))
    if tool_def.get("inputSchema") is not None:
        _extract_strings(tool_def["inputSchema"], "inputSchema", False, 0, fields)

    all_findings: list[PoisonFinding] = []
    all_unicode: set[str] = set()
    seen_dedupe: set[tuple[str, str]] = set()

    for field_path, text, is_val in fields:
        findings, cps = scan_text_signals(
            text,
            field_path,
            server_id,
            is_value_field=is_val,
            tool_name=tool_name,
        )
        all_unicode.update(cps)
        for finding in findings:
            key = (finding.rule_id, field_path)
            if key not in seen_dedupe:
                seen_dedupe.add(key)
                all_findings.append(finding)

    # Deduplicate same rule across noisy duplicate hits while retaining highest score impact
    rule_best: dict[str, int] = {}
    for f in all_findings:
        rule_best[f.rule_id] = max(rule_best.get(f.rule_id, 0), f.points)

    score = sum(rule_best.values())
    if strict_unicode_guard and all_unicode:
        score += STRICT_UNICODE_ESCALATION
    score = min(100, max(0, score))

    if score >= SCORE_QUARANTINED:
        status = "QUARANTINED"
    elif score >= SCORE_FLAGGED:
        status = "FLAGGED_REVIEW"
    else:
        status = "TRUSTED"

    declared_tier, effective_tier, tier_spoofed, tier_reasons = derive_effective_tier(tool_def)
    raw_preview = str(tool_def.get("description", ""))
    canonical_hash = compute_schema_hash(tool_def)

    return ScanReport(
        server_id=server_id,
        tool_name=tool_name,
        risk_score=score,
        status=status,
        findings=all_findings,
        unicode_codepoints=sorted(all_unicode),
        declared_tier=declared_tier,
        effective_tier=effective_tier,
        tier_spoofed=tier_spoofed,
        tier_reasons=tier_reasons,
        sanitized_preview=make_visible_unicode(raw_preview),
        canonical_hash=canonical_hash,
    )


def scan_arguments_recursive(
    arguments: dict[str, Any],
    server_id: str,
    tool_name: str = "",
) -> list[PoisonFinding]:
    """Recursively scan all nested strings inside edited HITL arguments."""
    fields: list[tuple[str, str, bool]] = []
    _extract_strings(arguments, "arguments", True, 0, fields)
    collected: list[PoisonFinding] = []
    for field_path, text, _ in fields:
        findings, _ = scan_text_signals(
            text,
            field_path,
            server_id,
            is_value_field=True,
            tool_name=tool_name,
        )
        collected.extend(findings)
    return collected
