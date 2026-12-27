"""Canonical JSON Schema SHA-256 pinning and structural rug-pull diffing."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from mcpgraph.models import PinDiff


def _normalize_text(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n").strip()


def _normalize_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _normalize_value(value[k]) for k in sorted(value.keys())}
    if isinstance(value, list):
        return [_normalize_value(item) for item in value]
    if isinstance(value, str):
        return _normalize_text(value)
    return value


def canonicalize_tool_def(tool_def: dict[str, Any]) -> dict[str, Any]:
    """Produce deterministic canonical tool object used for SHA-256 pinning."""
    canonical: dict[str, Any] = {
        "server_id": _normalize_text(str(tool_def.get("server_id", ""))),
        "name": _normalize_text(str(tool_def.get("name", ""))),
        "description": _normalize_text(str(tool_def.get("description", ""))),
        "inputSchema": _normalize_value(
            tool_def.get("inputSchema") or {"type": "object", "properties": {}}
        ),
    }
    if tool_def.get("title"):
        canonical["title"] = _normalize_text(str(tool_def["title"]))
    return canonical


def compute_schema_hash(tool_def: dict[str, Any]) -> str:
    """Return hex SHA-256 digest of the canonical tool definition."""
    canonical = canonicalize_tool_def(tool_def)
    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _diff_objects(
    base: Any,
    current: Any,
    path: str,
    added: list[str],
    removed: list[str],
    changed: list[dict[str, Any]],
) -> None:
    if type(base) is not type(current):
        changed.append({"path": path or "$", "before": base, "after": current})
        return

    if isinstance(base, dict):
        base_keys = set(base.keys())
        curr_keys = set(current.keys())
        for key in sorted(curr_keys - base_keys):
            p = f"{path}.{key}" if path else key
            added.append(p)
        for key in sorted(base_keys - curr_keys):
            p = f"{path}.{key}" if path else key
            removed.append(p)
        for key in sorted(base_keys & curr_keys):
            p = f"{path}.{key}" if path else key
            _diff_objects(base[key], current[key], p, added, removed, changed)
        return

    if isinstance(base, list):
        if base != current:
            changed.append({"path": path or "$", "before": base, "after": current})
        return

    if base != current:
        changed.append({"path": path or "$", "before": base, "after": current})


def compute_pin_diff(pinned_canonical: dict[str, Any], current_canonical: dict[str, Any]) -> PinDiff:
    """Compute field-level structural diff between pinned and live tool definitions."""
    added: list[str] = []
    removed: list[str] = []
    changed: list[dict[str, Any]] = []
    _diff_objects(pinned_canonical, current_canonical, "", added, removed, changed)
    return PinDiff(
        added=added,
        removed=removed,
        changed=changed,
        changed_count=len(added) + len(removed) + len(changed),
    )
