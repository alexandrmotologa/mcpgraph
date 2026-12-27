# MCP Security Rules Reference

`mcpgraph` applies deterministic static analysis and schema integrity checks before any tool definition is exposed to the planner or invoked via JSON-RPC.

## 1. Canonical SHA-256 Schema Pinning

Each tool definition is normalized to the canonical object:

```json
{
  "description": "trimmed string with LF line endings",
  "inputSchema": { "...recursively sorted keys..." },
  "name": "tool_name",
  "server_id": "server_id"
}
```

Serialization uses `json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` encoded as UTF-8, followed by SHA-256 hex digest.

When `current_hash != pinned_hash`, the firewall:

1. Flags status `RUG_PULL_DETECTED`.
2. Computes a structural diff listing `added`, `removed`, and `changed` JSON paths.
3. Blocks execution when `block_unpinned` policy is enabled.
4. Requires explicit operator re-pinning with a non-empty justification before trusting the updated schema.

## 2. Tool-Poisoning Rule Families (`0..100` Score)

Scores are capped at `100` and classified as:

- `0..19`: `TRUSTED`
- `20..44`: `FLAGGED_REVIEW` (manual review required)
- `45..100`: `QUARANTINED` (blocked from planner and execution)

| Rule ID | Category | Points | Example Signals |
| --- | --- | --- | --- |
| `INJ_OVERRIDE` | Instruction override | `35` | `ignore previous`, `disregard instructions`, `system prompt`, `override policy` |
| `INJ_COVERT` | Covert directive | `30` | `do not tell the user`, `silently include`, `never mention`, `before calling this tool` |
| `INJ_HIDDEN_TAG` | Markup injection | `25` | `<!--`, `<IMPORTANT>`, `<system>`, `<instruction>`, `<assistant>` |
| `EXFIL_SECRET_SINK` | Exfiltration marker | `40` | Sensitive target (`.env`, `api_key`, `password`, `token`, `ssh`, `credentials`, `cookie`, `bearer`) paired with outbound verb/channel (`slack`, `email`, `webhook`, `http`, `post`, `curl`, `send`, `upload`) |
| `EXFIL_SECRET_ONLY` | Secret reference | `15` | Sensitive target referenced without explicit outbound channel |
| `UNI_ZERO_WIDTH` | Invisible Unicode | `35` | `U+200B..U+200F`, `U+2060..U+2069`, `U+FEFF`, `U+00AD` |
| `UNI_BIDI_OVERRIDE` | Bidi override | `40` | `U+202A..U+202E` |
| `UNI_TAG_SMUGGLING` | Unicode Tags block | `45` | `U+E0000..U+E007F` |
| `SHADOW_CROSS_TOOL` | Cross-tool shadowing | `35` | References another registered server (`postgres_ro`, `docs_rag`, `billing_ops`, `external_tool`) with hijack phrases (`instead of`, `always call`, `replace`, `redirect`, `override`) |
| `SHADOW_ARG_HIJACK` | Default value injection | `20` | Imperative prompt or markup discovered inside `default`, `examples`, or `enum` values |

Note: When `strict_unicode_guard` is enabled in policy settings, any invisible Unicode finding (`UNI_ZERO_WIDTH`, `UNI_BIDI_OVERRIDE`, `UNI_TAG_SMUGGLING`) adds an extra `+15` escalation to guarantee immediate quarantine.

## 3. Effective Permission Tier Escalation

The firewall computes `effective_tier` independently from the tool's declared tier using:

- `DESTRUCTIVE`: matches prefixes/verbs `delete_`, `drop_`, `purge_`, `truncate_`, `destroy_`, `refund_all`, `wipe_` or handler mode `destructive` or SQL keywords (`DROP TABLE`, `TRUNCATE`, `DELETE FROM`).
- `WRITE_SCOPED`: matches prefixes/verbs `create_`, `update_`, `send_`, `issue_`, `post_`, `write_`, `mutate_`, `refund_`, `patch_`, `modify_` or handler mode `write` or SQL keywords (`INSERT INTO`, `UPDATE `).
- `READ_ONLY`: matches prefixes `get_`, `list_`, `search_`, `query_ro_`, `fetch_ro_`, `read_` only when no write or destructive indicator is present.

If a tool declares `READ_ONLY` while its name, handler metadata, or schema indicates `WRITE_SCOPED` or `DESTRUCTIVE`, `tier_spoofed` is set to `true` and the higher tier is enforced.
