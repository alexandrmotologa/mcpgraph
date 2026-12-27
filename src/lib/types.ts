export type PermissionTier = "READ_ONLY" | "WRITE_SCOPED" | "DESTRUCTIVE";
export type PinStatus = "TRUSTED" | "FLAGGED_REVIEW" | "QUARANTINED" | "RUG_PULL_DETECTED";
export type RunStatus =
  | "running"
  | "awaiting_approval"
  | "completed"
  | "blocked"
  | "rejected"
  | "failed";

export interface PoisonFinding {
  rule_id: string;
  category: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  points: number;
  field_path: string;
  message: string;
  evidence: string;
  codepoints: string[];
}

export interface ScanReport {
  server_id: string;
  tool_name: string;
  risk_score: number;
  status: "TRUSTED" | "FLAGGED_REVIEW" | "QUARANTINED";
  findings: PoisonFinding[];
  unicode_codepoints: string[];
  declared_tier: PermissionTier;
  effective_tier: PermissionTier;
  tier_spoofed: boolean;
  tier_reasons: string[];
  sanitized_preview: string;
  canonical_hash: string;
}

export interface PinDiff {
  added: string[];
  removed: string[];
  changed: Array<{ path: string; before: unknown; after: unknown }>;
  changed_count: number;
}

export interface ToolPin {
  id: string;
  workspace_id: string;
  server_id: string;
  tool_name: string;
  declared_tier: PermissionTier;
  tier: PermissionTier;
  tier_spoofed: boolean;
  canonical_schema: Record<string, unknown>;
  pinned_hash: string;
  current_hash: string;
  risk_score: number;
  findings: PoisonFinding[];
  unicode_codepoints?: string[];
  pin_diff: PinDiff;
  status: PinStatus;
  rug_pull_simulated: boolean;
  updated_at: string;
}

export interface McpServerInfo {
  server_id: string;
  display_name: string;
  transport: string;
  trust_status: string;
  endpoint_label: string;
  description: string;
  tool_count: number;
  quarantined_count: number;
  rug_pull_count: number;
  tools: Array<{
    tool_name: string;
    tier: PermissionTier;
    tier_spoofed: boolean;
    status: PinStatus;
    risk_score: number;
  }>;
}

export interface PolicyConfig {
  workspace_id: string;
  block_unpinned: boolean;
  require_hitl_writes: boolean;
  strict_unicode_guard: boolean;
  allow_destructive_override: boolean;
  updated_at: string;
}

export interface Scenario {
  id: string;
  title: string;
  badge: string;
  summary: string;
  prompt: string;
}

export interface AuditEvent {
  id: string;
  run_id: string;
  step_index: number;
  node_name: string;
  server_id: string;
  tool_name: string;
  decision: string;
  reason: string;
  payload: Record<string, unknown>;
  latency_ms: number;
  created_at: string;
}

export interface PendingInterrupt {
  run_id: string;
  call_index: number;
  server_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  effective_tier: PermissionTier;
  declared_tier: PermissionTier;
  tier_spoofed: boolean;
  risk_score: number;
  requires_dual_confirm: boolean;
  predicted_side_effect: string;
}

export interface ToolOutput {
  server_id: string;
  tool_name: string;
  status: string;
  result?: Record<string, unknown>;
  risk_score?: number;
  pinned_hash?: string;
  current_hash?: string;
}

export interface RunRecord {
  run_id: string;
  workspace_id: string;
  prompt: string;
  scenario_id: string;
  status: RunStatus;
  active_node: string;
  pending_interrupt: PendingInterrupt | null;
  result_summary: string;
  planned_calls: Array<{
    server_id: string;
    tool_name: string;
    arguments: Record<string, unknown>;
  }>;
  tool_outputs: ToolOutput[];
  created_at: string;
  updated_at: string;
  events?: AuditEvent[];
}

export interface UrlCheckResult {
  url: string;
  hostname: string;
  allowed: boolean;
  resolved_ips: string[];
  reasons: string[];
  max_body_bytes: number;
  timeout_sec: number;
  redirects_allowed: boolean;
  probed?: boolean;
  http_status?: number;
  bytes_read?: number;
  truncated?: boolean;
  error?: string;
}

export interface HealthInfo {
  status: string;
  version: string;
  storage_backend: string;
  servers: number;
  llm_mode: string;
}
