import type {
  AuditEvent,
  HealthInfo,
  McpServerInfo,
  PolicyConfig,
  RunRecord,
  ScanReport,
  Scenario,
  ToolPin,
  UrlCheckResult,
} from "./types";

async function apiJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const err = (await res.json()) as { detail?: string };
      if (err.detail) message = err.detail;
    } catch {
      // ignore json parse failure
    }
    throw new Error(message);
  }
  return (await res.json()) as T;
}

export const mcpApi = {
  health: () => apiJson<HealthInfo>("/api/health"),
  scenarios: () => apiJson<{ scenarios: Scenario[] }>("/api/scenarios"),
  servers: () => apiJson<{ servers: McpServerInfo[] }>("/api/servers"),
  registry: () => apiJson<{ pins: ToolPin[]; policy: PolicyConfig }>("/api/registry"),
  toggleRugPull: (server_id: string, tool_name: string, enabled: boolean) =>
    apiJson<{ pin: ToolPin }>("/api/registry/rug-pull", {
      method: "POST",
      body: JSON.stringify({ server_id, tool_name, enabled }),
    }),
  repin: (server_id: string, tool_name: string, justification: string) =>
    apiJson<{ pin: ToolPin }>("/api/registry/repin", {
      method: "POST",
      body: JSON.stringify({ server_id, tool_name, justification }),
    }),
  scanTool: (payload: {
    server_id: string;
    name: string;
    title: string;
    description: string;
    declared_tier: string;
    handler_mode: string;
    inputSchema: Record<string, unknown>;
  }) =>
    apiJson<{ report: ScanReport }>("/api/scanner/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  checkUrl: (url: string, probe: boolean) =>
    apiJson<UrlCheckResult>("/api/ssrf/check", {
      method: "POST",
      body: JSON.stringify({ url, probe }),
    }),
  policies: () => apiJson<{ policy: PolicyConfig }>("/api/policies"),
  updatePolicies: (patch: Partial<PolicyConfig>) =>
    apiJson<{ policy: PolicyConfig }>("/api/policies", {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  runs: (limit = 20) => apiJson<{ runs: RunRecord[] }>(`/api/runs?limit=${limit}`),
  getRun: (runId: string) => apiJson<{ run: RunRecord }>(`/api/runs/${encodeURIComponent(runId)}`),
  createRun: (scenario_id: string, prompt: string) =>
    apiJson<{ run: RunRecord }>("/api/runs", {
      method: "POST",
      body: JSON.stringify({ scenario_id, prompt }),
    }),
  resumeRun: (
    runId: string,
    payload: {
      decision: "approve" | "reject";
      edited_arguments?: Record<string, unknown> | null;
      reviewer_note?: string;
      confirm_destructive?: boolean;
    },
  ) =>
    apiJson<{ run: RunRecord }>(`/api/runs/${encodeURIComponent(runId)}/resume`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  audit: (filters: { decision?: string; server_id?: string; search?: string } = {}) => {
    const qs = new URLSearchParams();
    if (filters.decision) qs.set("decision", filters.decision);
    if (filters.server_id) qs.set("server_id", filters.server_id);
    if (filters.search) qs.set("search", filters.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiJson<{ events: AuditEvent[]; total: number }>(`/api/audit${suffix}`);
  },
};

export function streamRunEvents(
  runId: string,
  handlers: {
    onStep: (event: AuditEvent) => void;
    onInterrupt: (payload: Record<string, unknown>) => void;
    onDone: (summary: { run_id: string; status: string; active_node: string; result_summary: string }) => void;
    onError: () => void;
  },
): () => void {
  const source = new EventSource(`/api/runs/${encodeURIComponent(runId)}/stream`);
  source.addEventListener("step", (e) => {
    try {
      handlers.onStep(JSON.parse((e as MessageEvent).data) as AuditEvent);
    } catch {
      // ignore malformed frame
    }
  });
  source.addEventListener("interrupt", (e) => {
    try {
      handlers.onInterrupt(JSON.parse((e as MessageEvent).data) as Record<string, unknown>);
    } catch {
      // ignore malformed frame
    }
  });
  source.addEventListener("done", (e) => {
    try {
      handlers.onDone(
        JSON.parse((e as MessageEvent).data) as {
          run_id: string;
          status: string;
          active_node: string;
          result_summary: string;
        },
      );
    } finally {
      source.close();
    }
  });
  source.onerror = () => {
    source.close();
    handlers.onError();
  };
  return () => source.close();
}
