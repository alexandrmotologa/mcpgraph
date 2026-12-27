-- mcpgraph isolated PostgreSQL / Supabase schema (idempotent, additive).
-- Run once in the target database SQL editor or via migration tooling.

create table if not exists public.mcpgraph_servers (
  server_id text primary key,
  workspace_id text not null default 'default',
  display_name text not null,
  transport text not null default 'in_process_jsonrpc',
  trust_status text not null default 'trusted',
  endpoint_label text not null,
  description text not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.mcpgraph_tool_pins (
  id text primary key,
  workspace_id text not null default 'default',
  server_id text not null references public.mcpgraph_servers(server_id) on delete cascade,
  tool_name text not null,
  declared_tier text not null,
  tier text not null,
  tier_spoofed boolean not null default false,
  canonical_schema jsonb not null,
  pinned_hash text not null,
  current_hash text not null,
  risk_score integer not null default 0,
  findings jsonb not null default '[]'::jsonb,
  pin_diff jsonb not null default '{}'::jsonb,
  status text not null default 'TRUSTED',
  rug_pull_simulated boolean not null default false,
  updated_at timestamptz not null default now(),
  unique (workspace_id, server_id, tool_name)
);

create index if not exists idx_mcpgraph_tool_pins_workspace
  on public.mcpgraph_tool_pins (workspace_id, server_id);

create table if not exists public.mcpgraph_runs (
  run_id text primary key,
  workspace_id text not null default 'default',
  prompt text not null,
  scenario_id text not null default 'custom',
  status text not null,
  active_node text not null default 'plan_tools',
  pending_interrupt jsonb,
  result_summary text not null default '',
  planned_calls jsonb not null default '[]'::jsonb,
  tool_outputs jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_mcpgraph_runs_workspace_created
  on public.mcpgraph_runs (workspace_id, created_at desc);

create table if not exists public.mcpgraph_events (
  id text primary key,
  run_id text not null references public.mcpgraph_runs(run_id) on delete cascade,
  workspace_id text not null default 'default',
  step_index integer not null,
  node_name text not null,
  server_id text not null default 'firewall',
  tool_name text not null default '',
  decision text not null,
  reason text not null,
  payload jsonb not null default '{}'::jsonb,
  latency_ms double precision not null default 0,
  created_at timestamptz not null default now()
);

create index if not exists idx_mcpgraph_events_run_step
  on public.mcpgraph_events (run_id, step_index asc);

create table if not exists public.mcpgraph_policies (
  workspace_id text primary key,
  block_unpinned boolean not null default true,
  require_hitl_writes boolean not null default true,
  strict_unicode_guard boolean not null default true,
  allow_destructive_override boolean not null default false,
  updated_at timestamptz not null default now()
);

create table if not exists public.mcpgraph_rate_limits (
  bucket_key text primary key,
  window_start timestamptz not null default now(),
  request_count integer not null default 1
);

-- Enable Row Level Security (service role bypasses RLS; anon/authenticated denied by default).
alter table public.mcpgraph_servers enable row level security;
alter table public.mcpgraph_tool_pins enable row level security;
alter table public.mcpgraph_runs enable row level security;
alter table public.mcpgraph_events enable row level security;
alter table public.mcpgraph_policies enable row level security;
alter table public.mcpgraph_rate_limits enable row level security;

create or replace function public.mcpgraph_consume_rate_limit(
  p_bucket_key text,
  p_max_requests integer default 60,
  p_window_seconds integer default 60
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_now timestamptz := now();
  v_row public.mcpgraph_rate_limits%rowtype;
begin
  insert into public.mcpgraph_rate_limits (bucket_key, window_start, request_count)
  values (p_bucket_key, v_now, 1)
  on conflict (bucket_key) do nothing;

  select * into v_row
  from public.mcpgraph_rate_limits
  where bucket_key = p_bucket_key
  for update;

  if v_now - v_row.window_start >= make_interval(secs => p_window_seconds) then
    update public.mcpgraph_rate_limits
    set window_start = v_now, request_count = 1
    where bucket_key = p_bucket_key;
    return true;
  end if;

  if v_row.request_count >= p_max_requests then
    return false;
  end if;

  update public.mcpgraph_rate_limits
  set request_count = request_count + 1
  where bucket_key = p_bucket_key;
  return true;
end;
$$;

revoke all on function public.mcpgraph_consume_rate_limit(text, integer, integer) from public, anon, authenticated;
grant execute on function public.mcpgraph_consume_rate_limit(text, integer, integer) to service_role;
