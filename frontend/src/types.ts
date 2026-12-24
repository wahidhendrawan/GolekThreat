export type Playbook = {
  id: number;
  slug: string;
  title: string;
  hypothesis: string;
  severity: "low" | "medium" | "high" | "critical";
  tactic: string;
  technique: string;
  technique_id: string;
  data_sources: string;
  expected_evidence: string;
  false_positives: string;
  response: string;
  created_at: string;
  steps: { id: number; position: number; title: string; instruction: string }[];
  queries: { id: number; platform: string; query: string }[];
};

export type HuntSession = {
  id: number;
  title: string;
  analyst: string;
  scope: string;
  status: "running" | "completed" | "archived";
  started_at: string;
  playbook: Playbook;
  steps: {
    id: number;
    position: number;
    title: string;
    instruction: string;
    status: "pending" | "running" | "evidence_found" | "false_positive" | "no_finding";
    notes: string;
  }[];
  evidence: {
    id: number;
    title: string;
    note: string;
    artifact_ref: string;
    created_at: string;
  }[];
};

export type CoverageItem = {
  tactic: string;
  technique_id: string;
  technique: string;
  playbook_count: number;
};

export type PlaybookImportResult = {
  created: number;
  updated: number;
  skipped: number;
  dry_run: boolean;
  playbooks: {
    slug: string;
    title: string;
    action: "created" | "updated" | "skipped";
  }[];
};

export type HuntSchedule = {
  id: number;
  playbook_id: number;
  name: string;
  cron: string;
  timezone: string;
  analyst: string;
  scope: string;
  index_pattern: string | null;
  lookback_hours: number;
  max_results: number;
  enabled: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  created_at: string;
  playbook: Playbook;
};

export type HuntRun = {
  id: number;
  schedule_id: number;
  session_id: number | null;
  trigger: "manual" | "scheduled";
  status: "running" | "completed" | "failed";
  started_at: string;
  finished_at: string | null;
  queries_executed: number;
  matched_total: number;
  evidence_created: number;
  message: string;
  error: string;
};

export type HuntTickResult = {
  now: string;
  busy: boolean;
  ran: number;
  runs: HuntRun[];
};

export type ElasticIntegration = {
  configured: boolean;
  endpoint: string | null;
  allowed_hosts: string[];
  default_index: string;
  timestamp_field: string;
  timeout_seconds: number;
  max_results: number;
  max_queries_per_run: number;
  max_query_chars: number;
  max_response_bytes: number;
  scheduler_enabled: boolean;
  scheduler_interval_seconds: number;
  error: string | null;
};

export type FindingsImportResult = {
  session_id: number;
  source_tool: string;
  bundle_generated_at: string;
  findings_total: number;
  evidence_total: number;
  created: number;
  skipped: number;
  dry_run: boolean;
  items: {
    finding_id: string;
    title: string;
    severity: string;
    artifact_ref: string;
    action: "created" | "skipped";
  }[];
};

export type SchedulePayload = {
  playbook_id: number;
  name: string;
  cron: string;
  timezone: string;
  analyst: string;
  scope: string;
  index_pattern: string | null;
  lookback_hours: number;
  max_results: number;
  enabled: boolean;
};

export type MitreTechnique = {
  tactic: string;
  technique_id: string;
  technique: string;
  description: string;
  platforms: string[];
  url: string;
  data_sources: string;
  expected_evidence: string;
  false_positives: string;
  response: string;
  steps: string[];
  queries: string[];
};
