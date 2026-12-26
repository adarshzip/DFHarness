export interface CaseInfo {
  id: string;
  name: string;
  case_dir_name?: string;
  created_at_utc: string;
  status: string;
  is_practice?: boolean;
}

export type SectorRange = { start_sector: number; length_sectors: number };

export interface Evidence {
  segments?: { name: string; mounted: string; size: number; mtime_ns: string }[];
  volume_scan?: {
    image_sectors?: number | null;
    sector_size?: number;
    gap_ranges?: SectorRange[] | null;
    gap_windows?: SectorRange[];
    partition_table_audit_id?: number;
    mode?: "quick" | "deep";
    anomalies?: string[];
    sectors_read?: number | null;
    gap_sectors?: number | null;
    read_limit_reached?: boolean;
    audit_id: number;
    gap_count: number;
    edge_sectors: number;
    skipped_gaps: number;
    failed_reads: number;
    probe_limit_reached: boolean;
  };
  evidence_id: string;
  label: string;
  notes: string;
  acquired_at: string;
  host_path: string;
  format: string;
  verification: { id: number; timestamp_utc: string; exit_code: number } | null;
  intake_errors: { id: number; tool_name: string; exit_code: number }[];
  diagnostic: string;
  image_path: string;
  media_status: "available" | "unavailable" | "changed" | "verify";
  image_sha256: string;
  image_size_bytes: number;
  created_at_utc: string;
  status: string;
}

export interface Partition {
  evidence_id: string;
  profile: string;
  diagnostic: string;
  id: number;
  case_id: string;
  slot: string;
  start_sector: number;
  byte_offset: number;
  length_sectors: number;
  fs_type: string;
  description: string;
}

export interface CaseSummary {
  active_intake?: { job_id: string; started_at: string };
  case: CaseInfo;
  evidence: Evidence[];
  partitions: Partition[];
  coverage: {
    sources: { table: string; rows: number | null; last_query: number | null }[];
    intake_errors: number[];
    partitions: {
      evidence_id: string;
      partition_id: number;
      profile: string;
      unconfirmed_indexes?: { audit_id: number; started: string }[];
      unfinished_reads?: { target: string; started: string }[];
      unrecorded_triage_inputs?: string[];
      application_issues: Record<string, { count: number; audit_id: number }>;
      imports: {
        table: string;
        rows: number | null;
        audit_id: number;
        parser_audit_id?: number;
        parser_exit?: number;
        omitted?: number;
        rejected?: number;
        missing_fields?: string[];
        status: "indexed" | "empty" | "partial" | "no_output" | "parser_failed" | "import_failed" | "unknown";
      }[];
    }[];
  };
  artifact_tables: Record<string, number>;
  extracted_files_count: number;
  audit_log_count: number;
  signature_revision?: number;
  findings_count: number;
}

export interface AuditEntry {
  evidence_id: string | null;
  id: number;
  case_id: string;
  timestamp_utc: string;
  initiator: string;
  tool_name: string;
  command_line: string;
  args_json: string;
  exit_code: number;
  output_sha256: string;
  output_path: string | null;
  duration_ms: number;
}

export interface ExtractedFile {
  evidence_id: string;
  id: number;
  case_id: string;
  partition_id: number;
  inode: string;
  original_path: string;
  local_path: string;
  rel_extracted_path: string | null;
  sha256: string;
  size_bytes: number;
  file_type: string;
  audit_id: number;
}

export type InspectMode = "text" | "hex" | "strings";

export interface InspectResult {
  audit_id: number;
  extracted_file_id: number;
  original_path: string;
  sha256: string;
  total_size_bytes: number;
  offset: number;
  bytes_read: number;
  mode: InspectMode;
  content: string;
}

export type FindingStatus = "unverified" | "verified" | "rejected";

export interface ReviewReplay {
  original_id: number;
  replay_id: number;
  matches: boolean;
}

export interface Finding {
  sources?: string[];
  id: number;
  case_id: string;
  title: string;
  observation: string;
  assessment: string;
  status: FindingStatus;
  artifact_ref: Record<string, unknown>;
  audit_ids: number[];
  reviews: { timestamp_utc: string; status: string; note: string; replays?: ReviewReplay[] }[];
  created_by: string;
  updated_at_utc: string;
}

export interface QueryResult {
  audit_id: number;
  columns: string[];
  rows: unknown[][];
  row_count: number;
  truncated: boolean;
}

export interface FlsEntry {
  entry_type: string;
  deleted: boolean;
  inode: string;
  name: string;
}

export interface ListDirResult {
  audit_id: number;
  exit_code: number;
  entries: FlsEntry[];
}

export interface IstatResult {
  audit_id: number;
  exit_code: number;
  output_sha256: string;
  stdout: string;
  stderr: string;
}

export interface ToolTraceEntry {
  id: string;
  step?: number;
  name: string;
  arguments: Record<string, unknown>;
  audit_id?: number | null;
  duration_ms?: number;
  step_reasoning?: string;
  step_rationale?: string;
  result: Record<string, unknown>;
}

export interface ChatMessage {
  id: number;
  case_id: string;
  role: "user" | "assistant";
  content: string;
  tool_calls: ToolTraceEntry[];
  timestamp_utc: string;
}

export type StreamEvent =
  | { type: "request_ready" }
  | { type: "waiting"; seconds: number; reason: string }
  | { type: "paused"; detail: string; run_id: string }
  | { type: "run_started"; run_id: string; trace: ToolTraceEntry[] }
  | { type: "step_start"; step: number; max_steps: number }
  | { type: "usage"; step: number; context?: { request_bytes: number; original_bytes: number; history_omitted: number; results_omitted: number }; cumulative: { tokens: number; requests: number } }
  | { type: "reasoning"; step: number; content: string }
  | { type: "rationale"; step: number; content: string }
  | { type: "steering_applied"; step: number; content: string }
  | {
      type: "tool_call";
      step?: number;
      id: string;
      name: string;
      arguments: Record<string, unknown>;
    }
  | {
      type: "tool_result";
      step?: number;
      id: string;
      name: string;
      audit_id?: number | null;
      duration_ms?: number;
      result: Record<string, unknown>;
    }
  | { type: "stopped"; steps: number }
  | { type: "assistant_message"; content: string; message_id: number }
  | { type: "done"; steps: number }
  | { type: "error"; detail: string };

export type ProviderName = "openai" | "anthropic" | "gemini" | "openai_compatible";

export type ThinkingLevel = "default" | "off" | "minimal" | "low" | "medium" | "high" | "xhigh";

export const THINKING_LEVEL_OPTIONS: ReadonlyArray<{
  value: ThinkingLevel;
  label: string;
  shortLabel: string;
}> = [
  { value: "default", label: "Default (provider default)", shortLabel: "Default" },
  { value: "off", label: "Off", shortLabel: "Off" },
  { value: "minimal", label: "Minimal", shortLabel: "Minimal" },
  { value: "low", label: "Low", shortLabel: "Low" },
  { value: "medium", label: "Medium", shortLabel: "Medium" },
  { value: "high", label: "High", shortLabel: "High" },
  { value: "xhigh", label: "Extra High", shortLabel: "Extra High" },
];

export interface ModelConfig {
  provider: ProviderName;
  model: string;
  apiKey: string;
  baseUrl: string;
  limits?: typeof defaultLimits;
  maxSteps?: number;
  thinkingLevel?: ThinkingLevel;
}

export interface ProviderStatus {
  providers: {
    openai: boolean;
    anthropic: boolean;
    gemini: boolean;
  };
  default_provider: ProviderName;
  default_model: string;
}

export interface PathInspectResult {
  resolved_path: string;
  suggested_case_name: string;
  segments: string[];
  remapped?: boolean;
  segment_count: number;
  total_size_bytes: number;
}

export interface PickImageResult extends Partial<PathInspectResult> {
  cancelled: boolean;
}

export interface IntakeJob {
  stopping?: boolean;
  job_id: string;
  case_name: string;
  image_path: string;
  status: "running" | "completed" | "failed";
  logs: string[];
  result: Record<string, unknown> | null;
  error: string | null;
}

export const defaultLimits = {
  rpm: 0,
  tpm: 0,
  daily: 0,
  utilization: 80,
  requests: 0,
  tokens: 0,
  request_bytes: 128000,
  retries: 5,
  wait_seconds: 300,
};
export function initialLimits(provider: ProviderName) {
  return { ...defaultLimits, rpm: provider === "gemini" ? 10 : 0 };
}
export interface Checkpoint {
  id: string;
  active: boolean;
  provider: string;
  model: string;
  thinking_level: string;
  step: number;
  max_steps: number;
  message: string;
  reason: string;
  inflight: string | null;
  pending: string[];
  completed: number;
  input: number;
  output: number;
  requests: number;
}
export interface Citation {
  hash_matches: boolean | null;
  entry: AuditEntry;
  file_id: number | null;
  result: unknown;
  replayable: boolean;
}
