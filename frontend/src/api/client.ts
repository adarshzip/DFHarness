import { initialLimits } from "./types";
import type {
  AuditEntry,
  CaseInfo,
  CaseSummary,
  ChatMessage,
  ExtractedFile,
  Finding,
  FindingStatus,
  InspectMode,
  InspectResult,
  IntakeJob,
  IstatResult,
  ListDirResult,
  ModelConfig,
  PathInspectResult,
  PickImageResult,
  ProviderStatus,
  QueryResult,
  StreamEvent,
} from "./types";

const API_BASE = "/api";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${API_BASE}${url}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const body = (await resp.json()) as { detail?: string | { msg: string }[] };
      if (body.detail)
        detail =
          typeof body.detail === "string" ? body.detail : body.detail.map((d) => d.msg).join(", ");
    } catch {
      // Ignore parse failures on non-JSON error responses
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

export async function listCases(): Promise<CaseInfo[]> {
  const data = await requestJson<{ cases: CaseInfo[] }>("/cases");
  return data.cases;
}

export async function openPracticeCase(): Promise<{ case_name: string; created: boolean }> {
  return requestJson<{ case_name: string; created: boolean }>("/cases/practice", {
    method: "POST",
  });
}

export async function runIntake(
  imagePath: string,
  caseName?: string,
): Promise<Record<string, unknown>> {
  return requestJson<Record<string, unknown>>("/cases/intake", {
    method: "POST",
    body: JSON.stringify({ image_path: imagePath, case_name: caseName || null }),
  });
}

export async function startIntakeJob(
  imagePath: string,
  caseName: string | undefined,
  metadata: { deep_scan: boolean; add: boolean; label: string; notes: string; acquired_at: string },
): Promise<IntakeJob> {
  return requestJson<IntakeJob>("/cases/intake/start", {
    method: "POST",
    body: JSON.stringify({ ...metadata, image_path: imagePath, case_name: caseName || null }),
  });
}

export async function stopIntakeJob(jobId: string): Promise<IntakeJob> {
  return requestJson<IntakeJob>(`/cases/intake/jobs/${encodeURIComponent(jobId)}/stop`, { method: "POST" });
}

export async function getIntakeJob(jobId: string, signal?: AbortSignal): Promise<IntakeJob> {
  return requestJson<IntakeJob>(`/cases/intake/jobs/${encodeURIComponent(jobId)}`, { signal });
}

export async function getProviderStatus(): Promise<ProviderStatus> {
  return requestJson<ProviderStatus>("/config/providers");
}

export async function fetchProviderModels(
  provider: string,
  apiKey: string,
  baseUrl: string,
): Promise<string[]> {
  const data = await requestJson<{ provider: string; models: string[] }>("/config/models", {
    method: "POST",
    body: JSON.stringify({
      provider,
      api_key: apiKey.trim() || null,
      base_url: baseUrl.trim() || null,
    }),
  });
  return data.models;
}

export async function inspectImagePath(imagePath: string): Promise<PathInspectResult> {
  return requestJson<PathInspectResult>("/system/inspect-path", {
    method: "POST",
    body: JSON.stringify({ image_path: imagePath }),
  });
}

export async function pickImageDialog(): Promise<PickImageResult> {
  return requestJson<PickImageResult>("/system/pick-image", {
    method: "POST",
  });
}

export async function getCaseSummary(caseName: string): Promise<CaseSummary> {
  return requestJson<CaseSummary>(`/cases/${encodeURIComponent(caseName)}/summary`);
}

export async function getAuditLog(
  caseName: string,
  params: URLSearchParams,
  signal: AbortSignal,
): Promise<AuditEntry[]> {
  const data = await requestJson<{ entries: AuditEntry[] }>(
    `/cases/${encodeURIComponent(caseName)}/audit?${params}`,
    { signal },
  );
  return data.entries;
}

export async function listExtractedFiles(caseName: string): Promise<ExtractedFile[]> {
  const data = await requestJson<{ files: ExtractedFile[] }>(
    `/cases/${encodeURIComponent(caseName)}/extracted`,
  );
  return data.files;
}

export async function inspectExtractedFile(
  caseName: string,
  extractedFileId: number,
  mode: InspectMode = "text",
  offset = 0,
  length = 4096,
): Promise<InspectResult> {
  const params = new URLSearchParams({
    mode,
    offset: String(offset),
    length: String(length),
  });
  return requestJson<InspectResult>(
    `/cases/${encodeURIComponent(caseName)}/extracted/${extractedFileId}/inspect?${params.toString()}`,
  );
}

export async function listFindings(caseName: string): Promise<Finding[]> {
  const data = await requestJson<{ findings: Finding[] }>(
    `/cases/${encodeURIComponent(caseName)}/findings`,
  );
  return data.findings;
}

export async function updateFindingStatus(
  caseName: string,
  findingId: number,
  status: FindingStatus,
  note = "",
  replay_ids: number[] = [],
): Promise<Finding> {
  return requestJson<Finding>(`/cases/${encodeURIComponent(caseName)}/findings/${findingId}`, {
    method: "PATCH",
    body: JSON.stringify({ status, note, replay_ids }),
  });
}

export async function queryArtifacts(
  caseName: string,
  sql: string,
  limit = 100,
): Promise<QueryResult> {
  return requestJson<QueryResult>(`/cases/${encodeURIComponent(caseName)}/query`, {
    method: "POST",
    body: JSON.stringify({ sql, limit }),
  });
}

export async function listPartitionDir(
  caseName: string,
  partitionId: number,
  inode?: string,
): Promise<ListDirResult> {
  const query = inode ? `?inode=${encodeURIComponent(inode)}` : "";
  return requestJson<ListDirResult>(
    `/cases/${encodeURIComponent(caseName)}/partitions/${partitionId}/dir${query}`,
  );
}

export async function getInodeMetadata(
  caseName: string,
  partitionId: number,
  inode: string,
): Promise<IstatResult> {
  return requestJson<IstatResult>(
    `/cases/${encodeURIComponent(caseName)}/partitions/${partitionId}/inode/${encodeURIComponent(inode)}`,
  );
}

export async function listMessages(caseName: string): Promise<ChatMessage[]> {
  const data = await requestJson<{ messages: ChatMessage[] }>(
    `/cases/${encodeURIComponent(caseName)}/messages`,
  );
  return data.messages;
}

export async function clearMessages(caseName: string): Promise<{ deleted: number }> {
  return requestJson<{ deleted: number }>(`/cases/${encodeURIComponent(caseName)}/messages`, {
    method: "DELETE",
  });
}

export async function stopAgentRun(
  caseName: string,
  runId: string,
): Promise<{ status: string; run_id: string }> {
  return requestJson<{ status: string; run_id: string }>(
    `/cases/${encodeURIComponent(caseName)}/chat/runs/${encodeURIComponent(runId)}/stop`,
    { method: "POST" },
  );
}

export async function steerAgentRun(
  caseName: string,
  runId: string,
  instruction: string,
): Promise<{ status: string; run_id: string }> {
  return requestJson<{ status: string; run_id: string }>(
    `/cases/${encodeURIComponent(caseName)}/chat/runs/${encodeURIComponent(runId)}/steer`,
    {
      method: "POST",
      body: JSON.stringify({ instruction }),
    },
  );
}

export function getExportUrl(
  caseName: string,
  format: "markdown" | "json" | "reproduce",
  includeUnverified: boolean,
): string {
  return `${API_BASE}/cases/${encodeURIComponent(caseName)}/export/${format}?include_unverified=${String(includeUnverified)}`;
}

export async function streamChat(
  caseName: string,
  message: string,
  modelConfig: ModelConfig,
  onEvent: (event: StreamEvent) => void,
  resumeId?: string,
  signal?: AbortSignal,
): Promise<void> {
  const resp = await fetch(`${API_BASE}/cases/${encodeURIComponent(caseName)}/chat/stream`, {
    method: "POST",
    signal,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      message,
      limits: modelConfig.limits ?? (resumeId ? undefined : initialLimits(modelConfig.provider)),
      resume_id: resumeId,
      provider: modelConfig.provider,
      model: modelConfig.model,
      api_key: modelConfig.apiKey || null,
      base_url: modelConfig.provider === "openai_compatible" ? modelConfig.baseUrl || null : null,
      max_steps: modelConfig.maxSteps ?? 50,
      thinking_level: modelConfig.thinkingLevel ?? "default",
    }),
  });

  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const body = (await resp.json()) as { detail?: string | { msg: string }[] };
      if (body.detail)
        detail =
          typeof body.detail === "string" ? body.detail : body.detail.map((d) => d.msg).join(", ");
    } catch {
      // Ignore parse failures
    }
    throw new Error(detail);
  }

  if (!resp.body) {
    throw new Error("Streaming response body is empty");
  }

  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    const frames = buffer.split("\n\n");
    buffer = frames.pop() ?? "";
    for (const frame of frames) {
      for (const line of frame.split("\n")) {
        if (line.startsWith("data: ")) {
          const payload = JSON.parse(line.slice(6)) as StreamEvent;
          onEvent(payload);
        }
      }
    }
  }
}

export function caseRequest<T>(caseName: string, path: string, method = "GET", data?: unknown) {
  return requestJson<T>(`/cases/${encodeURIComponent(caseName)}/${path}`, {
    method,
    body: data === undefined ? undefined : JSON.stringify(data),
  });
}
