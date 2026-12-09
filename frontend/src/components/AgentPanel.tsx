import { useEffect, useRef, useState, type FormEvent } from "react";
import { Compass, Send, Square, Trash2 } from "lucide-react";
import {
  clearMessages,
  steerAgentRun,
  stopAgentRun,
  streamChat,
} from "../api/client";
import {
  THINKING_LEVEL_OPTIONS,
  type ChatMessage,
  type ModelConfig,
  type StreamEvent,
  type ThinkingLevel,
  type ToolTraceEntry,
} from "../api/types";

interface AgentPanelProps {
  caseName: string;
  messages: ChatMessage[];
  modelConfig: ModelConfig;
  onTurnComplete: () => void;
  onSelectAuditId: (auditId: number) => void;
  onOpenSettings: () => void;
  onUpdateModelConfig: (next: ModelConfig) => void;
}

type LiveTimelineItem =
  | { kind: "reasoning"; key: string; step: number; content: string }
  | { kind: "rationale"; key: string; step: number; content: string }
  | { kind: "steering"; key: string; status: "queued" | "applied"; content: string }
  | { kind: "tool"; key: string; entry: ToolTraceEntry };

const QUICK_PROMPTS = [
  "Summarize the case partitions and indexed artifact tables.",
  "Check Prefetch and LNK entries for recent program execution.",
  "Inspect Registry persistence keys in Run and Services.",
];

function summarizeToolCall(tc: ToolTraceEntry): string {
  const args = tc.arguments || {};
  const res = tc.result || {};
  let argText = "";

  if (tc.name === "query_artifacts" && typeof args.sql === "string") {
    argText = args.sql.replace(/\s+/g, " ").trim();
  } else if (tc.name === "query_extracted_sqlite" && typeof args.sql === "string") {
    argText = `file #${String(args.extracted_file_id)} | ${args.sql.replace(/\s+/g, " ").trim()}`;
  } else if (tc.name === "query_registry_key") {
    argText = `${String(args.hive_rel_path || "")} :: ${String(args.key_path || "")}`;
  } else if (
    (tc.name === "list_directory" || tc.name === "get_inode_metadata" || tc.name === "extract_file") &&
    args.partition_id !== undefined
  ) {
    argText = `p${String(args.partition_id)}${args.inode ? ` inode ${String(args.inode)}` : ""}`;
  } else if (tc.name === "inspect_extracted_file") {
    argText = `file #${String(args.extracted_file_id)} (${String(args.mode || "text")})`;
  } else if (tc.name === "search_extracted_file") {
    argText = `file #${String(args.extracted_file_id)} | "${String(args.pattern || "")}"`;
  } else if (tc.name === "inspect_extracted_image") {
    argText = `image #${String(args.extracted_file_id)}`;
  } else if (tc.name === "summarize_directory_tree") {
    argText = String(args.path_prefix || "");
  } else if (tc.name === "find_app_artifacts") {
    argText = String(args.app_name || "");
  } else if (tc.name === "correlate_time_window") {
    argText = `${String(args.start_utc || "")} .. ${String(args.end_utc || "")}`;
  } else if (tc.name === "find_files_by_category") {
    argText = String(args.category || "");
  } else if (tc.name === "hash_and_identify_directory") {
    argText = `p${String(args.partition_id)} | ${String(args.path_prefix || "")}`;
  } else if (tc.name === "inspect_archive") {
    argText = `archive #${String(args.extracted_file_id)}`;
  } else if (tc.name === "create_finding" && typeof args.title === "string") {
    argText = args.title;
  }

  let outcome = "";
  if (res.status === "running") {
    outcome = "running...";
  } else if (typeof res.error === "string") {
    outcome = `error: ${res.error}`;
  } else if (typeof res.total_files_scanned === "number") {
    const mismatchCount =
      typeof res.extension_mismatch_count === "number" ? res.extension_mismatch_count : 0;
    const dupCount = typeof res.duplicate_group_count === "number" ? res.duplicate_group_count : 0;
    outcome = `${res.total_files_scanned} hashed, ${mismatchCount} mismatch(es), ${dupCount} dup group(s)`;
  } else if (typeof res.inspected_members === "number") {
    const mismatchCount =
      typeof res.extension_mismatch_count === "number" ? res.extension_mismatch_count : 0;
    outcome = `${res.inspected_members}/${String(res.total_members ?? res.inspected_members)} members, ${mismatchCount} mismatch(es)`;
  } else if (typeof res.total_matches === "number") {
    outcome = `${res.total_matches} match(es)`;
  } else if (typeof res.total_folders === "number" && typeof res.total_files === "number") {
    outcome = `${res.total_folders} folder(s), ${res.total_files} file(s)`;
  } else if (typeof res.row_count === "number") {
    outcome = `${res.row_count} row(s)`;
  } else if (Array.isArray(res.entries)) {
    outcome = `${res.entries.length} entries`;
  } else if (Array.isArray(res.rows)) {
    outcome = `${res.rows.length} row(s)`;
  } else if (typeof res.bytes_read === "number") {
    outcome = `${res.bytes_read} B`;
  } else if (Array.isArray(res.artifact_files)) {
    outcome = `${res.artifact_files.length} app file(s)`;
  } else if (Array.isArray(res.usbstor)) {
    outcome = `${res.usbstor.length} USBSTOR record(s)`;
  } else if (Array.isArray(res.browser_downloads)) {
    outcome = `${res.browser_downloads.length} download(s)`;
  }

  return [argText, outcome].filter(Boolean).join(" | ");
}

export function AgentPanel({
  caseName,
  messages,
  modelConfig,
  onTurnComplete,
  onSelectAuditId,
  onOpenSettings,
  onUpdateModelConfig,
}: AgentPanelProps) {
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [stopping, setStopping] = useState(false);
  const [pendingUserText, setPendingUserText] = useState<string | null>(null);
  const [liveItems, setLiveItems] = useState<LiveTimelineItem[]>([]);
  const [stepInfo, setStepInfo] = useState<{ step: number; maxSteps: number; phase: string } | null>(
    null
  );
  const [tokenUsage, setTokenUsage] = useState<{ input: number; output: number }>({
    input: 0,
    output: 0,
  });
  const [error, setError] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setError(null);
    setLiveItems([]);
    setPendingUserText(null);
    setStepInfo(null);
    setActiveRunId(null);
    setStopping(false);
    setTokenUsage({ input: 0, output: 0 });
  }, [caseName]);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, liveItems, pendingUserText, stepInfo]);

  async function sendPrompt(promptText: string) {
    const trimmed = promptText.trim();
    if (!trimmed) return;

    if (streaming) {
      if (!activeRunId) return;
      setInput("");
      try {
        await steerAgentRun(caseName, activeRunId, trimmed);
        setLiveItems((prev) => [
          ...prev,
          {
            kind: "steering",
            key: `steer-q-${Date.now()}-${prev.length}`,
            status: "queued",
            content: trimmed,
          },
        ]);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to queue steering");
      }
      return;
    }

    setInput("");
    setError(null);
    setStreaming(true);
    setActiveRunId(null);
    setStopping(false);
    setPendingUserText(trimmed);
    setLiveItems([]);
    setStepInfo({ step: 1, maxSteps: modelConfig.maxSteps ?? 50, phase: "starting..." });
    setTokenUsage({ input: 0, output: 0 });

    try {
      await streamChat(caseName, trimmed, modelConfig, (event: StreamEvent) => {
        if (event.type === "run_started") {
          setActiveRunId(event.run_id);
        } else if (event.type === "step_start") {
          setStepInfo({
            step: event.step,
            maxSteps: event.max_steps,
            phase: "querying model...",
          });
        } else if (event.type === "usage") {
          setTokenUsage((prev) => ({
            input: prev.input + event.usage.input_tokens,
            output: prev.output + event.usage.output_tokens,
          }));
        } else if (event.type === "reasoning") {
          setLiveItems((prev) => [
            ...prev,
            {
              kind: "reasoning",
              key: `r-${event.step}-${prev.length}`,
              step: event.step,
              content: event.content,
            },
          ]);
        } else if (event.type === "rationale") {
          setLiveItems((prev) => [
            ...prev,
            {
              kind: "rationale",
              key: `rat-${event.step}-${prev.length}`,
              step: event.step,
              content: event.content,
            },
          ]);
        } else if (event.type === "steering_applied") {
          setLiveItems((prev) => [
            ...prev,
            {
              kind: "steering",
              key: `steer-a-${event.step}-${prev.length}`,
              status: "applied",
              content: event.content,
            },
          ]);
        } else if (event.type === "tool_call") {
          setStepInfo((prev) =>
            prev
              ? { ...prev, phase: `running ${event.name}...` }
              : { step: event.step || 1, maxSteps: modelConfig.maxSteps ?? 50, phase: `running ${event.name}...` }
          );
          setLiveItems((prev) => [
            ...prev,
            {
              kind: "tool",
              key: `t-${event.id}`,
              entry: {
                id: event.id,
                step: event.step,
                name: event.name,
                arguments: event.arguments,
                audit_id: null,
                result: { status: "running" },
              },
            },
          ]);
        } else if (event.type === "tool_result") {
          setLiveItems((prev) =>
            prev.map((item) =>
              item.kind === "tool" && item.entry.id === event.id
                ? {
                    ...item,
                    entry: {
                      ...item.entry,
                      audit_id: event.audit_id,
                      duration_ms: event.duration_ms,
                      result: event.result,
                    },
                  }
                : item
            )
          );
        } else if (event.type === "stopped") {
          setStepInfo((prev) =>
            prev ? { ...prev, phase: "stopped by analyst" } : { step: 1, maxSteps: 12, phase: "stopped" }
          );
        } else if (event.type === "error") {
          setError(event.detail);
        } else if (event.type === "done") {
          setPendingUserText(null);
          setLiveItems([]);
          setStepInfo(null);
          setActiveRunId(null);
          setStopping(false);
          onTurnComplete();
        }
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Agent request failed");
    } finally {
      setStreaming(false);
      setActiveRunId(null);
      setStopping(false);
    }
  }

  async function handleStop() {
    if (!activeRunId || stopping) return;
    setStopping(true);
    try {
      await stopAgentRun(caseName, activeRunId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to stop run");
      setStopping(false);
    }
  }

  async function handleClearMessages() {
    if (streaming) return;
    try {
      await clearMessages(caseName);
      setError(null);
      onTurnComplete();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to clear chat");
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void sendPrompt(input);
  }

  function renderToolCard(tc: ToolTraceEntry) {
    const preview = summarizeToolCall(tc);
    return (
      <details key={tc.id} className="tool-card">
        <summary>
          <span className="mono" style={{ fontWeight: 600 }}>
            {tc.name}
          </span>
          {preview && (
            <span className="tool-preview" title={preview}>
              {preview}
            </span>
          )}
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
            {tc.duration_ms !== undefined && (
              <span className="muted mono" style={{ fontSize: 10 }}>
                {tc.duration_ms}ms
              </span>
            )}
            {tc.audit_id !== undefined && tc.audit_id !== null && (
              <button
                type="button"
                className="audit-chip"
                onClick={(e) => {
                  e.preventDefault();
                  onSelectAuditId(tc.audit_id!);
                }}
              >
                audit #{tc.audit_id}
              </button>
            )}
          </span>
        </summary>
        <pre className="pre-box" style={{ marginTop: 6, maxHeight: 160 }}>
          {JSON.stringify({ arguments: tc.arguments, result: tc.result }, null, 2)}
        </pre>
      </details>
    );
  }

  function renderSavedTrace(trace: ToolTraceEntry[]) {
    if (!trace.length) return null;
    return trace.map((tc) => (
      <div key={tc.id}>
        {tc.step_reasoning && (
          <details className="reasoning-box">
            <summary className="mono">
              Step {tc.step ?? "?"} Model Reasoning (not forensic evidence)
            </summary>
            <pre className="pre-box" style={{ marginTop: 6, maxHeight: 180 }}>
              {tc.step_reasoning}
            </pre>
          </details>
        )}
        {tc.step_rationale && <div className="rationale-text">{tc.step_rationale}</div>}
        {renderToolCard(tc)}
      </div>
    ));
  }

  return (
    <div className="right-pane">
      <div className="agent-header">
        <div>
          <span className="panel-title">Forensic Agent</span>
          <div className="muted mono" style={{ fontSize: 11 }}>
            {modelConfig.provider} / {modelConfig.model}
          </div>
        </div>
        <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
          <select
            aria-label="Thinking Level"
            title="Model thinking level"
            className="select mono"
            style={{ fontSize: 11, padding: "2px 6px", height: 26 }}
            disabled={streaming}
            value={modelConfig.thinkingLevel ?? "default"}
            onChange={(e) =>
              onUpdateModelConfig({
                ...modelConfig,
                thinkingLevel: e.target.value as ThinkingLevel,
              })
            }
          >
            {THINKING_LEVEL_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                Thinking: {opt.shortLabel}
              </option>
            ))}
          </select>
          {messages.length > 0 && (
            <button
              type="button"
              className="btn btn-sm"
              disabled={streaming}
              title="Clear chat history (audit log and findings are preserved)"
              onClick={() => void handleClearMessages()}
            >
              <Trash2 size={12} />
              <span>Clear</span>
            </button>
          )}
          <button type="button" className="btn btn-sm" onClick={onOpenSettings}>
            Model Settings
          </button>
        </div>
      </div>

      <div ref={scrollRef} className="agent-messages">
        {messages.length === 0 && !pendingUserText && (
          <div className="panel-card">
            <p className="muted" style={{ margin: "0 0 8px 0" }}>
              Collaborate with the agent over indexed tables and read-only TSK tools. Every tool
              call logs an audit_id.
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {QUICK_PROMPTS.map((qp) => (
                <button
                  key={qp}
                  type="button"
                  className="btn btn-sm"
                  style={{ justifyContent: "flex-start", textAlign: "left" }}
                  onClick={() => void sendPrompt(qp)}
                >
                  {qp}
                </button>
              ))}
            </div>
          </div>
        )}

        {messages.map((msg) => (
          <div key={msg.id} className={`msg-bubble ${msg.role}`}>
            <div className="msg-meta">
              <span className="mono">{msg.role}</span>
              <span className="mono">{msg.timestamp_utc.slice(0, 19)}Z</span>
            </div>
            <div style={{ whiteSpace: "pre-wrap" }}>{msg.content}</div>
            {renderSavedTrace(msg.tool_calls)}
          </div>
        ))}

        {pendingUserText && (
          <div className="msg-bubble user">
            <div className="msg-meta">
              <span className="mono">user</span>
              <span className="mono">now</span>
            </div>
            <div style={{ whiteSpace: "pre-wrap" }}>{pendingUserText}</div>
          </div>
        )}

        {streaming && (
          <div className="msg-bubble assistant">
            <div className="live-status-bar">
              <span>
                {stepInfo ? `Step ${stepInfo.step}/${stepInfo.maxSteps} | ${stepInfo.phase}` : "Running..."}
              </span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                {(tokenUsage.input > 0 || tokenUsage.output > 0) && (
                  <span>
                    {tokenUsage.input} in / {tokenUsage.output} out
                  </span>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!activeRunId || stopping}
                  onClick={() => void handleStop()}
                >
                  <Square size={10} fill="currentColor" />
                  <span>{stopping ? "Stopping..." : "Stop"}</span>
                </button>
              </span>
            </div>
            {liveItems.map((item) => {
              if (item.kind === "reasoning") {
                return (
                  <details key={item.key} className="reasoning-box" open>
                    <summary className="mono">
                      Step {item.step} Model Reasoning (not forensic evidence)
                    </summary>
                    <pre className="pre-box" style={{ marginTop: 6, maxHeight: 180 }}>
                      {item.content}
                    </pre>
                  </details>
                );
              }
              if (item.kind === "rationale") {
                return (
                  <div key={item.key} className="rationale-text">
                    {item.content}
                  </div>
                );
              }
              if (item.kind === "steering") {
                return (
                  <div key={item.key} className="rationale-text">
                    <span className="mono" style={{ fontWeight: 600 }}>
                      [Steering {item.status}]{" "}
                    </span>
                    {item.content}
                  </div>
                );
              }
              return renderToolCard(item.entry);
            })}
          </div>
        )}

        {error && <div className="error-banner">{error}</div>}
      </div>

      <form className="agent-composer" onSubmit={handleSubmit}>
        <textarea
          className="textarea"
          rows={3}
          placeholder={
            streaming
              ? "Steer the agent mid-run (applied before the next model step)..."
              : "Ask the agent to inspect artifacts, query Registry keys, or record leads..."
          }
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              void sendPrompt(input);
            }
          }}
        />
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="muted" style={{ fontSize: 11 }}>
            {streaming ? "Cmd/Ctrl + Enter to steer" : "Cmd/Ctrl + Enter to send"}
          </span>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={!input.trim() || (streaming && !activeRunId)}
          >
            {streaming ? <Compass size={13} /> : <Send size={13} />}
            <span>{streaming ? "Steer" : "Send"}</span>
          </button>
        </div>
      </form>
    </div>
  );
}
