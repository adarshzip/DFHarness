import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { useEffect, useRef, useState } from "react";
import { Settings, Minimize2, Maximize2, Trash2 } from "lucide-react";
import { caseRequest, clearMessages, steerAgentRun, stopAgentRun, streamChat } from "../api/client";
import {
  THINKING_LEVEL_OPTIONS,
  type Checkpoint,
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

const presets: Record<string, string> = {
  "/triage": "Overview and coverage",
  "/usb": "Windows device history",
  "/duplicates": "Compare file hashes across devices",
  "/deleted": "Find deletion markers",
  "/archives": "Review archive candidates",
  "/media": "Review images and video",
  "/timeline": "Filter by UTC date range",
  "/verify": "Check a finding’s citations",
};
const QUICK_PROMPTS = Object.keys(presets);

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
    (tc.name === "list_directory" ||
      tc.name === "get_inode_metadata" ||
      tc.name === "extract_file") &&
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

function Answer({ text, select }: { text: string; select: (id: number) => void }) {
  // Only internal citations are interactive. Never fetch evidence-supplied URLs.
  const linked = text
    .split(/(`{3}[\s\S]*?`{3}|`[^`\n]*`)/g)
    .map((part, i) =>
      i % 2
        ? part
        : part.replace(/\b(audit(?:_id|\s+id)?\s*[:=#]?\s*(\d+))\b/gi, "[$1](#audit-$2)"),
    )
    .join("");
  return (
    <div className="answer">
      <Markdown
        skipHtml
        remarkPlugins={[remarkGfm]}
        components={{
          img: ({ alt }) => <span>{alt}</span>,
          a: ({ href, children }) => {
            const match = href?.match(/^#audit-(\d+)$/);
            return match ? (
              <button className="audit-chip" onClick={() => select(Number(match[1]))}>
                audit #{match[1]}
              </button>
            ) : (
              <>{children}</>
            );
          },
        }}
      >
        {linked}
      </Markdown>
    </div>
  );
}

function Activity({
  trace,
  notes,
  verbose,
  select,
}: {
  trace: ToolTraceEntry[];
  notes: string[];
  verbose: boolean;
  select: (id: number) => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const failures = trace.filter((t) => t.result?.error || t.result?.exit_code);
  if (!trace.length && !notes.length) return null;
  return (
    <div className="activity">
      {failures.map((t, i) => (
        <div className="error-banner" key={i}>
          {t.name} · {String(t.result.error || "Tool failed")}
        </div>
      ))}
      <button
        className="fold"
        onClick={() => setExpanded(!expanded)}
        aria-expanded={expanded || verbose}
      >
        {expanded || verbose ? "▾" : "▸"} {trace.length} tool{" "}
        {trace.length === 1 ? "call" : "calls"} ·{" "}
        {trace.reduce((n, t) => n + (t.duration_ms || 0), 0)} ms
      </button>
      {(expanded || verbose) && (
        <>
          {trace.map((t, i) => (
            <details className="tool-card" key={i}>
              <summary>
                <span className="mono">{t.name}</span>
                <span className="tool-preview">{summarizeToolCall(t)}</span>
                {t.audit_id && (
                  <button
                    className="audit-chip"
                    onClick={(e) => {
                      e.preventDefault();
                      select(t.audit_id!);
                    }}
                  >
                    audit #{t.audit_id}
                  </button>
                )}
              </summary>
              <pre className="pre-box">
                {JSON.stringify({ arguments: t.arguments, result: t.result }, null, 2)}
              </pre>
            </details>
          ))}
          {notes.length > 0 && (
            <details className="reasoning-box">
              <summary>Model notes and reasoning · unverified</summary>
              <pre className="pre-box">{notes.join("\n\n")}</pre>
            </details>
          )}
        </>
      )}
    </div>
  );
}

function Countdown({ until }: { until: number }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 500);
    return () => clearInterval(timer);
  }, []);
  return <> · {Math.max(0, Math.ceil((until - now) / 1000))}s</>;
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
  const [busy, setBusy] = useState(false);
  const [id, setId] = useState("");
  const [checkpoint, setCheckpoint] = useState<Checkpoint | null>(null);
  const [error, setError] = useState("");
  const [prompt, setPrompt] = useState("");
  const [phase, setPhase] = useState("");
  const [step, setStep] = useState("");
  const [until, setUntil] = useState(0);
  const [requests, setRequests] = useState(0);
  const [tokens, setTokens] = useState(0);
  const [verbose, setVerbose] = useState(false);
  const [wide, setWide] = useState(false);
  const [trace, setTrace] = useState<ToolTraceEntry[]>([]);
  const [notes, setNotes] = useState<string[]>([]);
  const [steers, setSteers] = useState<string[]>([]);
  const [queued, setQueued] = useState("");
  const queue = useRef("");
  const scroll = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  const request = useRef<AbortController | null>(null);
  const active = id || (checkpoint?.active ? checkpoint.id : "");
  const fail = (e: unknown) => setError(e instanceof Error ? e.message : String(e));
  const refresh = () =>
    caseRequest<Checkpoint | null>(caseName, "chat/checkpoint").then(setCheckpoint).catch(fail);
  useEffect(() => {
    void refresh();
    return () => request.current?.abort();
  }, [caseName]);
  useEffect(() => {
    if (!checkpoint?.active || busy) return;
    const timer = setTimeout(async () => {
      await refresh();
      onTurnComplete();
    }, 2500);
    return () => clearTimeout(timer);
  }, [checkpoint, busy]);
  useEffect(() => {
    if (follow.current && scroll.current) scroll.current.scrollTop = scroll.current.scrollHeight;
  }, [messages, trace, prompt, steers, verbose]);
  async function control(action: "stop" | "pause" | "end") {
    const target = active || checkpoint?.id;
    if (!target) return;
    if (
      action === "end" &&
      !confirm(
        "End this investigation? Its trace will be saved as incomplete and cannot be resumed.",
      )
    )
      return;
    try {
      if (action === "stop") await stopAgentRun(caseName, target);
      else await caseRequest(caseName, "chat/runs/" + target + "/" + action, "POST");
      if (action === "end") {
        restoreQueue();
        await refresh();
        onTurnComplete();
      } else
        setPhase(
          action === "pause"
            ? "Pausing after current operation"
            : "Stopping after current operation",
        );
    } catch (e) {
      fail(e);
      void refresh();
    }
  }
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (document.querySelector(".modal-backdrop, .side.floating:not([hidden])")) return;
      if (e.key === "Escape" && active) {
        e.preventDefault();
        void control("stop");
      }
      if (e.ctrlKey && e.key.toLowerCase() === "o") {
        e.preventDefault();
        setVerbose((v) => !v);
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [active]);

  function restoreQueue() {
    const next = queue.current;
    if (next) {
      setInput((previous) => [previous, next].filter(Boolean).join("\n"));
      queue.current = "";
      setQueued("");
    }
  }
  async function run(text: string, resume?: Checkpoint) {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setError("");
    setPhase("Starting");
    setStep("");
    setPrompt(text);
    setTrace([]);
    setNotes([]);
    setSteers([]);
    setRequests(resume?.requests ?? 0);
    setTokens(resume ? resume.input + resume.output : 0);
    follow.current = true;
    let terminal = false,
      stopped = false,
      success = false,
      started = false;
    function receive(ev: StreamEvent) {
      if (ev.type !== "waiting") setUntil(0);
      switch (ev.type) {
        case "run_started":
          started = true;
          setTrace(ev.trace);
          setNotes(
            ev.trace.flatMap(
              (t) => [t.step_reasoning, t.step_rationale].filter(Boolean) as string[],
            ),
          );
          setId(ev.run_id);
          setCheckpoint(null);
          break;
        case "step_start":
          setStep(ev.step + "/" + ev.max_steps);
          setPhase("Querying model");
          break;
        case "request_ready":
          setPhase("Querying model");
          break;
        case "waiting":
          setPhase(ev.reason);
          setUntil(Date.now() + ev.seconds * 1000);
          break;
        case "usage":
          setTokens(ev.cumulative.tokens);
          setRequests(ev.cumulative.requests);
          break;
        case "rationale":
        case "reasoning":
          setNotes((n) => [...n, ev.content]);
          break;
        case "steering_applied":
          setSteers((s) => [
            ...s.filter((t) => t !== "Queued · " + ev.content),
            "Applied · " + ev.content,
          ]);
          break;
        case "tool_call":
          setPhase(ev.name.replaceAll("_", " "));
          setTrace((t) => [...t, { ...ev, result: { status: "running" } }]);
          break;
        case "tool_result":
          setTrace((t) =>
            t.map((v) => (v.id === ev.id && v.step === ev.step ? { ...v, ...ev } : v)),
          );
          break;
        case "stopped":
          stopped = true;
          break;
        case "error":
          terminal = true;
          setError(ev.detail);
          break;
        case "paused":
          terminal = true;
          break;
        case "done":
          terminal = true;
          success = !stopped;
          break;
      }
    }
    try {
      await streamChat(caseName, text, modelConfig, receive, resume?.id, controller.signal);
      if (!terminal)
        throw Error("Stream interrupted. Check the saved investigation before continuing.");
    } catch (e) {
      if (!controller.signal.aborted) fail(e);
    } finally {
      if (!controller.signal.aborted) {
        await refresh();
        await onTurnComplete();
        request.current = null;
        setBusy(false);
        setId("");
        setPrompt("");
        setUntil(0);
        if (!started && !resume) setInput((current) => current || text);
        if (!success) restoreQueue();
        if (success && queue.current && !controller.signal.aborted) {
          const next = queue.current;
          queue.current = "";
          setQueued("");
          void run(next);
        }
      }
    }
  }
  async function submit() {
    const text = input.trim();
    if (!text) return;
    if (active) {
      setSteers((s) => [...s, "Queued · " + text]);
      try {
        await steerAgentRun(caseName, active, text);
        setInput((s) => (s.trim() === text ? "" : s));
      } catch (e) {
        fail(e);
        setSteers((s) => s.filter((t) => t !== "Queued · " + text));
      }
    } else if (!busy && !checkpoint) {
      setInput("");
      void run(text);
    }
  }
  return (
    <section className={"right-pane" + (wide ? " focus-agent" : "")}>
      <div className="agent-header">
        <div>
          <strong>Investigation</strong> <span className="scope">Entire case</span>
          <div className="mono muted">{modelConfig.model}</div>
        </div>
        <div className="actions">
          <select
            className="select"
            title="Thinking level"
            aria-label="Thinking level"
            disabled={busy || !!checkpoint}
            value={modelConfig.thinkingLevel ?? "default"}
            onChange={(e) =>
              onUpdateModelConfig({
                ...modelConfig,
                thinkingLevel: e.target.value as ThinkingLevel,
              })
            }
          >
            {THINKING_LEVEL_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.shortLabel}
              </option>
            ))}
          </select>
          <button className="btn btn-sm" title="Model and rate limits" onClick={onOpenSettings}>
            <Settings size={14} />
          </button>
          <button className="btn btn-sm" title="Toggle full width" onClick={() => setWide(!wide)}>
            {wide ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
          </button>
          <button
            className="btn btn-sm"
            title="Clear chat"
            disabled={busy || !!checkpoint || !messages.length}
            onClick={() => {
              if (
                confirm("Clear chat? Findings, audit records and evidence snapshots will remain.")
              )
                void clearMessages(caseName).then(onTurnComplete).catch(fail);
            }}
          >
            <Trash2 size={14} />
          </button>
        </div>
      </div>
      <div
        className="agent-messages"
        ref={scroll}
        onScroll={(e) => {
          const n = e.currentTarget;
          follow.current = n.scrollHeight - n.scrollTop - n.clientHeight < 36;
        }}
      >
        {!messages.length && !busy && (
          <div className="welcome">
            <h3>What should we investigate?</h3>

            {QUICK_PROMPTS.map((q) => (
              <button className="fold" key={q} onClick={() => setInput(q)}>
                <code>{q}</code> <span>{presets[q]}</span>
              </button>
            ))}
          </div>
        )}
        {messages.map((m) => (
          <article key={m.id} className={"turn " + m.role}>
            {m.role === "user" ? (
              m.content
            ) : (
              <>
                <Activity
                  trace={m.tool_calls}
                  notes={m.tool_calls.flatMap(
                    (t) => [t.step_reasoning, t.step_rationale].filter(Boolean) as string[],
                  )}
                  verbose={verbose}
                  select={onSelectAuditId}
                />
                <Answer text={m.content} select={onSelectAuditId} />
              </>
            )}
          </article>
        ))}
        {busy && (
          <>
            {prompt && <article className="turn user">{prompt}</article>}
            <Activity trace={trace} notes={notes} verbose={verbose} select={onSelectAuditId} />
            {steers.map((s, i) => (
              <div className="rationale-text" key={i}>
                {s}
              </div>
            ))}
          </>
        )}
      </div>
      <div className="agent-composer">
        {error && (
          <div className="error-banner" role="alert">
            {error}
          </div>
        )}
        {checkpoint && !busy && (
          <div className="resume">
            <strong>
              {checkpoint.active
                ? "Active in another stream"
                : checkpoint.reason || "Interrupted investigation"}
            </strong>
            <div>
              {checkpoint.provider} / {checkpoint.model} · {checkpoint.thinking_level} ·{" "}
              {checkpoint.completed} tools · {checkpoint.requests} requests ·{" "}
              {checkpoint.input + checkpoint.output} tokens
            </div>
            {checkpoint.pending.map((s, i) => (
              <div key={i}>Pending · {s}</div>
            ))}
            {!checkpoint.active && (
              <>
                {checkpoint.inflight ? (
                  <div className="error-banner">
                    Unknown outcome for {checkpoint.inflight}. Review the audit log before starting
                    again.
                  </div>
                ) : (
                  <button className="btn btn-primary" onClick={() => void run("", checkpoint)}>
                    Resume step {Math.min(checkpoint.step, checkpoint.max_steps)}
                  </button>
                )}
                <button className="btn" onClick={() => void control("end")}>
                  End incomplete run
                </button>
              </>
            )}
          </div>
        )}
        {(busy || active) && (
          <div className="live-status-bar" role="status">
            <span>
              {step} {phase}
              {until > 0 && <Countdown until={until} />}
            </span>
            <div className="actions">
              <button
                className="btn btn-sm"
                disabled={!active}
                onClick={() => void control("pause")}
              >
                Pause
              </button>
              <button
                className="btn btn-sm"
                disabled={!active}
                onClick={() => void control("stop")}
              >
                Esc Stop
              </button>
            </div>
          </div>
        )}
        {queued && (
          <div className="rationale-text">
            Follow-up · {queued}{" "}
            <button
              className="btn btn-sm"
              onClick={() => {
                queue.current = "";
                setQueued("");
              }}
            >
              Remove
            </button>
          </div>
        )}
        {!active && input.startsWith("/") && (
          <div className="actions">
            {QUICK_PROMPTS.filter((q) => q.startsWith(input.trim())).map((q) => (
              <button key={q} className="fold" onClick={() => setInput(q + " ")}>
                {q}
              </button>
            ))}
            <span className="muted">
              {input.startsWith("/verify")
                ? "Enter a finding number"
                : input.startsWith("/timeline")
                  ? "YYYY-MM-DD YYYY-MM-DD · UTC inclusive"
                  : input.startsWith("/duplicates")
                    ? "Hashes up to 100 files per volume for the initial comparison"
                    : "Checks span all evidence sources"}
            </span>
          </div>
        )}
        <textarea
          className="textarea"
          rows={2}
          value={input}
          title="Enter to send, Shift+Enter for newline"
          onChange={(e) => setInput(e.target.value)}
          placeholder={
            active ? "Steer the next model step…" : "Ask about this case or type / for presets…"
          }
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void submit();
            }
          }}
        />
        <div className="actions composer-actions">
          <button className="fold" title="Ctrl+O" onClick={() => setVerbose(!verbose)}>
            {verbose ? "Compact" : "Details"}
          </button>
          <span className="muted mono">
            {tokens ? requests + " req · " + tokens.toLocaleString() + " tokens" : ""}
          </span>
          {busy && active && (
            <button
              className="btn btn-sm"
              disabled={!input.trim() || !!queued}
              title="Send after successful completion in this tab"
              onClick={() => {
                queue.current = input.trim();
                setQueued(queue.current);
                setInput("");
              }}
            >
              Queue
            </button>
          )}
          <button
            className="btn btn-primary"
            disabled={!input.trim() || (!active && (busy || !!checkpoint))}
            onClick={() => void submit()}
          >
            {active ? "Steer" : "Send"} ↵
          </button>
        </div>
      </div>
    </section>
  );
}
