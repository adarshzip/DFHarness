import type { Root, RootContent } from "mdast";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { useEffect, useRef, useState } from "react";
import { IconButton } from "./Workspace";
import {
  ArrowDown,
  ChevronRight,
  ListTree,
  Settings,
  Minimize2,
  Maximize2,
  Trash2,
} from "lucide-react";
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
  "/triage": "Case leads and coverage",
  "/usb": "Windows device history",
  "/compare": "Compare indexed files · E001 E002",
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

  if (tc.name === "review_files" && Array.isArray(res.files)) {
    return `${res.files.length} selected · ${Number(res.failed)} incomplete`;
  }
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
  } else if (tc.name === "compare_files") {
    argText = String(args.left) + " / " + String(args.right);
  } else if (tc.name === "correlate_time_window" || tc.name === "case_timeline") {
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

// Transform prose only. Code, existing links and image URLs stay inert.
function auditReferences() {
  return (tree: Root) => {
    function link(nodes: RootContent[]) {
      for (let i = nodes.length - 1; i >= 0; i--) {
        const node = nodes[i];
        if (node.type === "link" || node.type === "linkReference") continue;
        if ("children" in node) link(node.children);
        if (node.type !== "text") continue;
        const pattern =
          /\baudits?(?:[_\s]+ids?)?\s*[:=]?\s*#?\d+\b(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+)#?\d+\b)*/gi;
        const parts: RootContent[] = [];
        let cursor = 0;
        for (const match of node.value.matchAll(pattern)) {
          const pos = match.index!;
          const end = pos + match[0].length;
          const bracketed = node.value[pos - 1] === "[" && node.value[end] === "]";
          parts.push({ type: "text", value: node.value.slice(cursor, pos - (bracketed ? 1 : 0)) });
          for (const [j, id] of (match[0].match(/\d+/g) ?? []).entries()) {
            if (j) parts.push({ type: "text", value: " " });
            parts.push({
              type: "link",
              url: "#audit-" + id,
              children: [{ type: "text", value: id }],
            });
          }
          cursor = end + (bracketed ? 1 : 0);
        }
        if (cursor) nodes.splice(i, 1, ...parts, { type: "text", value: node.value.slice(cursor) });
      }
    }
    link(tree.children);
  };
}

function Answer({ text, select }: { text: string; select: (id: number) => void }) {
  return (
    <div className="answer">
      <Markdown
        skipHtml
        remarkPlugins={[remarkGfm, auditReferences]}
        components={{
          img: ({ alt }) => <span>{alt}</span>,
          a: ({ href, children }) => {
            const match = href?.match(/^#audit-(\d+)$/);
            return match ? (
              <button
                className="audit-chip"
                aria-label={"Review audit " + match[1]}
                onClick={() => select(Number(match[1]))}
              >
                #{match[1]}
              </button>
            ) : (
              <>{children}</>
            );
          },
        }}
      >
        {text}
      </Markdown>
    </div>
  );
}

function FileReview({ files, select }: { files: Record<string, unknown>[]; select: (id: number) => void }) {
  return (
    <ul className="file-review">
      {files.map((file, i) => (
        <li key={i}>
          <span>{String(file.evidence_id)} · p{String(file.partition_id)} <bdi>{String(file.name)}</bdi></span>
          {typeof file.extraction_audit_id === "number" && (
            <button className="audit-chip" onClick={() => select(Number(file.extraction_audit_id))}>
              Extraction #{file.extraction_audit_id}
            </button>
          )}
          {typeof file.text_audit_id === "number" && (
            <button className="audit-chip" onClick={() => select(Number(file.text_audit_id))}>
              Text #{file.text_audit_id}
            </button>
          )}
          {typeof file.error === "string" ? (
            <span role="alert">{file.error}</span>
          ) : (
            <span className="muted">{file.read_text ? (file.truncated ? "Preview only" : "Full text") : "Hash only"}</span>
          )}
        </li>
      ))}
    </ul>
  );
}

export function Activity({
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
  const [expanded, setExpanded] = useState(verbose);
  useEffect(() => setExpanded(verbose), [verbose]);
  const failures = trace.filter((t) => t.result?.error || t.result?.exit_code);
  const misses = trace.filter(
    (t) => t.name === "search_extracted_file" && t.audit_id && t.result?.total_matches === 0,
  );
  if (!trace.length && !notes.length) return null;
  return (
    <div className="activity">
      {misses.length > 0 && (
        <div className="muted search-misses">
          No matching UTF-8 lines. Binary or differently encoded records may be missed.
          {misses.map((t) => (
            <button
              className="audit-chip"
              key={t.audit_id}
              onClick={() => select(t.audit_id!)}
              title={String(t.arguments.pattern)}
            >
              #{t.audit_id} · file {String(t.arguments.extracted_file_id)} ·{" "}
              {t.arguments.regex ? "regex " : ""}
              <bdi>{String(t.arguments.pattern).slice(0, 48)}</bdi>
              {String(t.arguments.pattern).length > 48 && "…"}
            </button>
          ))}
        </div>
      )}
      {failures.map((t, i) => (
        <div className="error-banner" key={i}>
          {t.name === "review_files" && typeof t.result.failed === "number"
            ? `File review incomplete for ${t.result.failed} of ${Array.isArray(t.result.files) ? t.result.files.length : "the selected"} files. See tool details.`
            : `${t.name} · ${String(t.result.error || "Tool failed")}`}
        </div>
      ))}
      <button
        className="fold activity-toggle"
        onClick={() => setExpanded(!expanded)}
        aria-expanded={expanded}
      >
        <ChevronRight size={14} />
        {trace.length ? (
          <>
            {trace.length} tool {trace.length === 1 ? "call" : "calls"} ·{" "}
            {(trace.reduce((n, t) => n + (t.duration_ms || 0), 0) / 1000).toFixed(1)}s
          </>
        ) : (
          "Model notes"
        )}
      </button>
      {expanded && (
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
              {t.name === "review_files" && Array.isArray(t.result.files) ? (
                <FileReview files={t.result.files} select={select} />
              ) : (
                <pre className="pre-box">
                  {JSON.stringify({ arguments: t.arguments, result: t.result }, null, 2)}
                </pre>
              )}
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
  const [requestStats, setRequestStats] = useState<Extract<StreamEvent, { type: "usage" }>["context"]>();
  const [verbose, setVerbose] = useState(false);
  const [away, setAway] = useState(false);
  const [option, setOption] = useState(0);
  const [dismissed, setDismissed] = useState(false);
  const editor = useRef<HTMLTextAreaElement>(null);
  const [wide, setWide] = useState(false);
  const [trace, setTrace] = useState<ToolTraceEntry[]>([]);
  const [notes, setNotes] = useState<string[]>([]);
  const [steering, setSteering] = useState(false);
  const [steers, setSteers] = useState<string[]>([]);
  const [queued, setQueued] = useState("");
  const queue = useRef("");
  const scroll = useRef<HTMLDivElement>(null);
  const follow = useRef(true);
  const request = useRef<AbortController | null>(null);
  const active = id || (checkpoint?.active ? checkpoint.id : "");
  function review(id: number) {
    setWide(false);
    onSelectAuditId(id);
  }
  const choices =
    !active && !checkpoint && !dismissed && /^\/\S*$/.test(input)
      ? QUICK_PROMPTS.filter((q) => q.startsWith(input))
      : [];
  function choose(q: string) {
    setInput(q + " ");
    setOption(0);
    editor.current?.focus();
  }
  function latest() {
    follow.current = true;
    setAway(false);
    if (scroll.current) scroll.current.scrollTop = scroll.current.scrollHeight;
  }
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
    if (follow.current) latest();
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
      if (document.querySelector(".modal-backdrop")) return;
      if (wide && e.key === "Escape") {
        e.preventDefault();
        setWide(false);
        return;
      }
      if (document.querySelector(".side.floating:not([hidden])")) return;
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
  }, [active, wide]);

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
    setRequestStats(undefined);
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
          setRequestStats(ev.context);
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
    if (!text || steering) return;
    if (active) {
      setSteering(true);
      setSteers((s) => [...s, "Queued · " + text]);
      try {
        await steerAgentRun(caseName, active, text);
        setInput((s) => (s.trim() === text ? "" : s));
      } catch (e) {
        fail(e);
        setSteers((s) => s.filter((t) => t !== "Queued · " + text));
      } finally {
        setSteering(false);
      }
    } else if (!busy && !checkpoint) {
      setInput("");
      void run(text);
    }
  }
  return (
    <section
      className={"right-pane" + (wide ? " focus-agent" : "")}
      aria-label="Investigation"
      onKeyDown={(e) => {
        if (!wide || e.key !== "Tab" || e.defaultPrevented) return;
        const items = Array.from(
          e.currentTarget.querySelectorAll<HTMLElement>(
            "button,select,textarea,summary,input,[tabindex]",
          ),
        ).filter(
          (el) => el.tabIndex >= 0 && !el.matches(":disabled") && el.getClientRects().length,
        );
        const first = items[0],
          last = items.at(-1);
        if (e.shiftKey ? e.target === first : e.target === last) {
          e.preventDefault();
          (e.shiftKey ? last : first)?.focus();
        }
      }}
    >
      <div className="agent-header">
        <div>
          <strong>Investigation</strong> <span className="scope">Entire case</span>
        </div>
        <div className="actions">
          <IconButton
            label="Tool details (Ctrl+O)"
            aria-pressed={verbose}
            onClick={() => setVerbose(!verbose)}
          >
            <ListTree size={16} />
          </IconButton>
          <button
            className="btn btn-sm"
            title="Toggle full width"
            aria-label={wide ? "Restore investigation panel" : "Expand investigation"}
            aria-pressed={wide}
            onClick={() => setWide(!wide)}
          >
            {wide ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
          </button>
          <button
            className="btn btn-sm"
            title="Clear chat"
            aria-label="Clear chat"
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
          setAway(!follow.current);
        }}
      >
        {!messages.length && !busy && !checkpoint && !choices.length && (
          <div className="welcome">
            <h3>What should we investigate?</h3>

            {QUICK_PROMPTS.map((q) => (
              <button className="fold" key={q} onClick={() => choose(q)}>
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
                  select={review}
                />
                <Answer text={m.content} select={review} />
              </>
            )}
          </article>
        ))}
        {!busy && !checkpoint && messages.length > 0 && requests > 0 && (
          <small className="muted">
            Last run · {requests} requests · {tokens.toLocaleString()} tokens
            {requestStats && <span> · Last request {requestStats.request_bytes.toLocaleString()} bytes</span>}
            {requestStats && (requestStats.history_omitted > 0 || requestStats.results_omitted > 0) && (
              <span> · Omitted from last request · {requestStats.history_omitted} prior messages · {requestStats.results_omitted} results</span>
            )}
          </small>
        )}
        {busy && (
          <>
            {prompt && <article className="turn user">{prompt}</article>}
            <Activity trace={trace} notes={notes} verbose={verbose} select={review} />
            {steers.map((s, i) => (
              <div className="rationale-text" key={i}>
                {s}
              </div>
            ))}
          </>
        )}
      </div>
      {away && (
        <button className="btn btn-sm jump-latest" onClick={latest}>
          <ArrowDown size={14} />
          Latest
        </button>
      )}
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
              {step && "Step " + step + " · "} {phase}
              {until > 0 && <Countdown until={until} />}
              {requests > 0 && (
                <small>
                  {requests} requests · {tokens.toLocaleString()} tokens
                </small>
              )}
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
        {choices.length > 0 && (
          <div
            className="commands welcome"
            id="commands"
            role="listbox"
            aria-label="Investigation presets"
          >
            {choices.map((q, i) => (
              <button
                type="button"
                role="option"
                id={"preset-" + i}
                aria-selected={option === i}
                key={q}
                className="fold"
                onClick={() => choose(q)}
              >
                <code>{q}</code>
                <span>{presets[q]}</span>
              </button>
            ))}
          </div>
        )}
        {!active && /^\/(verify|timeline|duplicates)\s/.test(input) && (
          <span className="muted">
            {input.startsWith("/verify")
              ? "Enter a finding number"
              : input.startsWith("/timeline")
                ? "YYYY-MM-DD YYYY-MM-DD · UTC inclusive"
                : "Initial comparison hashes up to 100 files per volume"}
          </span>
        )}
        <textarea
          ref={editor}
          aria-label={active ? "Steer investigation" : "Investigation prompt"}
          aria-controls={choices.length ? "commands" : undefined}
          aria-activedescendant={choices.length ? "preset-" + option : undefined}
          className="textarea"
          rows={2}
          value={input}
          title="Enter to send, Shift+Enter for newline"
          onChange={(e) => {
            setOption(0);
            setDismissed(false);
            setInput(e.target.value);
          }}
          placeholder={
            active ? "Steer the next model step…" : "Ask about this case or type / for presets…"
          }
          onKeyDown={(e) => {
            if (choices.length && !e.nativeEvent.isComposing && !e.shiftKey) {
              if (e.key === "Escape") {
                e.stopPropagation();
                setDismissed(true);
                return;
              }
              if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                e.preventDefault();
                const next =
                  (option + (e.key === "ArrowDown" ? 1 : -1) + choices.length) % choices.length;
                setOption(next);
                document.getElementById("preset-" + next)?.scrollIntoView({ block: "nearest" });
                return;
              }
              if (e.key === "Tab" || (e.key === "Enter" && choices[option] !== input)) {
                e.preventDefault();
                choose(choices[option] || choices[0]);
                return;
              }
            }
            if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
              e.preventDefault();
              void submit();
            }
          }}
        />
        <div className="actions composer-actions">
          <button
            className="model-choice"
            title={"Model and rate limits · " + modelConfig.model}
            onClick={onOpenSettings}
          >
            <Settings size={13} />
            <span>{modelConfig.model}</span>
          </button>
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
          {busy && active && (
            <button
              className="btn btn-sm"
              disabled={steering || !input.trim() || !!queued}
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
            title={active ? "Apply to the next model step" : "Send message"}
            disabled={steering || !input.trim() || (!active && (busy || !!checkpoint))}
            onClick={() => void submit()}
          >
            {steering ? "Sending…" : active ? "Steer ↵" : "Send ↵"}
          </button>
        </div>
      </div>
    </section>
  );
}
