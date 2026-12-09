import { useEffect, useRef, useState, type FormEvent } from "react";
import { Send } from "lucide-react";
import { streamChat } from "../api/client";
import type {
  ChatMessage,
  ModelConfig,
  StreamEvent,
  ToolTraceEntry,
} from "../api/types";

interface AgentPanelProps {
  caseName: string;
  messages: ChatMessage[];
  modelConfig: ModelConfig;
  onTurnComplete: () => void;
  onSelectAuditId: (auditId: number) => void;
  onOpenSettings: () => void;
}

const QUICK_PROMPTS = [
  "Summarize the case partitions and indexed artifact tables.",
  "Check Prefetch and LNK entries for recent program execution.",
  "Inspect Registry persistence keys in Run and Services.",
];

export function AgentPanel({
  caseName,
  messages,
  modelConfig,
  onTurnComplete,
  onSelectAuditId,
  onOpenSettings,
}: AgentPanelProps) {
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [pendingUserText, setPendingUserText] = useState<string | null>(null);
  const [liveTrace, setLiveTrace] = useState<ToolTraceEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setError(null);
    setLiveTrace([]);
    setPendingUserText(null);
  }, [caseName]);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, liveTrace, pendingUserText]);

  async function sendPrompt(promptText: string) {
    const trimmed = promptText.trim();
    if (!trimmed || streaming) return;
    setInput("");
    setError(null);
    setStreaming(true);
    setPendingUserText(trimmed);
    setLiveTrace([]);

    try {
      await streamChat(caseName, trimmed, modelConfig, (event: StreamEvent) => {
        if (event.type === "tool_call") {
          setLiveTrace((prev) => [
            ...prev,
            {
              id: event.id,
              name: event.name,
              arguments: event.arguments,
              audit_id: null,
              result: { status: "running" },
            },
          ]);
        } else if (event.type === "tool_result") {
          setLiveTrace((prev) =>
            prev.map((item) =>
              item.id === event.id
                ? { ...item, audit_id: event.audit_id, result: event.result }
                : item
            )
          );
        } else if (event.type === "error") {
          setError(event.detail);
        } else if (event.type === "done") {
          setPendingUserText(null);
          setLiveTrace([]);
          onTurnComplete();
        }
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Agent request failed");
    } finally {
      setStreaming(false);
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void sendPrompt(input);
  }

  function renderToolTrace(trace: ToolTraceEntry[]) {
    if (!trace.length) return null;
    return trace.map((tc) => (
      <details key={tc.id} className="tool-card">
        <summary>
          <span className="mono">{tc.name}</span>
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
        </summary>
        <pre className="pre-box" style={{ marginTop: 6, maxHeight: 160 }}>
          {JSON.stringify({ arguments: tc.arguments, result: tc.result }, null, 2)}
        </pre>
      </details>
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
        <button type="button" className="btn btn-sm" onClick={onOpenSettings}>
          Model Settings
        </button>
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
            {renderToolTrace(msg.tool_calls)}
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
            <div className="msg-meta">
              <span className="mono">assistant</span>
              <span className="mono">running tools...</span>
            </div>
            {renderToolTrace(liveTrace)}
          </div>
        )}

        {error && <div className="error-banner">{error}</div>}
      </div>

      <form className="agent-composer" onSubmit={handleSubmit}>
        <textarea
          className="textarea"
          rows={3}
          placeholder="Ask the agent to inspect artifacts, query Registry keys, or record leads..."
          value={input}
          onChange={(e) => setInput(e.target.value)}
          disabled={streaming}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              void sendPrompt(input);
            }
          }}
        />
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="muted" style={{ fontSize: 11 }}>
            Cmd/Ctrl + Enter to send
          </span>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={streaming || !input.trim()}
          >
            <Send size={13} />
            <span>{streaming ? "Investigating..." : "Send"}</span>
          </button>
        </div>
      </form>
    </div>
  );
}
