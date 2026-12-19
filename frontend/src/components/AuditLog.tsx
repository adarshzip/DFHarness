import { useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import { getAuditLog } from "../api/client";
import type { AuditEntry, CaseSummary } from "../api/types";
import { IconButton, timestamp } from "./Workspace";

const pageSize = 50;
const initial = { search: "", initiator: "", evidence_id: "", nonzero: false };
export function AuditLog({
  caseName,
  summary,
  open,
}: {
  caseName: string;
  summary: CaseSummary;
  open: (id: number) => void;
}) {
  const [filters, setFilters] = useState(initial);
  const [pages, setPages] = useState<number[]>([]);
  const [loadedCount, setLoadedCount] = useState(summary.audit_log_count);
  const [rows, setRows] = useState<AuditEntry[]>();
  const [error, setError] = useState("");
  const before = pages.at(-1);
  function filter(next: typeof initial) {
    setFilters(next);
    setPages([]);
    setLoadedCount(summary.audit_log_count);
  }
  useEffect(() => {
    const controller = new AbortController();
    setRows(undefined);
    setError("");
    const params = new URLSearchParams({
      ...filters,
      nonzero: String(filters.nonzero),
      limit: String(pageSize + 1),
    });
    if (before) params.set("before_id", String(before));
    const timer = setTimeout(
      () => {
        void getAuditLog(caseName, params, controller.signal)
          .then((data) => {
            if (!controller.signal.aborted) {
              setRows(data);
            }
          })
          .catch((e) => {
            if (!controller.signal.aborted) setError(String(e));
          });
      },
      filters.search ? 200 : 0
    );
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [caseName, filters, before, loadedCount]);
  const id = filters.search.trim().match(/^#?([1-9]\d*)$/)?.[1];
  return (
    <section className="review-page">
      <div className="review-heading">
        <h2>Audit log</h2>
        {summary.audit_log_count > loadedCount ? (
          <button className="btn btn-sm" onClick={() => filter(filters)}>
            Show latest records · {summary.audit_log_count - loadedCount} new
          </button>
        ) : (
          <span className="muted">
            {summary.audit_log_count.toLocaleString()}{" "}
            {summary.audit_log_count === 1 ? "case record" : "case records"}
          </span>
        )}
      </div>
      <form
        className="actions"
        onSubmit={(e) => {
          e.preventDefault();
          if (id && Number.isSafeInteger(Number(id))) open(Number(id));
        }}
      >
        <label className="review-search">
          <Search size={15} />
          <input
            className="input"
            type="search"
            maxLength={1024}
            aria-label="Search audit records"
            placeholder="ID, tool, command, source or hash"
            value={filters.search}
            onChange={(e) => filter({ ...filters, search: e.target.value })}
          />
        </label>
        {id && <button className="btn">Open #{id}</button>}
      </form>
      <div className="actions review-filters">
        <select
          className="select"
          aria-label="Initiator"
          value={filters.initiator}
          onChange={(e) => filter({ ...filters, initiator: e.target.value })}
        >
          <option value="">All initiators</option>
          <option value="intake">Intake</option>
          <option value="agent">Agent</option>
          <option value="human">Human</option>
        </select>
        <select
          className="select"
          aria-label="Audit source"
          value={filters.evidence_id}
          onChange={(e) => filter({ ...filters, evidence_id: e.target.value })}
        >
          <option value="">All sources</option>
          <option value="case">Case level</option>
          {summary.evidence.map((s) => (
            <option key={s.evidence_id} value={s.evidence_id}>
              {s.evidence_id} · {s.label}
            </option>
          ))}
        </select>
        <label>
          <input
            type="checkbox"
            checked={filters.nonzero}
            onChange={(e) => filter({ ...filters, nonzero: e.target.checked })}
          />{" "}
          Nonzero exits
        </label>
        {filters !== initial && (
          <button className="btn btn-sm" onClick={() => filter(initial)}>
            Reset
          </button>
        )}
      </div>
      <div className="review-heading list-info">
        <span role="status">
          {rows
            ? rows.length
              ? "Page " + (pages.length + 1) + " · Newest first"
              : "No matching records"
            : error
              ? ""
              : "Loading records…"}
        </span>
        <div className="actions">
          <IconButton
            label="Newer records"
            disabled={!before || !rows}
            onClick={() => {
              if (pages.length === 1) filter(filters);
              else setPages(pages.slice(0, -1));
            }}
          >
            <ChevronLeft size={15} />
          </IconButton>
          <IconButton
            label="Older records"
            disabled={!rows || rows.length <= pageSize}
            onClick={() => rows && setPages([...pages, rows[pageSize - 1].id])}
          >
            <ChevronRight size={15} />
          </IconButton>
        </div>
      </div>
      {error && (
        <p role="alert" className="error-banner">
          {error}
        </p>
      )}
      {rows?.slice(0, pageSize).map((r) => (
        <button key={r.id} className="audit-row" onClick={() => open(r.id)}>
          <span className="mono">#{r.id}</span>
          <span>
            <strong>{r.tool_name.replaceAll("_", " ")}</strong>
            <small title={r.command_line}>{r.command_line}</small>
            <small title={r.timestamp_utc}>
              {r.evidence_id || "Case"} · {r.initiator} · {timestamp(r.timestamp_utc)}
            </small>
          </span>
          <span className={r.exit_code ? "warn" : ""}>
            Exit {r.exit_code}
            <small>{r.duration_ms} ms</small>
          </span>
          <ChevronRight size={15} />
        </button>
      ))}
    </section>
  );
}
