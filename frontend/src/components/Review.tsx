import { useState, useEffect, useRef, useLayoutEffect } from "react";
import { caseRequest } from "../api/client";
import type { Citation, Finding, CaseSummary } from "../api/types";

import { ArrowLeft, Bookmark } from "lucide-react";
import { FindingReview, type useFindingReviews } from "./FindingsBoard";
import { CopyValue, timestamp } from "./Workspace";

export function Coverage({
  report,
  open,
}: {
  report: CaseSummary["coverage"];
  open: (id: number) => void;
}) {
  const [filter, setFilter] = useState("all");
  const { sources, intake_errors } = report;
  const indexed = sources.filter((s) => s.rows !== null);
  const missing = sources.filter((s) => s.rows === null);
  const pending = indexed.filter((s) => !s.last_query);
  const rows =
    filter === "missing"
      ? missing
      : filter === "pending"
        ? pending
        : filter === "indexed"
          ? indexed
          : [...indexed, ...missing];
  return (
    <section className="review-page">
      <div className="review-heading">
        <h2>Artifact coverage</h2>
        <span className="muted">Entire case</span>
      </div>
      <div className="review-heading">
        <strong>
          {indexed.length} of {sources.length} tables indexed
        </strong>
        <select
          aria-label="Coverage filter"
          className="select"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        >
          <option value="all">All tables</option>
          <option value="indexed">Indexed · {indexed.length}</option>
          <option value="pending">Indexed without a tracked query · {pending.length}</option>
          <option value="missing">Not indexed · {missing.length}</option>
        </select>
      </div>
      {intake_errors.length > 0 && (
        <div className="actions intake-exits">
          Nonzero intake exits{" "}
          {intake_errors.map((id) => (
            <button className="audit-chip" key={id} onClick={() => open(id)}>
              #{id}
            </button>
          ))}
        </div>
      )}
      <p className="muted">
        A tracked query may cover only a sample. An unavailable index cannot establish that evidence
        is absent.
      </p>
      <table className="coverage-list">
        <thead>
          <tr>
            <th>Table</th>
            <th>Rows</th>
            <th>Last tracked query</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((s) => (
            <tr key={s.table}>
              <td className="mono">{s.table}</td>
              <td>
                {s.rows === null ? (
                  <span className="muted">Not indexed</span>
                ) : (
                  s.rows.toLocaleString()
                )}
              </td>
              <td>
                {s.last_query ? (
                  <button className="audit-chip" onClick={() => open(s.last_query!)}>
                    audit #{s.last_query}
                  </button>
                ) : (
                  <span className="muted">{s.rows === null ? "—" : "None recorded"}</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <p className="muted">No tables match this filter.</p>}
    </section>
  );
}

function Result({
  data,
  highlight,
  focus,
}: {
  data: unknown;
  highlight: string;
  focus?: (target: import("./Files").Target) => void;
}) {
  function mark(text: string) {
    if (!highlight) return text;
    const parts = text.split(highlight);
    return parts.map((part, i) => (
      <span key={i}>
        {i > 0 && <mark>{highlight}</mark>}
        {part}
      </span>
    ));
  }
  const value = data as {
    columns?: string[];
    rows?: unknown[][];
    truncated?: boolean;
    content?: string;
  };
  if (!value)
    return (
      <p className="muted">
        No saved result. Use the original file or reproduce a supported operation below.
      </p>
    );
  if (Array.isArray(value.columns) && Array.isArray(value.rows) && value.rows.every(Array.isArray))
    return (
      <>
        {value.truncated && (
          <p className="error-banner">Result truncated at the original row limit.</p>
        )}
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                {value.columns.map((c, i) => (
                  <th key={i}>{c}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {value.rows.map((row, i) => (
                <tr key={i}>
                  {row.map((v, j) => {
                    const pid = Number(row[value.columns!.indexOf("partition_id")]);
                    const inode = row[value.columns!.indexOf("inode")];
                    if (
                      focus &&
                      value.columns![j] === "name" &&
                      pid &&
                      inode != null &&
                      typeof v === "string"
                    )
                      return (
                        <td key={j}>
                          <button
                            className="fold"
                            onClick={() =>
                              focus({ partition_id: pid, inode: String(inode), name: v })
                            }
                          >
                            {mark(v)}
                          </button>
                        </td>
                      );
                    return <td key={j}>{mark(String(v))}</td>;
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted">
          {value.rows.length} {value.rows.length === 1 ? "row" : "rows"} returned
        </p>
      </>
    );
  return (
    <pre className="pre-box">
      {mark(typeof value.content === "string" ? value.content : JSON.stringify(data, null, 2))}
    </pre>
  );
}

export function Review({
  caseName,
  id,
  findings,
  reviews,
  back,
  close,
  refresh,
  select,
  focus,
}: {
  focus: (id: number | import("./Files").Target) => void;
  caseName: string;
  id: number;
  findings: Finding[];
  reviews: ReturnType<typeof useFindingReviews>;
  back?: () => void;
  close: () => void;
  refresh: () => void;
  select: (id: number) => void;
}) {
  const [citation, setCitation] = useState<Citation>();
  const [tag, setTag] = useState("");
  const [highlight, setHighlight] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [comparison, setComparison] = useState<{
    matches: boolean;
    result: { audit_id: number };
  }>();
  const dialog = useRef<HTMLDialogElement>(null);
  const [bookmarked, setBookmarked] = useState(false);
  const path = "audit/" + id;
  useLayoutEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  useEffect(() => {
    void caseRequest<Citation>(caseName, path)
      .then(setCitation)
      .catch((e) => setError(e.message));
  }, [caseName, path]);
  async function action(fn: () => Promise<void>) {
    setError("");
    setBusy(true);
    try {
      await fn();
      refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  const entry = citation?.entry;
  const linked = findings.filter((f) => f.audit_ids.includes(id));
  return (
    <dialog
      ref={dialog}
      className="modal-backdrop review-backdrop"
      aria-label="Review evidence"
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) close();
      }}
    >
      <aside className="drawer">
        <header className="review-heading">
          {back && (
            <button className="btn btn-sm" onClick={back}>
              <ArrowLeft size={14} />
              Back
            </button>
          )}
          <h2>Audit #{id}</h2>
          <button className="btn btn-sm" onClick={close}>
            Close
          </button>
        </header>
        {error && (
          <div role="alert" className="error-banner">
            {error}
          </div>
        )}
        {!entry && !error && <p>Loading evidence…</p>}
        {entry && citation && (
          <>
            <h3>{entry.tool_name.replaceAll("_", " ")}</h3>
            <div className="muted" title={entry.timestamp_utc}>
              {entry.evidence_id || "Case"} · {entry.initiator} · {timestamp(entry.timestamp_utc)} ·{" "}
              {entry.duration_ms} ms ·{" "}
              <span className={entry.exit_code ? "warn" : ""}>Exit {entry.exit_code}</span>
            </div>
            <pre className="pre-box recorded-command">{entry.command_line}</pre>
            <div className="actions">
              {linked.length > 0 && (
                <button
                  className="btn btn-sm"
                  onClick={() =>
                    dialog.current
                      ?.querySelector(".finding-review")
                      ?.scrollIntoView({ block: "start" })
                  }
                >
                  Linked findings · {linked.length}
                </button>
              )}
              {citation.file_id && (
                <button className="btn btn-sm" onClick={() => focus(citation.file_id!)}>
                  Inspect file
                </button>
              )}
              {citation.replayable && (
                <button
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={() =>
                    void action(async () => {
                      setComparison(undefined);
                      setComparison(await caseRequest(caseName, path + "/reproduce", "POST"));
                    })
                  }
                >
                  Re-run read-only check
                </button>
              )}
            </div>
            <details className="audit-info">
              <summary>Output hash and bookmark</summary>
              <div>Output SHA-256</div>
              <CopyValue value={entry.output_sha256} label="output SHA-256" />
              <form
                className="actions"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (busy || !tag.trim()) return;
                  void action(async () => {
                    await caseRequest(caseName, "bookmarks", "POST", {
                      kind: "audit",
                      label: tag.trim(),
                      audit_id: id,
                    });
                    setTag("");
                    setBookmarked(true);
                  });
                }}
              >
                <input
                  className="input"
                  aria-label="Bookmark label"
                  placeholder="Bookmark label"
                  maxLength={160}
                  value={tag}
                  onChange={(e) => {
                    setBookmarked(false);
                    setTag(e.target.value);
                  }}
                />
                <button className="btn btn-sm" disabled={busy || !tag.trim()}>
                  <Bookmark size={14} />
                  Bookmark audit
                </button>
                {bookmarked && <span role="status">Saved</span>}
              </form>
            </details>
            {busy && <p role="status">Working…</p>}
            <div className="review-heading">
              <h3>Recorded result</h3>
              {citation.hash_matches === true && (
                <span className="success">Saved result matches audit hash</span>
              )}
            </div>
            {citation.hash_matches === false && (
              <div role="alert" className="error-banner">
                Saved result differs from the audited hash. Reproduce this check before relying on
                it.
              </div>
            )}
            {citation.result != null && (
              <input
                className="input highlight-input"
                aria-label="Highlight exact text"
                placeholder="Highlight exact text"
                value={highlight}
                onChange={(e) => setHighlight(e.target.value)}
              />
            )}
            <Result highlight={highlight} data={citation.result} focus={focus} />
            {citation.file_id && (
              <a
                className="btn btn-sm"
                download
                href={
                  "/api/cases/" +
                  encodeURIComponent(caseName) +
                  "/extracted/" +
                  citation.file_id +
                  "/raw"
                }
              >
                Download original extraction
              </a>
            )}
            {comparison && (
              <>
                <h4 role="status" className={comparison.matches ? "success" : "warn"}>
                  {comparison.matches ? "Output hash matched" : "Output hash changed"} ·{" "}
                  <button className="audit-chip" onClick={() => select(comparison.result.audit_id)}>
                    Audit #{comparison.result.audit_id}
                  </button>
                </h4>
                <Result highlight={highlight} data={comparison.result} focus={focus} />
              </>
            )}
            {linked.map((f) => (
              <FindingReview key={f.id} finding={f} current={id} reviews={reviews} open={select} />
            ))}
          </>
        )}
      </aside>
    </dialog>
  );
}
