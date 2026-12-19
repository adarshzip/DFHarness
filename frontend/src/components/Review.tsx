import { useState, useEffect } from "react";
import { caseRequest, updateFindingStatus } from "../api/client";
import type { Citation, Finding, FindingStatus, CaseSummary } from "../api/types";

export function Coverage({
  report,
  open,
}: {
  report: CaseSummary["coverage"];
  open: (id: number) => void;
}) {
  return (
    <section className="panel-card">
      <h3>Artifact coverage</h3>
      <p className="muted">
        A query reference records activity. Review scope depends on the query. Older queries may be
        untracked. An unavailable index does not establish absence.
      </p>
      {report.intake_errors.length > 0 && (
        <details className="error-banner">
          <summary>
            {report.intake_errors.length} intake commands returned a nonzero exit code
          </summary>
          {report.intake_errors.map((id) => (
            <button key={id} className="audit-chip" onClick={() => open(id)}>
              #{id}
            </button>
          ))}
        </details>
      )}
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Source</th>
              <th>Indexed rows</th>
              <th>Latest tracked query</th>
            </tr>
          </thead>
          <tbody>
            {report.sources.map((s) => (
              <tr key={s.table}>
                <td className="mono">{s.table}</td>
                <td>{s.rows?.toLocaleString() ?? "Not indexed"}</td>
                <td>
                  {s.last_query ? (
                    <button className="audit-chip" onClick={() => open(s.last_query!)}>
                      audit #{s.last_query}
                    </button>
                  ) : (
                    "No recorded query"
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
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
        <p className="muted">{value.rows.length} returned rows</p>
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
  close,
  refresh,
  select,
  focus,
}: {
  focus: (id: number | import("./Files").Target) => void;
  caseName: string;
  id: number;
  findings: Finding[];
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
  const [notes, setNotes] = useState<Record<number, string>>({});
  const path = "audit/" + id;
  useEffect(() => {
    const escape = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [close]);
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
  function review(f: Finding, status: FindingStatus) {
    void action(async () => {
      await updateFindingStatus(caseName, f.id, status, notes[f.id] || "");
      setNotes((n) => ({ ...n, [f.id]: "" }));
    });
  }
  const entry = citation?.entry;
  return (
    <div className="modal-backdrop review-backdrop" onClick={close}>
      <aside
        className="drawer"
        role="dialog"
        aria-label="Review evidence"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="panel-header">
          <h3>Audit #{id} · Evidence review</h3>
          <button className="btn" onClick={close}>
            Close
          </button>
        </header>
        {error && <div className="error-banner">{error}</div>}
        {!entry && !error && <p>Loading evidence…</p>}
        {entry && citation && (
          <>
            <div className="muted mono">
              {entry.evidence_id || "Case"} · {entry.timestamp_utc} · {entry.initiator} · exit{" "}
              {entry.exit_code}
            </div>
            <pre className="pre-box">{entry.command_line}</pre>
            <div className="mono muted">Output SHA-256 · {entry.output_sha256}</div>
            <div className="actions">
              <input
                className="input"
                placeholder="Bookmark tags"
                maxLength={160}
                value={tag}
                onChange={(e) => setTag(e.target.value)}
              />
              <button
                className="btn"
                disabled={!tag.trim() || busy}
                onClick={() =>
                  void action(async () => {
                    await caseRequest(caseName, "bookmarks", "POST", {
                      kind: "audit",
                      label: tag.trim(),
                      audit_id: id,
                    });
                    setTag("");
                  })
                }
              >
                Bookmark audit
              </button>
              {citation.file_id && (
                <button className="btn" onClick={() => focus(citation.file_id!)}>
                  Inspect file
                </button>
              )}
            </div>
            <h4>Recorded result</h4>
            {citation.hash_matches === false && (
              <div className="error-banner">
                Saved result differs from the audited hash. Reproduce this check before relying on
                it.
              </div>
            )}
            {citation.hash_matches === true && (
              <p className="muted">Saved result matches the audited SHA-256.</p>
            )}
            <input
              className="input"
              placeholder="Highlight exact text"
              value={highlight}
              onChange={(e) => setHighlight(e.target.value)}
            />
            <Result highlight={highlight} data={citation.result} focus={focus} />
            <div className="actions">
              {citation.file_id && (
                <a
                  className="btn"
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
              {citation.replayable && (
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() =>
                    void action(async () =>
                      setComparison(await caseRequest(caseName, path + "/reproduce", "POST")),
                    )
                  }
                >
                  Re-run read-only check
                </button>
              )}
            </div>
            {comparison && (
              <>
                <h4>
                  {comparison.matches ? "Output hash matched" : "Output hash changed"} ·{" "}
                  <button className="audit-chip" onClick={() => select(comparison.result.audit_id)}>
                    audit #{comparison.result.audit_id}
                  </button>
                </h4>
                <Result highlight={highlight} data={comparison.result} />
              </>
            )}
            {findings
              .filter((f) => f.audit_ids.includes(id))
              .map((f) => (
                <section className="panel-card" key={f.id}>
                  <strong>
                    Finding #{f.id} · {f.title}
                  </strong>{" "}
                  <span className={"badge badge-" + f.status}>{f.status}</span>
                  <p>
                    <b>Observation</b> {f.observation}
                  </p>
                  <p>
                    <b>Assessment</b> {f.assessment}
                  </p>
                  <pre className="pre-box">{JSON.stringify(f.artifact_ref, null, 2)}</pre>
                  {f.audit_ids.map((a) => (
                    <button
                      key={a}
                      disabled={a === id}
                      className="audit-chip"
                      onClick={() => select(a)}
                    >
                      audit #{a}
                    </button>
                  ))}
                  <p className="muted">
                    A matching result alone does not establish the assessment. Review all citations
                    before verifying.
                  </p>
                  <textarea
                    className="textarea"
                    placeholder="Analyst note or limitations"
                    value={notes[f.id] || ""}
                    onChange={(e) => setNotes({ ...notes, [f.id]: e.target.value })}
                  />
                  <div className="actions">
                    <button
                      className="btn"
                      disabled={busy || !notes[f.id]?.trim()}
                      onClick={() => review(f, f.status)}
                    >
                      Save note
                    </button>
                    {(["verified", "rejected", "unverified"] as const).map(
                      (status, i) =>
                        status !== f.status && (
                          <button
                            key={status}
                            className="btn"
                            disabled={busy}
                            onClick={() => review(f, status)}
                          >
                            {["Verify", "Reject", "Reset"][i]}
                          </button>
                        ),
                    )}
                  </div>
                  {f.reviews.map((r, i) => (
                    <p key={i}>
                      <span className="mono muted">
                        {r.timestamp_utc} · {r.status}
                      </span>{" "}
                      {r.note}
                    </p>
                  ))}
                </section>
              ))}
          </>
        )}
      </aside>
    </div>
  );
}
