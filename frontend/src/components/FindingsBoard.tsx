import { lazy, Suspense, useState } from "react";
import { Check, Download, RotateCcw, Search, X } from "lucide-react";
import { getExportUrl, updateFindingStatus } from "../api/client";
import type { CaseSummary, Finding, FindingStatus, ReviewReplay } from "../api/types";
import { Disclosure, timestamp } from "./Workspace";

const CitationChecks = lazy(async () => ({
  default: (await import("./CitationChecks")).CitationChecks,
}));
const SavedComparison = lazy(async () => ({
  default: (await import("./CitationChecks")).SavedComparison,
}));

const decisions = { verified: "Verify", rejected: "Reject", unverified: "Reset" };
const statuses = ["all", "unverified", "verified", "rejected"] as const;
const icons = { verified: Check, rejected: X, unverified: RotateCcw };

// The same finding can appear on the board and in several citation drawers.
export function useFindingReviews(caseName: string, refresh: () => void) {
  const [drafts, setDrafts] = useState<Record<number, string>>({});
  const [pending, setPending] = useState<Record<number, ReviewReplay[] | null>>({});
  function stage(id: number, links: ReviewReplay[] | null) {
    setPending((old) => ({ ...old, [id]: links }));
  }
  const [busy, setBusy] = useState<number>();
  const [feedback, setFeedback] = useState<{ id: number; error?: string; message?: string }>();
  function edit(id: number, note: string) {
    setDrafts((old) => ({ ...old, [id]: note }));
    if (feedback?.id === id) setFeedback(undefined);
  }
  async function save(f: Finding, status: FindingStatus) {
    if (busy != null || pending[f.id] === null) return;
    const note = drafts[f.id] || "";
    setBusy(f.id);
    setFeedback(undefined);
    try {
      await updateFindingStatus(
        caseName,
        f.id,
        status,
        note,
        pending[f.id]?.map((link) => link.replay_id),
      );
      stage(f.id, []);
      setDrafts((old) => ({ ...old, [f.id]: "" }));
      await refresh();
      setFeedback({
        id: f.id,
        message: status === f.status ? "Note saved" : "Finding #" + f.id + " · " + status,
      });
    } catch (e) {
      setFeedback({ id: f.id, error: String(e) });
    } finally {
      setBusy(undefined);
    }
  }
  return { caseName, refresh, pending, stage, drafts, busy, feedback, edit, save };
}
type Reviews = ReturnType<typeof useFindingReviews>;
type ItemProps = {
  finding: Finding;
  reviews: Reviews;
  open: (id: number) => void;
  current?: number;
  replay?: ReviewReplay;
  coverage?: CaseSummary["coverage"];
};

export function FindingReview({ finding: f, reviews, open, current, coverage, replay }: ItemProps) {
  const pending = reviews.pending[f.id];
  const locked = pending === null || reviews.busy != null;
  const note = reviews.drafts[f.id] || "";
  const feedback = reviews.feedback?.id === f.id ? reviews.feedback : undefined;
  return (
    <section className="finding-review">
      <div className="actions finding-meta">
        <span className="mono">Finding #{f.id}</span>
        <span className={"badge badge-" + f.status}>{f.status}</span>
        {f.sources?.length ? <span>{f.sources.join(" · ")}</span> : null}
      </div>
      <h3>{f.title}</h3>
      <dl>
        <dt>Observation</dt>
        <dd>{f.observation}</dd>
        <dt>Assessment</dt>
        <dd>{f.assessment}</dd>
      </dl>
      <div className="actions references">
        <span className="muted">{f.audit_ids.length ? "Evidence" : "No citations"}</span>
        {f.audit_ids.map((id) => (
          <button
            className="audit-chip"
            key={id}
            aria-current={current === id ? "true" : undefined}
            disabled={current === id}
            onClick={() => open(id)}
          >
            Audit #{id}
          </button>
        ))}
      </div>
      {Object.keys(f.artifact_ref || {}).length > 0 && (
        <Disclosure title="Artifact reference">
          <pre className="pre-box">{JSON.stringify(f.artifact_ref, null, 2)}</pre>
        </Disclosure>
      )}
      {coverage && f.audit_ids.length > 0 && (
        <Suspense fallback={<span className="muted">Loading review…</span>}>
          <CitationChecks
            key={f.audit_ids.join(",")}
            caseName={reviews.caseName}
            ids={f.audit_ids}
            disabled={reviews.busy != null}
            stage={(links) => reviews.stage(f.id, links)}
            coverage={coverage}
            open={open}
            refresh={reviews.refresh}
          />
        </Suspense>
      )}
      {replay && !pending?.some((item) => item.replay_id === replay.replay_id) && (
        <button
          className="btn btn-sm"
          disabled={locked}
          onClick={() =>
            reviews.stage(f.id, [
              ...(pending ?? []).filter((item) => item.original_id !== replay.original_id),
              replay,
            ])
          }
        >
          {pending?.some((item) => item.original_id === replay.original_id)
            ? "Replace attached replay with"
            : "Attach replay"}{" "}
          #{replay.replay_id}
        </button>
      )}
      {!!pending?.length && (
        <div className="actions review-links">
          <span className="muted">Saving with this review</span>
          {pending.map((link) => (
            <button
              key={link.replay_id}
              className="audit-chip"
              onClick={() => open(link.replay_id)}
            >
              Replay #{link.replay_id} · {link.matches ? "matched" : "changed"}
            </button>
          ))}
          <button className="btn btn-sm" disabled={locked} onClick={() => reviews.stage(f.id, [])}>
            Detach all
          </button>
        </div>
      )}
      <textarea
        aria-label={"Review note for finding " + f.id}
        rows={2}
        className="textarea"
        disabled={reviews.busy === f.id}
        placeholder="Analyst note or limitations"
        value={note}
        onChange={(e) => reviews.edit(f.id, e.target.value)}
      />
      <div className="actions decisions">
        <button
          className="btn btn-sm"
          disabled={locked || !note.trim()}
          onClick={() => void reviews.save(f, f.status)}
        >
          Save note
        </button>
        {statuses.slice(1).map((status) => {
          if (status === "all" || status === f.status) return null;
          const Icon = icons[status];
          return (
            <button
              className="btn btn-sm"
              key={status}
              disabled={locked}
              onClick={() => void reviews.save(f, status)}
            >
              <Icon size={13} />
              {decisions[status]}
            </button>
          );
        })}
      </div>
      {feedback?.error && (
        <p className="error-banner" role="alert">
          {feedback.error}
        </p>
      )}
      {feedback?.message && (
        <p className="muted" role="status">
          {feedback.message}
        </p>
      )}
      {f.reviews.length > 0 && (
        <details className="review-history" open={!!feedback?.message}>
          <summary>Review history · {f.reviews.length}</summary>
          {f.reviews.map((r, i) => (
            <div key={f.reviews.length - i}>
              <span className="muted" title={r.timestamp_utc}>
                {timestamp(r.timestamp_utc)} · {r.status}
              </span>
              {r.note && <p>{r.note}</p>}
              {r.replays?.map((link) => (
                <div className="actions review-links" key={link.replay_id}>
                  <button
                    className="audit-chip"
                    disabled={current === link.original_id}
                    onClick={() => open(link.original_id)}
                  >
                    Audit #{link.original_id}
                  </button>
                  <span aria-hidden="true">→</span>
                  <button
                    className="audit-chip"
                    disabled={current === link.replay_id}
                    onClick={() => open(link.replay_id)}
                  >
                    Replay #{link.replay_id}
                  </button>
                  <span className={link.matches ? "muted" : "warn"}>
                    {link.matches ? "Matched at review" : "Changed at review"}
                  </span>
                  <Suspense fallback={<span className="muted">Loading review…</span>}>
                    <SavedComparison
                      caseName={reviews.caseName}
                      finding={f.id}
                      replay={link.replay_id}
                    />
                  </Suspense>
                </div>
              ))}
            </div>
          ))}
        </details>
      )}
    </section>
  );
}

export function FindingsBoard({
  caseName,
  findings,
  coverage,
  reviews,
  onSelectAuditId,
}: {
  caseName: string;
  findings: Finding[];
  coverage: CaseSummary["coverage"];
  reviews: Reviews;
  onSelectAuditId: (id: number) => void;
}) {
  const [filter, setFilter] = useState<(typeof statuses)[number]>("all");
  const [search, setSearch] = useState("");
  const [exporting, setExporting] = useState(false);
  const [include, setInclude] = useState(false);
  const q = search.trim().toLowerCase();
  const matching = findings.filter(
    (f) =>
      !q ||
      [
        "#" + f.id,
        f.title,
        f.observation,
        f.assessment,
        ...(f.sources || []),
        ...f.reviews.map((r) => r.note),
      ]
        .join(" ")
        .toLowerCase()
        .includes(q),
  );
  const visible = matching.filter((f) => filter === "all" || f.status === filter);
  const count = findings.filter(
    (f) => f.status === "verified" || (include && f.status === "unverified"),
  ).length;
  return (
    <section className="review-page">
      <div className="review-heading">
        <h2>Findings</h2>
        <button
          className="btn btn-sm"
          aria-expanded={exporting}
          onClick={() => setExporting(!exporting)}
        >
          <Download size={14} />
          Export case report
        </button>
      </div>
      {exporting && (
        <div className="file-options">
          <p>
            {count} of {findings.length} findings across the case · Rejected findings excluded
          </p>
          <label>
            <input
              type="checkbox"
              checked={include}
              onChange={(e) => setInclude(e.target.checked)}
            />{" "}
            Include unverified leads
          </label>
          <div className="actions">
            {(["markdown", "json", "reproduce"] as const).map((fmt, i) => (
              <a
                key={fmt}
                className="btn btn-sm"
                href={getExportUrl(caseName, fmt, include)}
                download={caseName + ["_report.md", "_report.json", "_reproduce.sh"][i]}
              >
                {["Markdown", "JSON", "Reproduction script"][i]}
              </a>
            ))}
          </div>
        </div>
      )}
      <label className="review-search">
        <Search size={15} />
        <input
          type="search"
          className="input"
          aria-label="Search findings"
          placeholder="Search findings, sources or review notes"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </label>
      <div className="segmented review-status">
        {statuses.map((status) => (
          <button key={status} aria-pressed={filter === status} onClick={() => setFilter(status)}>
            {status} ·{" "}
            {status === "all"
              ? matching.length
              : matching.filter((f) => f.status === status).length}
          </button>
        ))}
      </div>
      {reviews.feedback?.message && !visible.some((f) => f.id === reviews.feedback?.id) && (
        <p role="status" className="muted">
          {reviews.feedback.message}
        </p>
      )}
      {!visible.length && (
        <p className="muted">
          {findings.length
            ? "No findings match these filters."
            : "No findings recorded for this case."}
        </p>
      )}
      {visible.map((f) => (
        <FindingReview
          key={f.id}
          finding={f}
          coverage={coverage}
          reviews={reviews}
          open={onSelectAuditId}
        />
      ))}
    </section>
  );
}
