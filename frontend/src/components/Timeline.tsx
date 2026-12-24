import { TimelineRecord, TimelineClock } from "./TimelineRecord";
import { useEffect, useRef, useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import type { CaseSummary } from "../api/types";
import { caseRequest } from "../api/client";
import type { Target } from "./Files";
import { IconButton } from "./Workspace";

const sources: Record<string, string> = {
  filesystem_entries: "Filesystem",
  mft_entries: "MFT",
  usn_journal: "USN journal",
  evtx_records: "Event logs",
  registry_entries: "Registry",
  prefetch_timeline: "Prefetch",
  lnk_entries: "Shortcuts",
  jumplist_entries: "Jump Lists",
  browser_history: "Last visits by URL",
  browser_visits: "Browser visits",
  mail_messages: "Email",
  outlook_items: "Other Outlook items",
  windows_activity: "Windows activity",
  srum_network_usage: "Network usage (SRUM)",
  srum_network_connections: "Connections (SRUM)",
  srum_app_usage: "App resources (SRUM)",
  srum_app_timeline: "App activity (SRUM)",
  browser_downloads: "Downloads",
};
const initial = {
  start_utc: "",
  end_utc: "",
  search: "",
  evidence_id: "",
  partition: "",
  source: "",
  newest: true,
};
type Filters = typeof initial;
type EventRow = {
  time_utc: string;
  evidence_id: string;
  partition_id: number;
  event: string;
  field: string;
  source: string;
  reference: string;
  detail: string;
  original: string;
  inode: string | null;
  mode: string | null;
};
type Page = {
  audit_id: number;
  events: EventRow[];
  truncated: boolean;
  included: string[];
  skipped: string[];
};
const size = 50;
export function around(time: string) {
  const center = Date.parse(time);
  const shift = (minutes: number) => new Date(center + minutes * 60000).toISOString().slice(0, 23);
  return { ...initial, start_utc: shift(-5), end_utc: shift(5), newest: false };
}

export function Timeline({
  caseName,
  summary,
  open,
  focus,
  refresh,
}: {
  caseName: string;
  summary: CaseSummary;
  open: (id: number) => void;
  focus: (target: Target) => void;
  refresh: () => void;
}) {
  const [filters, setFilters] = useState(initial);
  const [page, setPage] = useState<Page>();
  const [offset, setOffset] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [prior, setPrior] = useState<{ filters: Filters; offset: number }>();
  const started = useRef(false);
  const root = useRef<HTMLElement>(null);
  const available = Object.keys(sources).filter((k) => k in summary.artifact_tables);
  async function load(next: Filters, skip = 0) {
    setFilters(next);
    setBusy(true);
    setPage(undefined);
    setError("");
    setOffset(skip);
    root.current?.closest(".pane-body")?.scrollTo(0, 0);
    try {
      const { partition, ...fields } = next;
      const result = await caseRequest<Page>(caseName, "timeline", "POST", {
        ...fields,
        partition_id: partition ? Number(partition) : null,
        offset: skip,
        limit: size,
      });
      setPage(result);
      refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    if (!started.current && available.length) {
      started.current = true;
      void load(initial);
    }
  }, [available.length]);
  function change(patch: Partial<Filters>) {
    setFilters({ ...filters, ...patch });
    setError("");
    setPage(undefined);
    setPrior(undefined);
  }
  if (!available.length)
    return <p className="muted">No supported timestamp tables are indexed for this case.</p>;
  return (
    <section className="timeline" ref={root}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void load(filters);
        }}
      >
        <fieldset disabled={busy}>
          <label>
            From · UTC
            <input
              type="datetime-local"
              step="0.001"
              className="input"
              value={filters.start_utc}
              onChange={(e) => change({ start_utc: e.target.value })}
            />
          </label>
          <label>
            Through · UTC
            <input
              type="datetime-local"
              step="0.001"
              className="input"
              value={filters.end_utc}
              onChange={(e) => change({ end_utc: e.target.value })}
            />
          </label>
          <label>
            Evidence
            <select
              className="select"
              value={filters.evidence_id}
              onChange={(e) => change({ evidence_id: e.target.value, partition: "" })}
            >
              <option value="">All devices</option>
              {summary.evidence.map((s) => (
                <option key={s.evidence_id} value={s.evidence_id}>
                  {s.evidence_id} · {s.label}
                </option>
              ))}
            </select>
          </label>
          <label>
            Volume
            <select
              className="select"
              value={filters.partition}
              onChange={(e) => change({ partition: e.target.value })}
            >
              <option value="">All volumes</option>
              {summary.partitions
                .filter((p) => !filters.evidence_id || p.evidence_id === filters.evidence_id)
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.evidence_id} · P{p.id} · {p.fs_type}
                    {p.slot === "unlisted" ? " · Unlisted" : ""}
                  </option>
                ))}
            </select>
          </label>
          <label>
            Artifact
            <select
              className="select"
              value={filters.source}
              onChange={(e) => change({ source: e.target.value })}
            >
              <option value="">All artifacts</option>
              {available.map((k) => (
                <option key={k} value={k}>
                  {sources[k]}
                </option>
              ))}
            </select>
          </label>
          <label>
            Order
            <select
              className="select"
              value={filters.newest ? "desc" : "asc"}
              onChange={(e) => change({ newest: e.target.value === "desc" })}
            >
              <option value="desc">Newest first</option>
              <option value="asc">Oldest first</option>
            </select>
          </label>
          <div className="tl-search">
            <input
              aria-label="Search events"
              className="input"
              type="search"
              placeholder="Path, event, record ID…"
              maxLength={512}
              value={filters.search}
              onChange={(e) => change({ search: e.target.value })}
            />
            <button className="btn btn-primary">Apply</button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setPrior(undefined);
                void load(initial);
              }}
            >
              Reset
            </button>
          </div>
        </fieldset>
      </form>
      {prior && (
        <button
          disabled={busy}
          className="btn"
          onClick={() => {
            void load(prior.filters, prior.offset);
            setPrior(undefined);
          }}
        >
          ← Return to previous view
        </button>
      )}
      {busy && <p role="status">Reading indexed timestamps…</p>}
      {error && (
        <p className="error-banner" role="alert">
          {error}
        </p>
      )}
      {page && (
        <>
          <div className="tl-nav">
            <span>
              {page.events.length
                ? "Events " + (offset + 1) + "–" + (offset + page.events.length)
                : "No matching events"}
            </span>
            <button className="audit-chip" onClick={() => open(page.audit_id)}>
              #{page.audit_id}
            </button>
            <IconButton
              label="Previous events"
              disabled={!offset}
              onClick={() => void load(filters, offset - size)}
            >
              <ChevronLeft size={16} />
            </IconButton>
            <IconButton
              label="Next events"
              disabled={!page.truncated}
              onClick={() => void load(filters, offset + size)}
            >
              <ChevronRight size={16} />
            </IconButton>
          </div>
          {page.skipped.length > 0 && (
            <p className="notice">
              Missing timestamp or source columns in {page.skipped.join(", ")}.
            </p>
          )}
          {page.events.map((row, i) => {
            const date = row.time_utc.slice(0, 10);
            const file =
              row.source === "filesystem_entries" &&
              row.mode?.startsWith("r/r") &&
              row.inode &&
              row.detail;
            return (
              <div key={i}>
                {date !== page.events[i - 1]?.time_utc.slice(0, 10) && <h3>{date} · UTC</h3>}
                <details className="tl-event">
                  <summary>
                    <time dateTime={row.time_utc}>{row.time_utc.slice(11, 19)}</time>
                    <span>
                      {row.evidence_id} · P{row.partition_id}
                    </span>
                    <strong>{row.event}</strong>
                    <span className="tl-detail">
                      {row.detail || row.reference || sources[row.source]}
                    </span>
                  </summary>
                  <div className="tl-info">
                    <div>
                      {row.source}.{row.field} · {row.original}
                    </div>
                    <div>
                      {row.time_utc}
                      {row.reference && " · " + row.reference}
                    </div>
                    <div>{row.detail}</div>
                    <TimelineClock />
                    <div className="tl-actions">
                      <TimelineRecord
                        caseName={caseName}
                        open={open}
                        refresh={refresh}
                        audit={page.audit_id}
                        index={i}
                      />
                      {file && (
                        <button
                          className="btn btn-sm"
                          onClick={() =>
                            focus({
                              partition_id: row.partition_id,
                              name: row.detail,
                              inode: row.inode!,
                            })
                          }
                        >
                          Inspect file
                        </button>
                      )}
                      <button
                        className="btn btn-sm"
                        onClick={() => {
                          setPrior({ filters, offset });
                          void load(around(row.time_utc));
                        }}
                      >
                        All devices ±5 min
                      </button>
                    </div>
                  </div>
                </details>
              </div>
            );
          })}
        </>
      )}
    </section>
  );
}
