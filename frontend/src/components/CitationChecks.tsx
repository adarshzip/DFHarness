import { useEffect, useRef, useState } from "react";
import { caseRequest } from "../api/client";
import type { CaseSummary, ReviewReplay } from "../api/types";
import { TimelineClock, TimelineRecord, type RecordActions } from "./TimelineRecord";
import { ResultValue } from "./ResultValue";

type Coverage = CaseSummary["coverage"];
type Page = {
  offset: number;
  count: number;
  minimum_rows: number;
  truncated: boolean;
  sql_limited?: boolean;
  columns: string[];
  more_columns: boolean;
  records: {
    position: number;
    values: (string | null)[];
    differences: number[];
    clipped: boolean;
  }[];
};
type Check = {
  tool: string;
  integrity: boolean | null;
  status: "matched" | "changed" | "manual" | "untrusted";
  saved?: Page;
  current?: Page;
  changed_positions?: number;
  replay_id?: number;
  tables?: string[];
  skipped?: string[];
  import_limitations?: string[];
  query?: Record<string, unknown>;
  imports?:
    | (Coverage["partitions"][number]["imports"][number] & {
        evidence_id: string;
        partition_id: number;
      })[]
    | null;
};
type Item = { id: number; data?: Check; error?: string };
const labels = {
  matched: "Output matched",
  changed: "Output changed",
  manual: "Review manually",
  untrusted: "Saved result unavailable or unverified",
};

const eventLabels: Record<string, string> = {
  evidence_id: "Evidence",
  partition_id: "Partition",
  source: "Table",
  field: "Time field",
  original: "Indexed time",
  time_utc: "Timeline UTC",
  event: "Event",
  reference: "Reference",
  detail: "Details",
  inode: "Inode",
  mode: "Mode",
};

function Preview({
  page,
  title,
  lookup,
}: {
  page: Page;
  title: string;
  lookup?: RecordActions & { audit: number };
}) {
  return (
    <div className="check-preview">
      <strong>{title}</strong> · {page.count} {page.count === 1 ? "row" : "rows"}
      {page.truncated && " on page · At least " + page.minimum_rows + " rows in result"}
      {page.sql_limited && <p className="warn">SQL restricts the result window.</p>}
      {page.records.map(({ position, values, clipped, differences }) => (
        <div className="check-record" key={position}>
          <span className="muted">Row {position}</span>
          <dl>
            {page.columns.map((name, i) => {
              if (
                lookup &&
                (name === "inode" || name === "mode") &&
                values[i] === null &&
                !differences.includes(i)
              )
                return null;
              return (
                <div key={i} className={differences.includes(i) ? "different-value" : ""}>
                  <dt>{lookup ? (eventLabels[name] ?? name) : name}</dt>
                  <dd>
                    <ResultValue columns={page.columns} index={i} row={values} />
                  </dd>
                </div>
              );
            })}
          </dl>
          {lookup && <TimelineRecord {...lookup} index={position - page.offset - 1} />}
          {(page.more_columns || clipped) && (
            <span className="warn">Preview shortened · Open audit for full values</span>
          )}
        </div>
      ))}
      {page.records.length === 0 && page.count > 0 && (
        <p>No corresponding row at the changed position.</p>
      )}
      {page.records.length > 0 && page.count > page.records.length && (
        <div className="muted">
          Showing {page.records.length} of {page.count} rows
        </div>
      )}
    </div>
  );
}

export function SavedComparison({
  caseName,
  finding,
  replay,
}: {
  caseName: string;
  finding: number;
  replay: number;
}) {
  const [data, setData] = useState<Check>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function show() {
    if (data) {
      setData(undefined);
      return;
    }
    setBusy(true);
    setError("");
    try {
      setData(await caseRequest<Check>(caseName, "findings/" + finding + "/replays/" + replay));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <button
        className="btn btn-sm"
        aria-expanded={!!data}
        disabled={busy}
        onClick={() => void show()}
      >
        {busy ? "Checking…" : data ? "Hide comparison" : "Compare saved outputs"}
      </button>
      {error && (
        <span className="warn" role="alert">
          {error}
        </span>
      )}
      {data?.saved && (
        <div className="saved-comparison">
          {data.tool === "case_timeline" && <TimelineClock />}
          {data.query && (
            <details>
              <summary>Recorded query</summary>
              {typeof data.query.sql === "string" && (
                <pre className="pre-box">{data.query.sql}</pre>
              )}
              <dl className="recorded-filters">
                {Object.entries(data.query)
                  .filter(([key, value]) => key !== "sql" && value != null && value !== "")
                  .map(([key, value]) => (
                    <div key={key}>
                      <dt>{key.replaceAll("_", " ")}</dt>
                      <dd>{String(value)}</dd>
                    </div>
                  ))}
              </dl>
            </details>
          )}
          {data.imports?.length ? (
            <details open={data.imports.some((i) => i.status !== "indexed")}>
              <summary>Import records at review · {data.imports.length}</summary>
              {data.imports.map((i) => (
                <div key={i.audit_id} className={i.status === "indexed" ? "muted" : "warn"}>
                  {i.evidence_id} · p{i.partition_id} · {i.table} · {i.status.replaceAll("_", " ")}
                  {i.missing_fields?.length ? " · Missing from one or more inputs · " + i.missing_fields.join(", ") : ""}
                  {i.rejected ? " · Rejected " + i.rejected : ""}
                  {i.omitted ? " · Omitted " + i.omitted : ""}
                  {" · Import #" + i.audit_id}
                </div>
              ))}
            </details>
          ) : (
            <p className="muted">No matching import records saved with this review.</p>
          )}
          {data.status === "changed" && !data.changed_positions && (
            <p className="warn">Output metadata or formatting changed.</p>
          )}
          {!!data.skipped?.length && <p className="warn">Skipped · {data.skipped.join(", ")}</p>}
          {data.import_limitations?.map((fact) => (
            <p className="warn" key={fact}>
              {fact}
            </p>
          ))}
          <div className="check-pages">
            <Preview page={data.saved} title={data.current ? "Original" : "Identical outputs"} />
            {data.current && <Preview page={data.current} title="Replay at review" />}
          </div>
        </div>
      )}
    </>
  );
}

function CoverageNotes({
  coverage,
  tables,
  open,
}: {
  coverage: Coverage;
  tables: string[];
  open: (id: number) => void;
}) {
  const issues = coverage.partitions.flatMap((p) =>
    p.imports
      .filter(
        (i) =>
          tables.includes(i.table.toLowerCase()) && i.status !== "indexed" && i.status !== "empty",
      )
      .map((i) => ({ ...i, source: p.evidence_id + " · p" + p.partition_id })),
  );
  if (!issues.length) return null;
  return (
    <details className="warn">
      <summary>Case import warnings for queried tables · {issues.length}</summary>
      {issues.map((i) => (
        <div key={i.audit_id}>
          {i.source} · {i.table} · {i.status.replaceAll("_", " ")}
          {i.missing_fields?.length ? " · Missing from one or more inputs · " + i.missing_fields.join(", ") : ""}{" "}
          <button className="audit-chip" onClick={() => open(i.audit_id)}>
            Import #{i.audit_id}
          </button>
        </div>
      ))}
    </details>
  );
}

export function CitationChecks({
  caseName,
  ids,
  stage,
  disabled,
  coverage,
  open,
  refresh,
}: {
  caseName: string;
  ids: number[];
  stage: (links: ReviewReplay[] | null) => void;
  disabled: boolean;
  coverage: Coverage;
  open: (id: number) => void;
  refresh: () => void;
}) {
  const [items, setItems] = useState<Item[]>([]);
  const [running, setRunning] = useState(false);
  const [time, setTime] = useState("");
  const active = useRef(false);
  useEffect(
    () => () => {
      if (active.current) stage([]);
      active.current = false;
    },
    [],
  );
  async function check() {
    if (active.current) return;
    active.current = true;
    setRunning(true);
    setItems([]);
    setTime("");
    stage(null);
    const links: ReviewReplay[] = [];
    for (const id of new Set(ids)) {
      let item: Item;
      try {
        const data = await caseRequest<Check>(caseName, "audit/" + id + "/check", "POST");
        item = { id, data };
        if (data.replay_id)
          links.push({
            original_id: id,
            replay_id: data.replay_id,
            matches: data.status === "matched",
          });
      } catch (e) {
        item = { id, error: String(e) };
      }
      if (!active.current) return;
      setItems((old) => [...old, item]);
    }
    active.current = false;
    setRunning(false);
    setTime(new Date().toLocaleTimeString());
    stage(links);
    if (links.length) refresh();
  }
  return (
    <div className="citation-checks">
      <div className="actions">
        <button
          className="btn btn-sm"
          disabled={running || disabled}
          onClick={() => void check()}
          title="Re-run cited SQL and timeline queries and record new audits. Other tools require manual review."
        >
          {running ? "Checking…" : "Check citations"}
        </button>
        <span className="muted" role="status">
          {running
            ? items.length + " of " + ids.length
            : time
              ? "Checked at " + time
              : "Replays SQL and timeline queries"}
        </span>
      </div>
      {items.length > 0 && (
        <CoverageNotes
          tables={items.flatMap((item) => item.data?.tables ?? [])}
          coverage={coverage}
          open={open}
        />
      )}
      {items.map(({ id, data, error }) => (
        <section key={id}>
          <div className="actions">
            <button className="audit-chip" onClick={() => open(id)}>
              Audit #{id}
            </button>
            {error && (
              <span className="warn" role="alert">
                Check failed · {error}
              </span>
            )}
            {data && (
              <>
                <strong className={data.status === "matched" ? "success" : "warn"}>
                  {labels[data.status]}
                </strong>
                {data.replay_id && (
                  <button className="audit-chip" onClick={() => open(data.replay_id!)}>
                    Replay #{data.replay_id}
                  </button>
                )}
                {data.status === "manual" && data.tool.replaceAll("_", " ")}
              </>
            )}
          </div>
          {data?.integrity === false && (
            <p className="warn">Saved result differs from its audit hash.</p>
          )}
          {data?.current && (
            <p className="warn">
              {data.changed_positions
                ? "Values differ at " +
                  data.changed_positions +
                  (data.changed_positions === 1 ? " row position" : " row positions")
                : "Output metadata or formatting changed. Compare both audits."}
            </p>
          )}
          {data?.skipped?.length ? (
            <p className="warn">
              Skipped in recorded or replayed timeline · {data.skipped.join(", ")}
            </p>
          ) : null}
          {data?.saved && data.tool === "case_timeline" && <TimelineClock />}
          {data?.saved && (
            <div className="check-pages">
              <Preview
                page={data.saved}
                title="Recorded"
                lookup={
                  data.tool === "case_timeline" ? { caseName, open, refresh, audit: id } : undefined
                }
              />
              {data.current && (
                <Preview
                  page={data.current}
                  title="Replayed"
                  lookup={
                    data.tool === "case_timeline" && data.replay_id
                      ? { caseName, open, refresh, audit: data.replay_id }
                      : undefined
                  }
                />
              )}
            </div>
          )}
        </section>
      ))}
    </div>
  );
}
