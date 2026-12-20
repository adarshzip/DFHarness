import { useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { caseRequest } from "../api/client";
import type { Evidence } from "../api/types";
import type { Target } from "./Files";
import { CopyValue, IconButton } from "./Workspace";

type FileRecord = Target & {
  evidence_id: string;
  size_bytes: number;
  modified_utc: string | null;
  created_utc: string | null;
  sha256: string | null;
  scan_id: number | null;
};
type Pair = {
  kind: "hash" | "candidate" | "different";
  left: FileRecord;
  right: FileRecord;
  modified_delta_seconds: number | null;
};
type Page = {
  pairs: Pair[];
  coverage: Record<string, { eligible: number; hashed: number }>;
  audit_id: number;
  invalid_signatures: number;
  skipped_keys: number;
  partial_sources: string[];
  truncated: boolean;
};
const titles = {
  hash: "SHA-256 match",
  candidate: "Name and size only",
  different: "Same name, different content",
};
const limit = 20;
const date = (s: string | null) => (s ? s.slice(0, 19).replace("T", " ") + " UTC" : "Unknown");
export function CompareFiles({
  sources,
  caseName,
  open,
  inspect,
  scan,
  refresh,
}: {
  sources: Evidence[];
  caseName: string;
  open: (id: number) => void;
  inspect: (file: FileRecord, button: HTMLButtonElement) => void;
  scan: (file: FileRecord) => void;
  refresh: () => void;
}) {
  const indexed = sources.filter((s) => s.status === "ready" || s.status === "partial");
  const [query, setQuery] = useState({
    left: indexed[0]?.evidence_id || "",
    right: indexed[1]?.evidence_id || "",
    kind: "all",
    search: "",
  });
  const [page, setPage] = useState<Page>();
  const [offset, setOffset] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  function update(patch: Partial<typeof query>) {
    setQuery({ ...query, ...patch });
    setPage(undefined);
    setError("");
  }
  async function run(skip: number) {
    setBusy(true);
    setPage(undefined);
    setError("");
    setOffset(skip);
    try {
      setPage(
        await caseRequest<Page>(caseName, "files/compare", "POST", {
          ...query,
          offset: skip,
          limit,
        })
      );
      refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  if (indexed.length < 2)
    return (
      <p className="muted">
        Comparison requires two indexed evidence sources. Add a second image in Evidence.
      </p>
    );
  return (
    <section className="compare-files">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void run(0);
        }}
      >
        <fieldset disabled={busy}>
          {(["left", "right"] as const).map((key, i) => (
            <label key={key}>
              {i ? "Second source" : "First source"}
              <select
                className="input"
                value={query[key]}
                onChange={(e) => {
                  const other = i ? "left" : "right";
                  const value = e.target.value;
                  update({
                    [key]: value,
                    [other]: value === query[other] ? query[key] : query[other],
                  });
                }}
              >
                {indexed.map((s) => (
                  <option key={s.evidence_id} value={s.evidence_id}>
                    {s.evidence_id} · {s.label}
                  </option>
                ))}
              </select>
            </label>
          ))}
          <label>
            Result type
            <select
              className="input"
              value={query.kind}
              onChange={(e) => update({ kind: e.target.value })}
            >
              <option value="all">All comparisons</option>
              {Object.entries(titles).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </select>
          </label>
          <label>
            Either path
            <input
              className="input"
              type="search"
              maxLength={512}
              placeholder="Filter by path"
              value={query.search}
              onChange={(e) => update({ search: e.target.value })}
            />
          </label>
          <button className="btn btn-primary">Compare files</button>
        </fieldset>
      </form>
      {busy && <p role="status">Comparing indexed files…</p>}
      {error && (
        <p role="alert" className="error-banner">
          {error}
        </p>
      )}
      {!page && !busy && !error && (
        <p className="muted">
          Uses saved directory scans. Matching timestamps and hashes alone cannot establish who
          copied a file or which way it moved.
        </p>
      )}
      {page && (
        <>
          <div className="cmp-coverage">
            {Object.entries(page.coverage).map(([id, c]) => (
              <span key={id}>
                {id} · {c.hashed.toLocaleString()} of {c.eligible.toLocaleString()} hashed
              </span>
            ))}
          </div>
          {Object.values(page.coverage).some((c) => c.hashed < c.eligible) && (
            <p className="muted">
              Partial hash coverage. Renamed files may be missed. Use Scan directory in Indexed
              files to extend coverage.
            </p>
          )}
          {!!page.partial_sources.length && (
            <p className="notice">Partial intake · {page.partial_sources.join(", ")}</p>
          )}
          {!!page.invalid_signatures && (
            <p className="notice">Excluded {page.invalid_signatures} unverified scan records.</p>
          )}
          {!!page.skipped_keys && (
            <p className="notice">
              Omitted {page.skipped_keys} names or hashes with over 10,000 possible pairs each.
            </p>
          )}
          <div className="tl-nav">
            <span>
              {page.pairs.length
                ? "Pairs " + (offset + 1) + "–" + (offset + page.pairs.length)
                : "No pairs for these filters"}
            </span>
            <button className="audit-chip" onClick={() => open(page.audit_id)}>
              #{page.audit_id}
            </button>
            <IconButton
              label="Previous pairs"
              disabled={!offset}
              onClick={() => void run(offset - limit)}
            >
              <ChevronLeft size={16} />
            </IconButton>
            <IconButton
              label="Next pairs"
              disabled={!page.truncated}
              onClick={() => void run(offset + limit)}
            >
              <ChevronRight size={16} />
            </IconButton>
          </div>
          {page.pairs.map((pair, i) => (
            <article key={i} className="cmp-pair">
              <div className="cmp-header">
                <strong
                  className={
                    pair.kind === "hash" ? "success" : pair.kind === "candidate" ? "warn" : ""
                  }
                >
                  {titles[pair.kind]}
                </strong>
                <span>
                  {pair.modified_delta_seconds === null
                    ? "Modification time unavailable"
                    : pair.modified_delta_seconds === 0
                      ? "Same modification time"
                      : "Modified " +
                        Math.abs(pair.modified_delta_seconds).toLocaleString() +
                        " s apart"}
                </span>
              </div>
              {pair.kind === "hash" && pair.left.sha256 && (
                <CopyValue
                  label="Shared SHA-256"
                  value={pair.left.sha256}
                  short={pair.left.sha256.slice(0, 18) + "…"}
                />
              )}
              <div className="cmp-sides">
                {[pair.left, pair.right].map((f) => (
                  <div key={f.evidence_id}>
                    <span>
                      {f.evidence_id} · P{f.partition_id} · Inode {f.inode}
                    </span>
                    <button className="cmp-path" onClick={(e) => inspect(f, e.currentTarget)}>
                      {f.name}
                    </button>
                    <span>{f.size_bytes.toLocaleString()} bytes</span>
                    <span>Created · {date(f.created_utc)}</span>
                    <span>Modified · {date(f.modified_utc)}</span>
                    {pair.kind !== "hash" && f.sha256 && (
                      <CopyValue
                        label="SHA-256"
                        value={f.sha256}
                        short={f.sha256.slice(0, 16) + "…"}
                      />
                    )}
                    {f.scan_id ? (
                      <button className="audit-chip" onClick={() => open(f.scan_id!)}>
                        Scan #{f.scan_id}
                      </button>
                    ) : (
                      <button className="btn btn-sm" onClick={() => scan(f)}>
                        Scan parent directory
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </article>
          ))}
        </>
      )}
    </section>
  );
}
