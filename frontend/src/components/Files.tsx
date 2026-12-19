import { useEffect, useRef, useState } from "react";
import { caseRequest, inspectExtractedFile } from "../api/client";
import type { CaseSummary, ExtractedFile, InspectMode, InspectResult } from "../api/types";

export type Target = { partition_id: number; inode: string; name: string };
type Filters = {
  path: string;
  extension: string;
  evidence_id: string;
  minimum: string;
  maximum: string;
  after: string;
  before: string;
  sha256: string;
  mime: string;
  deleted: boolean;
  mismatch: boolean;
};
const empty: Filters = {
  path: "",
  extension: "",
  evidence_id: "",
  minimum: "",
  maximum: "",
  after: "",
  before: "",
  sha256: "",
  mime: "",
  deleted: false,
  mismatch: false,
};
function query(f: Filters, offset = 0) {
  return {
    ...f,
    minimum: f.minimum || null,
    maximum: f.maximum || null,
    after: f.after || null,
    before: f.before || null,
    offset,
  };
}
export type Note = {
  id: number;
  label: string;
  kind: string;
  filters: Filters;
  file: Target;
  audit_id: number;
};
type Results = {
  audit_id: number;
  truncated: boolean;
  rows: [string, number, string, string, number, string, string, string, boolean, number][];
};
type Scan = {
  audit_id: number;
  total_files_scanned: number;
  extension_mismatch_count: number;
  truncated: boolean;
  errors: unknown[];
};
type Integrity = { audit_id: number; matches: boolean; error?: string };
type Props = {
  caseName: string;
  summary: CaseSummary;
  files: ExtractedFile[];
  request?: { target: Target | number | Note };
  notes: Note[];
  setNotes: (notes: Note[]) => void;
  open: (id: number) => void;
  refresh: () => void;
};
export function Files({
  caseName,
  summary,
  files,
  request,
  notes,
  setNotes,
  open,
  refresh,
}: Props) {
  const [filters, setFilters] = useState(empty);
  const [applied, setApplied] = useState(empty);
  const [page, setPage] = useState(0);
  const [results, setResults] = useState<Results>();

  const [label, setLabel] = useState("");
  const [pid, setPid] = useState(summary.partitions.find((p) => p.profile !== "unsupported")?.id);
  useEffect(() => {
    if (pid === undefined) {
      const next = summary.partitions.find((p) => p.profile !== "unsupported")?.id;
      if (next !== undefined) setPid(next);
    }
  }, [summary.partitions, pid]);
  const [prefix, setPrefix] = useState("/");
  const [target, setTarget] = useState<Target>();
  const handled = useRef<Props["request"]>();
  const initialized = useRef(false);
  const section = useRef<HTMLDivElement>(null);
  const [image, setImage] = useState<{
    audit_id: number;
    image_base64: string;
    original_dimensions: string;
    exif_make: string;
    exif_datetime: string;
  }>();
  const [preview, setPreview] = useState<InspectResult>();
  const [ids, setIds] = useState<number[]>([]);
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [audit, setAudit] = useState<number>();
  const [busy, setBusy] = useState(false);
  const source = summary.partitions.find((p) => p.id === pid)?.evidence_id;
  async function task(fn: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await fn();
      refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function search(f = filters, offset = 0) {
    setApplied(f);
    setPage(offset);
    setFilters({
      ...f,
      minimum: String(f.minimum ?? ""),
      maximum: String(f.maximum ?? ""),
      after: f.after || "",
      before: f.before || "",
    });
    setResults(undefined);
    const data = query(f, offset);
    setResults(await caseRequest<Results>(caseName, "files/search", "POST", data));
  }
  async function inspect(id: number, mode: InspectMode = "text", offset = 0) {
    setImage(undefined);
    setPreview(undefined);
    setTarget(undefined);
    setPreview(await inspectExtractedFile(caseName, id, mode, offset, 8192));
  }
  useEffect(() => {
    if (busy || (initialized.current && request === handled.current)) return;
    const first = !initialized.current;
    initialized.current = true;
    handled.current = request;
    const item = request?.target;
    void task(async () => {
      if (item && typeof item === "object" && "filters" in item) {
        setTarget(undefined);
        setPreview(undefined);
        await search(item.filters);
      } else {
        if (typeof item === "number") await inspect(item);
        else if (item) select(item);
        if (first && summary.artifact_tables.filesystem_entries) await search();
      }
      if (request) requestAnimationFrame(() => section.current?.scrollIntoView({ block: "start" }));
    });
  }, [request, busy]);
  async function bookmark(file?: Target) {
    setNotes(
      await caseRequest<Note[]>(
        caseName,
        "bookmarks",
        "POST",
        file
          ? { kind: "file", file, label: label.trim() || file.name.slice(-160) }
          : { kind: "search", filters: query(filters), label: label.trim() }
      )
    );
    setLabel("");
  }
  async function extract() {
    if (!target) return;
    const res = await caseRequest<{ extracted_file_id: number }>(
      caseName,
      "files/extract",
      "POST",
      target
    );
    setIds((old) => [...old, res.extracted_file_id]);
    await inspect(res.extracted_file_id);
  }
  async function scan() {
    setStatus("");
    setAudit(undefined);
    const res = await caseRequest<Scan>(
      caseName,
      "partitions/" + pid + "/scan?prefix=" + encodeURIComponent(prefix),
      "POST"
    );
    setAudit(res.audit_id);
    setStatus(
      res.total_files_scanned +
        " hashed · " +
        res.extension_mismatch_count +
        (res.extension_mismatch_count === 1 ? " mismatch · " : " mismatches · ") +
        res.errors.length +
        " errors" +
        (res.truncated ? " · truncated" : "")
    );
    await search();
  }
  async function verify(eid: string) {
    setStatus("");
    setAudit(undefined);
    const r = await caseRequest<Integrity>(caseName, "sources/" + eid + "/verify", "POST");
    setStatus(
      eid +
        " · " +
        (r.error || (r.matches ? "SHA-256 matches intake" : "WARNING · SHA-256 mismatch"))
    );
    setAudit(r.audit_id);
  }
  async function download() {
    const r = await fetch("/api/cases/" + encodeURIComponent(caseName) + "/files/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids }),
    });
    if (!r.ok) throw Error((await r.json()).detail);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(await r.blob());
    a.download = caseName + "-evidence.zip";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    setAudit(Number(r.headers.get("X-Audit-ID")));
    setStatus("Verified ZIP with manifest prepared");
  }
  const chip = (id: number) => (
    <button className="audit-chip" onClick={() => open(id)}>
      #{id}
    </button>
  );
  function select(t: Target) {
    setTarget(t);
    setPreview(undefined);
  }
  return (
    <div className="file-desk">
      <section className="panel-card">
        <div className="panel-header">
          <span className="panel-title">Search indexed files</span>
          {results && chip(results.audit_id)}
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void task(() => search());
          }}
        >
          <div className="actions">
            <select
              className="input"
              aria-label="Filter by source"
              value={filters.evidence_id}
              onChange={(e) => setFilters({ ...filters, evidence_id: e.target.value })}
            >
              <option value="">All sources</option>
              {summary.evidence.map((s) => (
                <option key={s.evidence_id} value={s.evidence_id}>
                  {s.evidence_id} · {s.label}
                </option>
              ))}
            </select>
            <input
              className="input"
              style={{ flex: 1 }}
              placeholder="Filename or path"
              value={filters.path}
              onChange={(e) => setFilters({ ...filters, path: e.target.value })}
            />
            <button className="btn btn-primary" disabled={busy}>
              Search
            </button>
            <button className="btn" type="button" onClick={() => void task(() => search(empty))}>
              Reset
            </button>
          </div>
          <details>
            <summary>Extension, size, modified dates, hashes and signatures</summary>
            <div className="file-grid">
              {(
                [
                  ["extension", "Extension"],
                  ["minimum", "Min bytes"],
                  ["maximum", "Max bytes"],
                  ["after", "Modified from"],
                  ["before", "Through"],
                  ["sha256", "SHA-256 prefix"],
                  ["mime", "Detected MIME"],
                ] as const
              ).map(([k, title]) => (
                <label key={k}>
                  {title}
                  <input
                    className="input"
                    type={
                      ["after", "before"].includes(k)
                        ? "date"
                        : ["minimum", "maximum"].includes(k)
                          ? "number"
                          : "text"
                    }
                    min="0"
                    value={filters[k]}
                    onChange={(e) => setFilters({ ...filters, [k]: e.target.value })}
                  />
                </label>
              ))}
            </div>
            <label>
              <input
                type="checkbox"
                checked={filters.deleted}
                onChange={(e) => setFilters({ ...filters, deleted: e.target.checked })}
              />{" "}
              Deleted marker
            </label>
            <label>
              <input
                type="checkbox"
                checked={filters.mismatch}
                onChange={(e) => setFilters({ ...filters, mismatch: e.target.checked })}
              />{" "}
              Extension mismatch
            </label>
            <p className="muted">
              Hash and type filters use directory scans only. Blank values mean unscanned.
            </p>
          </details>
        </form>
        <div className="actions">
          <input
            className="input"
            style={{ flex: 1 }}
            placeholder="Search name or bookmark tags"
            value={label}
            maxLength={160}
            onChange={(e) => setLabel(e.target.value)}
          />
          <button
            className="btn btn-sm"
            disabled={!label.trim() || busy}
            onClick={() => void task(() => bookmark())}
          >
            Save search
          </button>
        </div>
        {notes.length > 0 && (
          <details>
            <summary>Bookmarks and saved searches ({notes.length})</summary>
            {notes.map((n) => (
              <div className="actions" key={n.id}>
                <button
                  className="btn btn-sm"
                  onClick={() =>
                    n.kind === "search"
                      ? void task(() => search(n.filters))
                      : n.kind === "audit"
                        ? open(n.audit_id)
                        : select(n.file)
                  }
                >
                  {n.kind} · {n.label}
                </button>
                <button
                  className="fold"
                  onClick={() =>
                    void task(async () =>
                      setNotes(await caseRequest<Note[]>(caseName, "bookmarks/" + n.id, "DELETE"))
                    )
                  }
                >
                  Remove
                </button>
              </div>
            ))}
          </details>
        )}
      </section>
      <section className="panel-card">
        <details>
          <summary>Hash files and verify evidence</summary>
          <div className="actions">
            <select
              className="input"
              aria-label="Scan partition"
              value={pid}
              onChange={(e) => setPid(Number(e.target.value))}
            >
              {summary.partitions
                .filter((p) => p.profile !== "unsupported")
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.evidence_id} · p{p.id}
                  </option>
                ))}
            </select>
            <input
              className="input"
              aria-label="Directory"
              value={prefix}
              onChange={(e) => setPrefix(e.target.value)}
              style={{ flex: 1 }}
            />
            <button className="btn" disabled={!source || busy} onClick={() => void task(scan)}>
              Scan up to 200 files
            </button>
          </div>
          <p className="muted">
            Rehash the original selected image file. For split images this checks one segment.
          </p>
          <div className="actions">
            {summary.evidence.map((s) => (
              <button
                className="btn btn-sm"
                key={s.evidence_id}
                disabled={busy}
                onClick={() => void task(() => verify(s.evidence_id))}
              >
                Verify {s.evidence_id}
              </button>
            ))}
          </div>
        </details>
        {status && (
          <div role="status">
            {status} {audit && chip(audit)}
          </div>
        )}
        {busy && <p role="status">Working…</p>}
        {error && <div className="error-banner">{error}</div>}
      </section>
      <div ref={section} />
      {(target || preview) && (
        <section className="panel-card">
          {target && (
            <>
              <strong>
                p{target.partition_id} · {target.name} · inode {target.inode}
              </strong>
              <p className="muted">
                Preview saves a full extraction in this case. Deleted content may be missing or
                overwritten.
              </p>
              <div className="actions">
                <button
                  className="btn btn-primary"
                  disabled={busy}
                  onClick={() => void task(extract)}
                >
                  Extract and preview
                </button>
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() => void task(() => bookmark(target))}
                >
                  Bookmark file
                </button>
              </div>
            </>
          )}
          {preview && (
            <>
              <strong>
                #{preview.extracted_file_id} · {preview.original_path}
              </strong>{" "}
              {chip(preview.audit_id)}
              <div className="muted mono">SHA-256 · {preview.sha256}</div>
              <div className="actions">
                {(["text", "hex", "strings"] as const).map((m) => (
                  <button
                    key={m}
                    className={"btn btn-sm " + (m === preview.mode ? "btn-primary" : "")}
                    onClick={() =>
                      void task(() => inspect(preview.extracted_file_id, m, preview.offset))
                    }
                  >
                    {m}
                  </button>
                ))}
                <button
                  className="btn btn-sm"
                  disabled={!preview.offset}
                  onClick={() =>
                    void task(() =>
                      inspect(preview.extracted_file_id, preview.mode, Math.max(0, preview.offset - 8192))
                    )
                  }
                >
                  Previous
                </button>
                {preview.offset + preview.bytes_read} / {preview.total_size_bytes} bytes
                <button
                  className="btn btn-sm"
                  disabled={preview.offset + preview.bytes_read >= preview.total_size_bytes}
                  onClick={() =>
                    void task(() =>
                      inspect(preview.extracted_file_id, preview.mode, preview.offset + 8192)
                    )
                  }
                >
                  Next
                </button>
                <button
                  className="btn btn-sm"
                  onClick={() =>
                    void task(async () =>
                      setImage(
                        await caseRequest(
                          caseName,
                          "extracted/" + preview.extracted_file_id + "/image-preview"
                        )
                      )
                    )
                  }
                >
                  Image preview
                </button>
              </div>
              {image && (
                <>
                  <img
                    style={{ maxWidth: "100%", maxHeight: 400 }}
                    src={"data:image/jpeg;base64," + image.image_base64}
                    alt={preview.original_path}
                  />
                  <div>
                    {image.original_dimensions} · EXIF {image.exif_make} {image.exif_datetime}{" "}
                    {chip(image.audit_id)}
                  </div>
                </>
              )}
              <pre className="pre-box">{preview.content}</pre>
            </>
          )}
        </section>
      )}
      {results && (
        <section className="panel-card">
          <div className="actions">
            <strong>
              {results.rows.length} {results.rows.length === 1 ? "file" : "files"} · page{" "}
              {1 + page / 100}
            </strong>
            <button
              className="btn btn-sm"
              disabled={busy || !page}
              onClick={() => void task(() => search(applied, page - 100))}
            >
              Previous page
            </button>
            <button
              className="btn btn-sm"
              disabled={busy || !results.truncated}
              onClick={() => void task(() => search(applied, page + 100))}
            >
              Next page
            </button>
          </div>
          <div className="table-wrap" style={{ maxHeight: 340 }}>
            <table className="data-table">
              <thead>
                <tr>
                  {["Source", "Path", "Bytes", "Modified", "SHA-256", "Type"].map((h) => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {results.rows.map(
                  ([eid, partition_id, inode, name, size, date, sha, mime, mismatch, aid], i) => (
                    <tr key={i}>
                      <td>
                        {eid} p{partition_id}
                      </td>
                      <td>
                        <button
                          className="fold mono"
                          onClick={() => select({ partition_id, inode, name })}
                        >
                          {name}
                        </button>
                      </td>
                      <td>{size}</td>
                      <td>{date}</td>
                      <td title={sha}>
                        {sha?.slice(0, 12)} {aid && chip(aid)}
                      </td>
                      <td>
                        {mime} {mismatch ? " · mismatch" : ""}
                      </td>
                    </tr>
                  )
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
      <section className="panel-card">
        <div className="panel-header">
          <strong>Extracted files ({files.length})</strong>
          <button
            className="btn"
            disabled={busy || !ids.length || ids.length > 100}
            onClick={() => void task(download)}
          >
            Export ZIP ({ids.length})
          </button>
        </div>
        <p className="muted">
          Select up to 100 files. Each export includes SHA-256 checks and a JSON manifest.
        </p>
        {files.map((f) => (
          <div key={f.id} className="actions">
            <input
              aria-label={"Select extraction " + f.id}
              type="checkbox"
              checked={ids.includes(f.id)}
              onChange={(e) =>
                setIds(e.target.checked ? [...ids, f.id] : ids.filter((i) => i !== f.id))
              }
            />
            <button className="fold mono" onClick={() => void task(() => inspect(f.id))}>
              {f.evidence_id} · #{f.id} {f.original_path}
            </button>
            {chip(f.audit_id)}
          </div>
        ))}
      </section>
    </div>
  );
}
