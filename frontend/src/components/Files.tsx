import { lazy, Suspense, useEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  Bookmark,
  ChevronLeft,
  ChevronRight,
  Download,
  File,
  FolderSearch,
  ScanLine,
  SlidersHorizontal,
} from "lucide-react";
import { bytes, timestamp, CopyValue, IconButton } from "./Workspace";
import { caseRequest, inspectExtractedFile } from "../api/client";
import type { CaseSummary, ExtractedFile, InspectMode, InspectResult } from "../api/types";

const DiskSearch = lazy(() => import("./DiskSearch").then(({ DiskSearch }) => ({ default: DiskSearch })));
const CompareFiles = lazy(() => import("./CompareFiles").then(({ CompareFiles }) => ({ default: CompareFiles })));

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

type Props = {
  caseName: string;
  summary: CaseSummary;
  files: ExtractedFile[];
  request?: { target: Target | number | Note };

  setNotes: (notes: Note[]) => void;
  open: (id: number) => void;
  refresh: () => void;
};
export function Files({
  caseName,
  summary,
  files,
  request,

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
  const desk = useRef<HTMLDivElement>(null);
  const listPosition = useRef(0);
  const origin = useRef<HTMLButtonElement | null>(null);
  const back = useRef<HTMLButtonElement>(null);
  const [disk, setDisk] = useState(false);
  const [comparing, setComparing] = useState(false);
  const [extractions, setExtractions] = useState(false);
  const [panel, setPanel] = useState<"filters" | "scan" | "save" | null>(null);
  function toggle(next: typeof panel) {
    setPanel(panel === next ? null : next);
  }
  const [selected, setSelected] = useState<Results["rows"][number]>();
  function resetInspector() {
    setTarget(undefined);
    setPreview(undefined);
    setImage(undefined);
    setSelected(undefined);
    setLabel("");
    setError("");
    setStatus("");
  }
  function scrollTop() {
    requestAnimationFrame(() => desk.current?.closest(".pane-body")?.scrollTo(0, 0));
  }
  function returnToList() {
    resetInspector();
    requestAnimationFrame(() => {
      if (origin.current?.isConnected) {
        desk.current?.closest(".pane-body")?.scrollTo(0, listPosition.current);
        origin.current.focus({ preventScroll: true });
      } else scrollTop();
    });
  }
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
  function savedOnly(id?: string) {
    return summary.evidence.find((s) => s.evidence_id === id)?.media_status !== "available";
  }
  const targetSource = summary.partitions.find((p) => p.id === target?.partition_id)?.evidence_id;
  async function task(fn: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      await fn();
      refresh();
    } catch (e) {
      if (fn === scan || fn === extract) refresh();
      const detail = String(e);
      setError(
        /failed to connect to the docker API/i.test(detail)
          ? "The forensic worker is offline. Start Docker and retry this operation."
          : detail
      );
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
    const next = await inspectExtractedFile(caseName, id, mode, offset, 8192);
    setPreview(next);
    setTarget(undefined);
  }
  useEffect(() => {
    if (busy || (initialized.current && request === handled.current)) return;

    initialized.current = true;
    handled.current = request;
    const item = request?.target;
    resetInspector();
    origin.current = null;
    setPanel(null);
    setDisk(false);
    setComparing(false);
    setExtractions(typeof item === "number");
    scrollTop();
    void task(async () => {
      if (item && typeof item === "object" && "filters" in item) {
        await search(item.filters);
      } else {
        if (typeof item === "number") await inspect(item);
        else if (item) select(item);
        if (typeof item !== "number" && !results && summary.artifact_tables.filesystem_entries)
          await search();
      }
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
    setPanel(null);
    setStatus(file ? "File bookmarked" : "Search saved");
    setAudit(undefined);
  }
  async function extract() {
    if (!target) return;
    setStatus("");
    const res = await caseRequest<{ extracted_file_id: number }>(
      caseName,
      "files/extract",
      "POST",
      target
    );
    setIds((old) => (old.length < 100 ? [...old, res.extracted_file_id] : old));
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
      source +
        " · P" +
        pid +
        " · " +
        prefix +
        " · " +
        res.total_files_scanned +
        " hashed · " +
        res.extension_mismatch_count +
        (res.extension_mismatch_count === 1 ? " mismatch · " : " mismatches · ") +
        res.errors.length +
        " errors" +
        (res.truncated ? " · truncated" : "")
    );
    await search(filters);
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
    setStatus("");
    setError("");
    setTarget(t);
    setPreview(undefined);
  }
  function rememberOrigin(button: HTMLButtonElement) {
    origin.current = button;
    listPosition.current = desk.current?.closest(".pane-body")?.scrollTop ?? 0;
  }
  const inspecting = !!target || !!preview;
  useEffect(() => {
    if (inspecting) {
      scrollTop();
      back.current?.focus({ preventScroll: true });
    }
  }, [inspecting]);
  const extraction = files.find((f) => f.id === preview?.extracted_file_id);
  const partition = target?.partition_id ?? extraction?.partition_id;
  const evidence = summary.partitions.find((p) => p.id === partition)?.evidence_id;
  const dirty = Object.keys(empty).some((key) => {
    const k = key as keyof Filters;
    return String(filters[k] ?? "") !== String(applied[k] ?? "");
  });
  const advanced = Object.keys(empty).filter(
    (k) => !["evidence_id", "path"].includes(k) && filters[k as keyof Filters]
  ).length;
  const notice = (
    <>
      {status && (
        <div className="file-notice" role="status">
          {status} {audit && chip(audit)}
        </div>
      )}
      {busy && (
        <div role="status" className="muted">
          Working…
        </div>
      )}
      {error && (
        <div role="alert" className="error-banner">
          {error}
        </div>
      )}
    </>
  );
  function switchList(next: boolean) {
    setDisk(false);
    setComparing(false);
    setExtractions(next);
    setPanel(null);
    setStatus("");
    setError("");
    setLabel("");
    if (!next && !results && summary.artifact_tables.filesystem_entries) void task(() => search());
  }
  return (
    <div className="file-desk" ref={desk}>
      <div hidden={inspecting}>
        <div className="file-toolbar">
          <div className="segmented">
            <button
              aria-pressed={!disk && !extractions && !comparing}
              disabled={busy}
              onClick={() => switchList(false)}
            >
              Indexed files
            </button>
            <button
              aria-pressed={disk}
              disabled={busy}
              onClick={() => {
                setDisk(true);
                setComparing(false);
                setExtractions(false);
                setPanel(null);
              }}
            >
              Disk search
            </button>
            <button
              aria-pressed={comparing}
              disabled={busy}
              onClick={() => {
                setDisk(false);
                setComparing(true);
                setExtractions(false);
                setPanel(null);
                setStatus("");
                setError("");
              }}
            >
              Compare
            </button>
            <button aria-pressed={extractions} disabled={busy} onClick={() => switchList(true)}>
              Extractions · {files.length}
            </button>
          </div>
          {disk || comparing ? null : extractions ? (
            <button
              className="btn"
              disabled={busy || !ids.length}
              onClick={() => void task(download)}
            >
              <Download size={14} />
              Export ZIP ({ids.length})
            </button>
          ) : (
            <button
              className="btn btn-sm"
              aria-expanded={panel === "scan"}
              onClick={() => {
                const match = summary.partitions.find(
                  (p) => p.evidence_id === filters.evidence_id && p.profile !== "unsupported"
                );
                if (match && source !== filters.evidence_id) {
                  setPid(match.id);
                  setPrefix("/");
                }
                toggle("scan");
              }}
            >
              <ScanLine size={15} />
              Scan directory
            </button>
          )}
        </div>
        {disk ? (
          <Suspense fallback={<p role="status">Loading disk search…</p>}>
            <DiskSearch key={caseName} caseName={caseName} sources={summary.evidence} open={open} refresh={refresh} />
          </Suspense>
        ) : comparing ? (
          <Suspense fallback={<p role="status">Loading comparison…</p>}>
            <CompareFiles
              key={
                summary.signature_revision +
                "-" +
                summary.evidence.map((s) => s.evidence_id + s.status).join(",")
              }
              sources={summary.evidence}
              caseName={caseName}
              open={open}
              refresh={refresh}
              inspect={(file, button) => {
                rememberOrigin(button);
                setSelected(undefined);
                select({ partition_id: file.partition_id, inode: file.inode, name: file.name });
              }}
              scan={(file) => {
                switchList(false);
                setPid(file.partition_id);
                setPrefix(file.name.slice(0, file.name.lastIndexOf("/")) || "/");
                setPanel("scan");
                scrollTop();
              }}
            />
          </Suspense>
        ) : extractions ? (
          <>
            <p className="muted">
              Select up to 100 files for a ZIP with verified hashes and a manifest.
            </p>
            {!inspecting && notice}
            {!files.length && <p>No files extracted yet.</p>}
            {files.map((f) => (
              <div className="extraction-row" key={f.id}>
                <input
                  type="checkbox"
                  aria-label={"Select extraction " + f.id}
                  checked={ids.includes(f.id)}
                  disabled={busy || (!ids.includes(f.id) && ids.length >= 100)}
                  onChange={(e) =>
                    setIds(e.target.checked ? [...ids, f.id] : ids.filter((i) => i !== f.id))
                  }
                />
                <button
                  className="file-link"
                  disabled={busy}
                  onClick={(e) => {
                    rememberOrigin(e.currentTarget);
                    setStatus("");
                    void task(() => inspect(f.id));
                  }}
                >
                  <span>{f.original_path}</span>
                  <small>
                    {f.evidence_id} · P{f.partition_id} · Extraction #{f.id} · {bytes(f.size_bytes)}
                  </small>
                </button>
                {chip(f.audit_id)}
              </div>
            ))}
          </>
        ) : (
          <>
            {panel === "scan" && (
              <div className="file-options">
                <strong>Hash and identify files</strong>
                <div className="actions">
                  <select
                    className="input"
                    aria-label="Scan partition"
                    value={pid}
                    onChange={(e) => {
                      setPid(Number(e.target.value));
                      setPrefix("/");
                    }}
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
                  <button
                    className="btn"
                    disabled={!source || busy || savedOnly(source)}
                    onClick={() => void task(scan)}
                  >
                    Scan up to 200 files
                  </button>
                  {source && savedOnly(source) && (
                    <span className="warn">Saved only. Check {source} in Evidence to scan files.</span>
                  )}
                </div>
              </div>
            )}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!busy) {
                  setPanel(null);
                  setStatus("");
                  void task(() => search());
                }
              }}
            >
              <div className="file-query">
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
                  aria-label="Filename or path"
                  placeholder="Filename or path"
                  value={filters.path}
                  onChange={(e) => setFilters({ ...filters, path: e.target.value })}
                />

                <button
                  type="button"
                  className="btn"
                  aria-expanded={panel === "filters"}
                  onClick={() => toggle("filters")}
                >
                  <SlidersHorizontal size={14} /> Filters{advanced ? " · " + advanced : ""}
                </button>
                <button className="btn btn-primary" disabled={busy}>
                  Search
                </button>
              </div>
              <div hidden={panel !== "filters"} className="file-options">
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
                <p className="muted">Hash, MIME and mismatch filters cover scanned files only.</p>
              </div>
            </form>
            <div className="file-toolbar">
              <span>
                {results && (
                  <>
                    {results.rows.length} {results.rows.length === 1 ? "file" : "files"}
                    {results.truncated || page ? " · Page " + (page / 100 + 1) : ""}{" "}
                    {chip(results.audit_id)}
                  </>
                )}
              </span>
              <div className="actions">
                <button
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={() => {
                    setPanel(null);
                    setStatus("");
                    void task(() => search(empty));
                  }}
                >
                  Reset
                </button>
                <button
                  className="btn btn-sm"
                  aria-expanded={panel === "save"}
                  onClick={() => toggle("save")}
                >
                  <Bookmark size={13} />
                  Save search
                </button>
                {results && (!!page || results.truncated) && (
                  <>
                    <IconButton
                      label="Previous page"
                      disabled={busy || dirty || !page}
                      onClick={() => void task(() => search(applied, page - 100))}
                    >
                      <ChevronLeft size={15} />
                    </IconButton>
                    <IconButton
                      label="Next page"
                      disabled={busy || dirty || !results.truncated}
                      onClick={() => void task(() => search(applied, page + 100))}
                    >
                      <ChevronRight size={15} />
                    </IconButton>
                  </>
                )}
              </div>
            </div>
            {panel === "save" && (
              <form
                className="actions"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (label.trim()) void task(() => bookmark());
                }}
              >
                <input
                  className="input"
                  autoFocus
                  style={{ flex: 1 }}
                  placeholder="Search name"
                  aria-label="Search name"
                  value={label}
                  maxLength={160}
                  onChange={(e) => setLabel(e.target.value)}
                />
                <button className="btn" disabled={busy || !label.trim()}>
                  Save
                </button>
              </form>
            )}
            {!inspecting && notice}
            {results && dirty && (
              <p className="muted" role="status">
                Filters changed. Search to update these results.
              </p>
            )}
            {results?.rows.length ? (
              <div className="file-list">
                <div className="result-head">
                  <span>File</span>
                  <span>Source</span>
                  <span>Size</span>
                  <span>Modified · UTC</span>
                </div>
                {results.rows.map((row, i) => {
                  const [eid, partition_id, inode, name, size, date, , mime, mismatch] = row;
                  const cut = name.lastIndexOf("/") + 1;
                  return (
                    <button
                      className="file-row"
                      key={i}
                      title={name}
                      disabled={busy}
                      onClick={(e) => {
                        rememberOrigin(e.currentTarget);
                        setSelected(row);
                        setLabel("");
                        select({ partition_id, inode, name });
                      }}
                    >
                      <span className="file-name">
                        <File size={15} />
                        <span>
                          <bdi>{name.slice(cut)}</bdi>
                          {(cut > 1 || mime) && (
                            <small>
                              {[cut > 1 ? name.slice(0, cut) : "", mime]
                                .filter(Boolean)
                                .join(" · ")}
                            </small>
                          )}
                          {mismatch && <small className="warning">Extension mismatch</small>}
                        </span>
                      </span>
                      <span>
                        {eid} · P{partition_id}
                      </span>
                      <span title={size + " bytes"}>{size == null ? "—" : bytes(size)}</span>
                      <span title={date}>{date ? timestamp(date).replace(" UTC", "") : "—"}</span>
                    </button>
                  );
                })}
              </div>
            ) : (
              !busy &&
              !error && (
                <div className="file-empty">
                  <FolderSearch size={24} />
                  {results ? "No matching files" : "No indexed files"}
                </div>
              )
            )}
          </>
        )}
      </div>
      {inspecting && (
        <section className="inspector">
          <button ref={back} className="btn btn-sm" onClick={returnToList} disabled={busy}>
            <ArrowLeft size={14} />{" "}
            {comparing ? "Compare" : extractions ? "Extractions" : "Indexed files"}
          </button>
          <h2>{target?.name ?? preview?.original_path}</h2>
          <div className="muted">
            {evidence}{" "}
            {partition != null && (
              <>
                · P{partition} · Inode {target?.inode ?? extraction?.inode}
              </>
            )}{" "}
            {preview && (
              <>
                {" "}
                · Extraction #{preview.extracted_file_id} {chip(preview.audit_id)}
              </>
            )}
          </div>
          {notice}
          {target && (
            <>
              {selected && (
                <dl>
                  <dt>Size</dt>
                  <dd>
                    {selected[4] == null ? "Unknown" : selected[4].toLocaleString() + " bytes"}
                  </dd>
                  <dt>Modified</dt>
                  <dd>{selected[5] ? timestamp(selected[5]) : "Unknown"}</dd>
                  <dt>Signature</dt>
                  <dd>
                    {selected[7] || "Not available"}{" "}
                    {selected[8] && <span className="warning">Extension mismatch</span>}{" "}
                    {selected[9] && chip(selected[9])}
                  </dd>
                  {selected[6] && (
                    <>
                      <dt>SHA-256</dt>
                      <dd>
                        <CopyValue label="SHA-256" value={selected[6]} />
                      </dd>
                    </>
                  )}
                </dl>
              )}
              <p className="muted">
                {savedOnly(targetSource)
                  ? "Saved only. Check " + targetSource + " in Evidence to extract this file."
                  : "Extraction saves the entire file in this case. Deleted content may be missing or overwritten."}
              </p>
              <button
                className="btn btn-primary"
                disabled={busy || savedOnly(targetSource)}
                onClick={() => void task(extract)}
              >
                Extract and preview
              </button>
              <form
                className="actions"
                onSubmit={(e) => {
                  e.preventDefault();
                  void task(() => bookmark(target));
                }}
              >
                <input
                  className="input"
                  style={{ flex: 1 }}
                  aria-label="Bookmark label"
                  placeholder="Optional bookmark label"
                  value={label}
                  maxLength={160}
                  onChange={(e) => setLabel(e.target.value)}
                />
                <button className="btn" disabled={busy}>
                  <Bookmark size={14} />
                  Bookmark file
                </button>
              </form>
            </>
          )}
          {preview && (
            <>
              <dl>
                <dt>SHA-256</dt>
                <dd>
                  <CopyValue label="SHA-256" value={preview.sha256} />
                </dd>
              </dl>
              <div className="actions">
                {(["text", "hex", "strings"] as const).map((m) => (
                  <button
                    key={m}
                    className="btn btn-sm"
                    aria-pressed={m === preview.mode}
                    disabled={busy}
                    onClick={() =>
                      void task(() => inspect(preview.extracted_file_id, m, preview.offset))
                    }
                  >
                    {m}
                  </button>
                ))}
                <button
                  className="btn btn-sm"
                  disabled={busy || !preview.offset}
                  onClick={() =>
                    void task(() =>
                      inspect(
                        preview.extracted_file_id,
                        preview.mode,
                        Math.max(0, preview.offset - 8192)
                      )
                    )
                  }
                >
                  Previous
                </button>
                {preview.offset + preview.bytes_read} / {preview.total_size_bytes} bytes
                <button
                  className="btn btn-sm"
                  disabled={busy || preview.offset + preview.bytes_read >= preview.total_size_bytes}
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
              <pre className="pre-box" key={preview.mode + preview.offset}>
                {preview.content}
              </pre>
            </>
          )}
        </section>
      )}
    </div>
  );
}
