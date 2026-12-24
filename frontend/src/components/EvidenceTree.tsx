import { useEffect, useRef, useState } from "react";
import {
  ChevronRight,
  HardDrive,
  Layers,
  Folder,
  FolderOpen,
  File,
  FileSearch,
  Plus,
  RefreshCw,
  ShieldCheck,
  ArrowRight,
  ArrowUp,
  CornerLeftUp,
  Clock3,
} from "lucide-react";
import { caseRequest, getInodeMetadata, listPartitionDir } from "../api/client";
import type {
  Evidence,
  Partition,
  FlsEntry,
  IstatResult,
  ExtractedFile,
  ListDirResult,
} from "../api/types";
import { PartitionMap } from "./PartitionMap";
import type { Target } from "./Files";
import { bytes, CopyValue, Disclosure, IconButton, Status, timestamp } from "./Workspace";

type Props = {
  active: boolean;
  caseName: string;
  sources: Evidence[];
  partitions: Partition[];
  files: ExtractedFile[];
  add: () => void;
  activate: () => void;
  focus: (t: Target | number) => void;
  open: (id: number) => void;
  refresh: () => void;
};
type Location = { source: string; pid?: number; path: FlsEntry[] };
type Listing = { result?: ListDirResult; error?: string };
const folder = (entry: FlsEntry) => entry.entry_type.startsWith("d/");
function key(loc: Location) {
  return JSON.stringify([loc.source, loc.pid, ...loc.path.map((e) => [e.inode, e.name])]);
}
function profile(p: Partition) {
  return p.profile === "storage"
    ? "Filesystem"
    : p.profile === "windows"
      ? "Windows"
      : "Unsupported";
}

export function useEvidence({
  active,
  caseName,
  sources,
  partitions,
  files,
  add,
  activate,
  focus,
  open,
  refresh,
}: Props) {
  const [loc, setLoc] = useState<Location>({ source: sources[0]?.evidence_id, path: [] });
  const [expanded, setExpanded] = useState<Set<string>>(
    () => new Set(sources.slice(0, 5).map((s) => s.evidence_id))
  );
  const [listings, setListings] = useState<Record<string, Listing>>({});
  const [details, setDetails] = useState<{ name: string; data?: IstatResult; error?: string }>();
  const [checking, setChecking] = useState("");
  const [error, setError] = useState<{ source: string; message: string }>();
  const seq = useRef(0);
  const generation = useRef(0);
  const source = sources.find((s) => s.evidence_id === loc.source) || sources[0];
  const blocked = source && source.media_status !== "available";
  const part = partitions.find((p) => p.id === loc.pid);
  const listing = listings[key(loc)];
  const volumes = (id: string) => partitions.filter((p) => p.evidence_id === id);
  function expand(id: string, yes: boolean) {
    setExpanded((old) => {
      const next = new Set(old);
      if (yes) next.add(id);
      else next.delete(id);
      return next;
    });
  }
  async function load(target: Location) {
    const id = key(target);
    if (!target.pid) return;
    const started = generation.current;
    setListings((old) => ({ ...old, [id]: {} }));
    try {
      const result = await listPartitionDir(caseName, target.pid, target.path.at(-1)?.inode);
      if (started !== generation.current) return;
      setListings((old) => ({
        ...old,
        [id]: { result, error: result.exit_code ? "Directory listing failed" : undefined },
      }));
      refresh();
    } catch (e) {
      if (started !== generation.current) return;
      setListings((old) => ({ ...old, [id]: { error: String(e) } }));
      refresh();
    }
  }
  function navigate(target: Location) {
    activate();
    setError(undefined);
    setLoc(target);
    setDetails(undefined);
    seq.current++;
    expand(target.source, true);
    if (target.pid) {
      expand(key(target), true);
      if (!listings[key(target)]) void load(target);
    }
  }
  const mediaKey = sources
    .map((s) => [s.evidence_id, s.media_status, s.verification?.id].join("/"))
    .join(",");
  useEffect(() => {
    generation.current++;
    setListings({});
    setDetails(undefined);
    seq.current++;
    setExpanded(new Set(sources.slice(0, 5).map((s) => s.evidence_id)));
    if (loc.pid) setLoc({ source: loc.source, path: [] });
  }, [mediaKey]);
  function goUp() {
    if (!loc.pid) return;
    if (loc.path.length > 0) {
      navigate({ ...loc, path: loc.path.slice(0, -1) });
    } else {
      navigate({ source: loc.source, path: [] });
    }
  }
  useEffect(() => {
    if (!active) return;
    function onKey(e: KeyboardEvent) {
      if (!loc.pid || !e.altKey || e.metaKey || e.ctrlKey || e.shiftKey || e.key !== "ArrowUp") {
        return;
      }
      if (
        document.querySelector(
          ".modal-backdrop,.side.floating:not([hidden]),.side:not([hidden]) .focus-agent"
        )
      )
        return;
      if ((e.target as HTMLElement | null)?.matches("textarea,input,select,[contenteditable]")) {
        return;
      }
      e.preventDefault();
      goUp();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [loc, active]);
  const previousCount = useRef(sources.length);
  useEffect(() => {
    if (sources.length > previousCount.current)
      navigate({ source: sources.at(-1)!.evidence_id, path: [] });
    previousCount.current = sources.length;
  }, [sources.length]);
  async function inspect(entry: FlsEntry) {
    const n = ++seq.current;
    setDetails({ name: entry.name });
    try {
      const data = await getInodeMetadata(caseName, loc.pid!, entry.inode);
      if (seq.current === n) setDetails({ name: entry.name, data });
      refresh();
    } catch (e) {
      if (seq.current === n) setDetails({ name: entry.name, error: String(e) });
      refresh();
    }
  }
  async function verify(id: string) {
    setChecking(id);
    setError(undefined);
    try {
      await caseRequest(caseName, "sources/" + id + "/verify", "POST");
      refresh();
    } catch (e) {
      setError({ source: id, message: String(e) });
    } finally {
      setChecking("");
    }
  }
  function tree(target: Location, p: Partition) {
    const id = key(target),
      isOpen = expanded.has(id),
      active = key(loc) === id;
    const name = target.path.at(-1)?.name;
    const children = listings[id]?.result?.entries.filter(
      (e) => folder(e) && e.name !== "." && e.name !== ".."
    );
    const Icon = !name ? Layers : isOpen ? FolderOpen : Folder;
    const title =
      name || "P" + p.id + " · " + p.fs_type + (p.slot === "unlisted" ? " · Unlisted" : "");
    return (
      <div className="branch" key={id}>
        <div className={"tree-row" + (active ? " selected" : "")}>
          <IconButton
            label={(isOpen ? "Collapse " : "Expand ") + title}
            aria-expanded={isOpen}
            disabled={p.profile === "unsupported"}
            onClick={() => {
              expand(id, !isOpen);
              if (!isOpen && !listings[id]) void load(target);
            }}
          >
            <ChevronRight size={13} />
          </IconButton>
          <button
            className="tree-name"
            title={title}
            disabled={p.profile === "unsupported"}
            aria-current={active ? "location" : undefined}
            onClick={() => navigate(target)}
          >
            <Icon size={14} />
            <span>{title}</span>
          </button>
        </div>
        {isOpen &&
          (!listings[id]?.result && !listings[id]?.error ? (
            <div className="tree-info">Loading…</div>
          ) : listings[id]?.error ? (
            <button className="fold" onClick={() => void load(target)}>
              Retry listing
            </button>
          ) : children?.length ? (
            children.map((e) => tree({ ...target, path: [...target.path, e] }, p))
          ) : (
            <div className="tree-info">No subfolders</div>
          ))}
      </div>
    );
  }
  const explorer = (
    <>
      <div className="rail-heading">
        <span>Evidence</span>
        <IconButton label="Add evidence" onClick={add}>
          <Plus size={17} />
        </IconButton>
      </div>
      <div className="tree">
        {sources.map((s) => {
          const id = s.evidence_id,
            active = loc.source === id,
            show = expanded.has(id),
            offline = s.media_status !== "available";
          return (
            <div className="device" key={id}>
              <div className={"tree-row" + (active && !loc.pid ? " selected" : "")}>
                <IconButton
                  label={(show ? "Collapse " : "Expand ") + id}
                  disabled={offline}
                  aria-expanded={!offline && show}
                  onClick={() => expand(id, !show)}
                >
                  <ChevronRight size={14} />
                </IconButton>
                <button
                  className="tree-name"
                  aria-current={active && !loc.pid ? "location" : undefined}
                  title={s.label}
                  onClick={() => navigate({ source: id, path: [] })}
                >
                  <HardDrive size={16} />
                  <small>{id}</small>
                  <span>{s.label}</span>
                </button>
                {offline ? (
                  <small className="warn">Saved only</small>
                ) : (
                  <span className={"state " + s.status} title={s.status} aria-label={s.status}>
                    <i />
                  </span>
                )}
              </div>
              {!offline &&
                show &&
                volumes(id).map((p) => tree({ source: id, pid: p.id, path: [] }, p))}
            </div>
          );
        })}
      </div>
    </>
  );
  function chip(id: number) {
    return (
      <button className="audit-chip" onClick={() => open(id)}>
        #{id}
      </button>
    );
  }
  if (!source) return { explorer, body: <p>No sources registered</p> };
  const parts = volumes(source.evidence_id);
  const raw = parts.some((p) => p.start_sector === 0 && p.profile !== "unsupported");
  const extracted = files.filter((f) => f.evidence_id === source.evidence_id);
  const scan = source.volume_scan;
  const segments = source.segments || [];
  const verification = source.verification;
  const properties = (
    <article className="properties" key={source.evidence_id}>
      <div className="object-header">
        <span className="object-icon">
          <HardDrive size={22} />
        </span>
        <div>
          <small className="eyebrow">{source.evidence_id} / Evidence image</small>
          <h1>{source.label}</h1>
        </div>
        {blocked ? <span className="warn">Saved only</span> : <Status state={source.status} />}
      </div>
      {blocked && (
        <div className="notice" role="status">
          <strong>Saved results only. </strong>
          {source.media_status === "unavailable"
            ? "Restore the original image and any segments to their recorded location."
            : source.media_status === "changed"
              ? "The file or segment metadata differs from intake. Restore the original files."
              : !source.image_sha256
                ? "No intake hash is available for this source."
                : verification?.exit_code
                  ? "File verification failed. Restore the original and verify it again."
                  : "Verify the original file before browsing it again."}{" "}
          {source.media_status === "verify" && source.image_sha256 ? (
            <button
              className="btn"
              disabled={!!checking}
              onClick={() => void verify(source.evidence_id)}
            >
              {checking ? "Verifying…" : "Verify file"}
            </button>
          ) : (
            <button className="btn" onClick={refresh}>
              Check availability
            </button>
          )}
        </div>
      )}
      {source.diagnostic && <div className="notice">{source.diagnostic}</div>}
      <section className="property-block">
        <div className="row-between">
          <h2>Volumes</h2>
          {scan && (
            <span className="muted">
              {scan.mode === "deep" ? "Deep scan" : "Quick scan"} {chip(scan.audit_id)}
            </span>
          )}
        </div>
        {scan && (
          <PartitionMap
            scan={scan}
            parts={parts}
            open={open}
            browse={(p) =>
              blocked
                ? open(scan.audit_id)
                : navigate({ source: source.evidence_id, pid: p.id, path: [] })
            }
          />
        )}
        {scan?.anomalies?.map((message, i) => (
          <p className="notice" key={i}>
            {message} {chip(scan.audit_id)}
          </p>
        ))}
        {scan &&
        (scan.skipped_gaps ||
          scan.failed_reads ||
          scan.read_limit_reached ||
          scan.probe_limit_reached) ? (
          <p className="notice">Gap scan incomplete. {chip(scan.audit_id)}</p>
        ) : null}
        {!parts.length && <span className="muted">No readable volumes</span>}
        {parts.map((p) => (
          <button
            className="volume"
            key={p.id}
            disabled={blocked || p.profile === "unsupported"}
            onClick={() => navigate({ source: source.evidence_id, pid: p.id, path: [] })}
          >
            <Layers size={17} />
            <span className={p.slot === "unlisted" ? "warn" : undefined}>
              {p.slot === "unlisted" ? "Unlisted P" : "Partition "}
              {p.id}
            </span>
            <span>{p.fs_type}</span>
            <span className="muted">{profile(p)}</span>
            {!blocked && p.profile !== "unsupported" && <ArrowRight size={15} />}
          </button>
        ))}
      </section>
      <section className="property-block">
        <h2>Image details</h2>
        <dl>
          <dt>Format</dt>
          <dd>{source.format || "Unknown"}</dd>
          <dt>{segments.length ? "First segment" : "File size"}</dt>
          <dd>
            {bytes(source.image_size_bytes)}{" "}
            <span className="muted">({source.image_size_bytes.toLocaleString("en-US")} bytes)</span>
          </dd>
          <dt>Added</dt>
          <dd title={source.created_at_utc}>{timestamp(source.created_at_utc)}</dd>
          <dt>Location</dt>
          <dd>
            <CopyValue
              label="image path"
              value={source.host_path}
              short={
                source.host_path.length > 48
                  ? "…/" + source.host_path.split(/[\\/]/).slice(-2).join("/")
                  : undefined
              }
            />
          </dd>
        </dl>
      </section>
      {segments.length > 0 && (
        <Disclosure
          title="Image segments"
          extra={segments.length + " · " + bytes(segments.reduce((sum, s) => sum + s.size, 0))}
        >
          {segments.map((s) => (
            <p className="mono" key={s.name}>
              {s.name}
              {s.name !== s.mounted && " → " + s.mounted}
            </p>
          ))}
        </Disclosure>
      )}
      <section className="property-block">
        <div className="row-between">
          <h2>Integrity</h2>
          {!blocked && (
            <button
              className="btn"
              disabled={!!checking || !source.image_sha256}
              onClick={() => void verify(source.evidence_id)}
            >
              <ShieldCheck size={14} />
              {checking === source.evidence_id ? "Verifying…" : "Verify file"}
            </button>
          )}
        </div>
        <dl>
          <dt>SHA-256</dt>
          <dd>
            {source.image_sha256 ? (
              <CopyValue
                label="SHA-256"
                value={source.image_sha256}
                short={source.image_sha256.slice(0, 14) + "…" + source.image_sha256.slice(-12)}
              />
            ) : (
              "Unavailable"
            )}
          </dd>
          <dt>Last SHA-256 check</dt>
          <dd>
            {verification ? (
              <>
                <strong className={verification.exit_code ? "danger" : "success"}>
                  {verification.exit_code ? "Check failed" : "Match"}
                </strong>{" "}
                · {timestamp(verification.timestamp_utc)} {chip(verification.id)}
              </>
            ) : (
              <span className="muted">Not yet verified</span>
            )}
          </dd>
        </dl>
        {source.format?.toUpperCase() === "E01" && (
          <p className="muted">Verification covers the selected segment only.</p>
        )}
        {error?.source === source.evidence_id && <p className="error-banner">{error.message}</p>}
      </section>
      <Disclosure title="Acquisition & notes">
        <dl>
          <dt>Acquired</dt>
          <dd>{source.acquired_at || "Not recorded"}</dd>
          <dt>Intake time</dt>
          <dd className="mono">{source.created_at_utc}</dd>
          <dt>Notes</dt>
          <dd>{source.notes || "None"}</dd>
        </dl>
      </Disclosure>
      <Disclosure
        title="Processing log"
        extra={
          source.intake_errors.length
            ? source.intake_errors.length +
              " diagnostic" +
              (source.intake_errors.length === 1 ? "" : "s")
            : ""
        }
      >
        {scan && (
          <p>
            {scan.mode === "deep" ? "Deep scan" : "Quick scan"} {chip(scan.audit_id)} ·{" "}
            {scan.gap_count} {scan.gap_count === 1 ? "gap" : "gaps"}
            {scan.mode !== "deep" &&
              " · up to " + scan.edge_sectors.toLocaleString("en-US") + " sectors per edge"}
            {scan.mode === "deep" &&
              scan.sectors_read != null &&
              scan.gap_sectors != null &&
              scan.gap_count > 0 &&
              " · " +
                scan.sectors_read.toLocaleString("en-US") +
                " of " +
                scan.gap_sectors.toLocaleString("en-US") +
                " gap sectors read"}
            {scan.read_limit_reached && " · read limit reached"}
            {scan.skipped_gaps > 0 && " · skipped gaps: " + scan.skipped_gaps}
            {scan.failed_reads > 0 && " · incomplete reads: " + scan.failed_reads}
            {scan.probe_limit_reached && " · candidate limit reached"}
          </p>
        )}
        {parts.map((p) => (
          <div key={p.id}>
            <strong>
              P{p.id} · {p.fs_type}
            </strong>{" "}
            · sector {p.start_sector} · offset {p.byte_offset} bytes<p>{p.diagnostic}</p>
          </div>
        ))}
        {source.intake_errors.map((e) => (
          <div className="log-line" key={e.id}>
            {chip(e.id)}
            <code>
              {e.tool_name} · exit {e.exit_code}
            </code>
            {raw && e.tool_name === "mmls" && <span>Volume detected at sector 0</span>}
          </div>
        ))}
      </Disclosure>
      <Disclosure title="Extracted files" extra={extracted.length}>
        {!extracted.length && "No extractions"}
        {extracted.map((f) => (
          <div className="log-line" key={f.id}>
            <button className="fold" onClick={() => focus(f.id)}>
              P{f.partition_id} · {f.original_path}
            </button>
            {chip(f.audit_id)}
          </div>
        ))}
      </Disclosure>
    </article>
  );
  const entries = listing?.result?.entries.filter((e) => e.name !== "." && e.name !== "..") || [];
  const directory = !blocked && part && (
    <section className="directory">
      <div className="row-between">
        <div style={{ display: "flex", alignItems: "center", gap: 4, minWidth: 0 }}>
          <IconButton
            label={
              loc.path.length ? "Up to parent folder (Alt+Up)" : "Back to evidence image (Alt+Up)"
            }
            onClick={goUp}
          >
            <ArrowUp size={15} />
          </IconButton>
          <div className="crumbs">
            <button onClick={() => navigate({ source: loc.source, path: [] })}>
              {loc.source} · {source.label}
            </button>
            {[part.fs_type, ...loc.path.map((e) => e.name)].map((name, i) => (
              <button key={i} onClick={() => navigate({ ...loc, path: loc.path.slice(0, i) })}>
                <ChevronRight size={14} />
                {i ? name : "P" + part.id + " · " + name}
              </button>
            ))}
          </div>
        </div>
        <IconButton
          label="Refresh directory"
          disabled={!listing?.result && !listing?.error}
          onClick={() => void load(loc)}
        >
          <RefreshCw size={15} />
        </IconButton>
      </div>
      {listing?.error && <p className="error-banner">{listing.error}</p>}
      {listing?.result ? (
        <>
          <div className="dir-meta">
            <Clock3 size={13} /> Directory listing {chip(listing.result.audit_id)} ·{" "}
            {entries.length} entries
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th>Inode</th>
                  <th>Metadata</th>
                </tr>
              </thead>
              <tbody>
                {loc.path.length > 0 && (
                  <tr>
                    <td>
                      <button className="entry-name" onClick={goUp}>
                        <CornerLeftUp size={15} /> ..
                      </button>
                    </td>
                    <td className="muted">Parent folder</td>
                    <td className="mono muted"></td>
                    <td />
                  </tr>
                )}
                {entries.map((e, i) => {
                  const isDir = folder(e),
                    regular = e.entry_type.startsWith("r/r");
                  const path =
                    "/" +
                    [...loc.path, e].map((f) => f.name).join("/") +
                    (e.deleted ? " (deleted)" : "");
                  return (
                    <tr key={i}>
                      <td>
                        <button
                          className="entry-name"
                          disabled={!isDir && !regular}
                          onClick={() =>
                            isDir
                              ? navigate({ ...loc, path: [...loc.path, e] })
                              : focus({ name: path, partition_id: part.id, inode: e.inode })
                          }
                        >
                          {isDir ? <Folder size={15} /> : <File size={15} />} {e.name}
                        </button>
                        {e.deleted && <span className="danger"> Deleted</span>}
                      </td>
                      <td title={e.entry_type}>
                        {isDir
                          ? "Folder"
                          : regular
                            ? "File"
                            : e.entry_type.toLowerCase().startsWith("v/")
                              ? "Virtual"
                              : e.entry_type}
                      </td>
                      <td className="mono">{e.inode}</td>
                      <td>
                        <IconButton
                          label={"Inspect metadata for " + e.name}
                          onClick={() => void inspect(e)}
                        >
                          <FileSearch size={15} />
                        </IconButton>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      ) : (
        !listing?.error && <p>Loading directory…</p>
      )}
      {details && (
        <>
          <h3>
            {details.name} {details.data && chip(details.data.audit_id)}
          </h3>
          <pre className="pre-box">
            {details.error || details.data?.stdout || details.data?.stderr || "Loading metadata…"}
          </pre>
        </>
      )}
    </section>
  );
  return { explorer, body: directory || properties, source: source.evidence_id };
}
