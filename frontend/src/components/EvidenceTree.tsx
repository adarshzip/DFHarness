import { useEffect, useState } from "react";
import { FileText, Folder, HardDrive } from "lucide-react";
import { getInodeMetadata, inspectExtractedFile, listPartitionDir } from "../api/client";
import type {
  Evidence,
  ExtractedFile,
  FlsEntry,
  InspectMode,
  InspectResult,
  IstatResult,
  Partition,
} from "../api/types";

interface EvidenceTreeProps {
  caseName: string;
  partitions: Partition[];
  extractedFiles: ExtractedFile[];
  focus: (file: import("./Files").Target) => void;
  onSelectAuditId: (auditId: number) => void;
  onAuditRecorded: () => void;
}

interface Crumb {
  label: string;
  inode?: string;
}

export function EvidenceTree({
  sources,
  onAdd,
  ...props
}: EvidenceTreeProps & {
  sources: Evidence[];
  onAdd: () => void;
}) {
  const [sourceId, setSourceId] = useState(sources.at(-1)?.evidence_id);
  const source = sources.find((s) => s.evidence_id === sourceId);
  const volumes = props.partitions.filter((p) => p.evidence_id === sourceId);
  return (
    <>
      <section className="panel-card">
        <div className="panel-header">
          <span className="panel-title">Evidence sources</span>
          <button className="btn btn-primary btn-sm" onClick={onAdd}>
            + Add evidence
          </button>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 12 }}>
          {sources.map((s) => (
            <button
              key={s.evidence_id}
              className={"btn btn-sm" + (s === source ? " btn-primary" : "")}
              aria-pressed={s === source}
              onClick={() => setSourceId(s.evidence_id)}
            >
              <strong>{s.evidence_id}</strong> {s.label} · {s.status}
            </button>
          ))}
        </div>
        {source && (
          <div style={{ overflowWrap: "anywhere", lineHeight: 1.7 }}>
            {source.diagnostic && <div className="error-banner">{source.diagnostic}</div>}
            {volumes.map((p) => (
              <div key={p.id}>
                <strong>
                  p{p.id} · {p.fs_type} · {p.profile}
                </strong>{" "}
                — {p.diagnostic}
              </div>
            ))}
            {source.intake_errors.length > 0 && (
              <details>
                <summary style={{ cursor: "pointer" }}>
                  Nonzero intake exits ({source.intake_errors.length})
                </summary>
                <p className="muted">
                  An image without a partition table can fail mmls and still open at sector 0.
                </p>
                {source.intake_errors.map((err) => (
                  <button
                    key={err.id}
                    className="audit-chip"
                    onClick={() => props.onSelectAuditId(err.id)}
                  >
                    #{err.id} {err.tool_name} · exit {err.exit_code}
                  </button>
                ))}
              </details>
            )}
            <details>
              <summary style={{ cursor: "pointer" }}>
                Selected file · {source.format} · {source.image_size_bytes.toLocaleString()} bytes ·
                SHA-256 {source.image_sha256.slice(0, 12)}
              </summary>
              <div className="mono muted">
                {source.host_path}
                <br />
                SHA-256 {source.image_sha256 || "unavailable"}
              </div>
              Intake {source.created_at_utc}{" "}
              {source.acquired_at && " · Acquired " + source.acquired_at}
              <div style={{ whiteSpace: "pre-wrap" }}>{source.notes}</div>
            </details>
          </div>
        )}
        <small className="muted">
          Selection filters this browser. Chat and SQL cover the case. Use the evidence ID to narrow
          a request.
        </small>
      </section>
      <SourceBrowser
        key={sourceId}
        {...props}
        partitions={volumes}
        extractedFiles={props.extractedFiles.filter((f) => f.evidence_id === sourceId)}
      />
    </>
  );
}

function SourceBrowser({
  caseName,
  partitions,
  extractedFiles,
  focus,
  onSelectAuditId,
  onAuditRecorded,
}: EvidenceTreeProps) {
  const [selectedPartId, setSelectedPartId] = useState<number | null>(
    partitions.find((p) => p.profile !== "unsupported")?.id ?? null
  );
  const [breadcrumbs, setBreadcrumbs] = useState<Crumb[]>([{ label: "/" }]);
  const [entries, setEntries] = useState<FlsEntry[]>([]);
  const [dirLoading, setDirLoading] = useState(false);
  const [dirError, setDirError] = useState<string | null>(null);

  const [istatResult, setIstatResult] = useState<IstatResult | null>(null);
  const [istatTarget, setIstatTarget] = useState<string | null>(null);
  const [istatLoading, setIstatLoading] = useState(false);

  const [selectedFileId, setSelectedFileId] = useState<number | null>(null);
  const [inspectMode, setInspectMode] = useState<InspectMode>("text");
  const [showImagePreview, setShowImagePreview] = useState(false);
  const [inspectOffset, setInspectOffset] = useState(0);
  const [inspectResult, setInspectResult] = useState<InspectResult | null>(null);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [inspectLoading, setInspectLoading] = useState(false);

  const selectedFile = extractedFiles.find((f) => f.id === selectedFileId) ?? null;
  const isImageFile = Boolean(
    selectedFile && /\.(jpg|jpeg|png|gif|webp|bmp)$/i.test(selectedFile.original_path)
  );

  useEffect(() => {
    if (!selectedPartId) return;
    const current = breadcrumbs[breadcrumbs.length - 1];
    let cancelled = false;
    setEntries([]);
    setDirLoading(true);
    setDirError(null);
    listPartitionDir(caseName, selectedPartId, current?.inode)
      .then((res) => {
        if (cancelled) return;
        if (res.exit_code !== 0)
          setDirError("Directory listing failed. See audit #" + res.audit_id);
        else setEntries(res.entries);
        onAuditRecorded();
      })
      .catch((err) => {
        if (!cancelled) {
          setDirError(err instanceof Error ? err.message : "Failed to list directory");
        }
      })
      .finally(() => {
        if (!cancelled) setDirLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [caseName, selectedPartId, breadcrumbs]);

  async function handleInspectInode(entry: FlsEntry) {
    if (!selectedPartId) return;
    setIstatLoading(true);
    setIstatTarget(`${entry.name} (${entry.inode})`);
    try {
      const res = await getInodeMetadata(caseName, selectedPartId, entry.inode);
      setIstatResult(res);
      onAuditRecorded();
    } catch (err) {
      setDirError(err instanceof Error ? err.message : "istat failed");
    } finally {
      setIstatLoading(false);
    }
  }

  async function handleInspectExtracted(fileId: number, mode: InspectMode, offset: number) {
    setSelectedFileId(fileId);
    setShowImagePreview(false);
    setInspectMode(mode);
    setInspectOffset(offset);
    setInspectLoading(true);
    setInspectError(null);
    try {
      const res = await inspectExtractedFile(caseName, fileId, mode, offset, 8192);
      setInspectResult(res);
      onAuditRecorded();
    } catch (err) {
      setInspectError(err instanceof Error ? err.message : "Failed to inspect file");
    } finally {
      setInspectLoading(false);
    }
  }

  function handleSelectExtractedRow(ef: ExtractedFile) {
    const looksLikeImage = /\.(jpg|jpeg|png|gif|webp|bmp)$/i.test(ef.original_path);
    if (looksLikeImage) {
      setSelectedFileId(ef.id);
      setShowImagePreview(true);
      setInspectError(null);
      setInspectResult(null);
      return;
    }
    void handleInspectExtracted(ef.id, inspectMode, 0);
  }

  function handleEnterDir(entry: FlsEntry) {
    if (entry.name === "." || entry.name === "..") return;
    setBreadcrumbs((prev) => [...prev, { label: entry.name, inode: entry.inode }]);
  }

  return (
    <div>
      <div className="panel-card">
        <div className="panel-header">
          <span className="panel-title">
            <HardDrive size={14} style={{ verticalAlign: "-2px", marginRight: 6 }} />
            Partitions &amp; Filesystem Browser
          </span>
        </div>

        {partitions.length === 0 ? (
          <p className="muted">No partitions discovered.</p>
        ) : (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
            {partitions.map((part) => (
              <button
                key={part.id}
                disabled={part.profile === "unsupported"}
                type="button"
                className={`btn btn-sm ${part.id === selectedPartId ? "btn-primary" : ""}`}
                onClick={() => {
                  setSelectedPartId(part.id);
                  setBreadcrumbs([{ label: "/" }]);
                  setIstatResult(null);
                }}
              >
                <span className="mono">p{part.id}</span>
                <span>{part.fs_type}</span>
                <span className="muted">sector {part.start_sector}</span>
              </button>
            ))}
          </div>
        )}

        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 4,
            flexWrap: "wrap",
            marginBottom: 8,
          }}
        >
          {breadcrumbs.map((crumb, idx) => (
            <button
              key={`${crumb.label}-${idx}`}
              type="button"
              className="btn btn-sm mono"
              onClick={() => setBreadcrumbs((prev) => prev.slice(0, idx + 1))}
            >
              {crumb.label}
            </button>
          ))}
        </div>

        {dirError && <div className="error-banner">{dirError}</div>}

        <div className="split-grid">
          <div className="table-wrap" style={{ maxHeight: 300 }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th>Inode</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {dirLoading ? (
                  <tr>
                    <td colSpan={4} className="muted">
                      Running fls...
                    </td>
                  </tr>
                ) : entries.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="muted">
                      No directory entries.
                    </td>
                  </tr>
                ) : (
                  entries.map((entry, idx) => {
                    const isDir = entry.entry_type.startsWith("d/");
                    return (
                      <tr key={`${entry.inode}-${entry.name}-${idx}`}>
                        <td className="mono">
                          {isDir ? (
                            <button
                              type="button"
                              className="btn btn-sm"
                              style={{ border: "none", background: "transparent", padding: 0 }}
                              onClick={() => handleEnterDir(entry)}
                            >
                              <Folder size={13} color="#60a5fa" />
                              <span>{entry.name}</span>
                            </button>
                          ) : (
                            <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                              <FileText size={13} color="#9aa6b4" />
                              <span>{entry.name}</span>
                            </span>
                          )}
                          {entry.deleted && (
                            <span className="badge badge-rejected" style={{ marginLeft: 6 }}>
                              deleted
                            </span>
                          )}
                        </td>
                        <td className="mono muted">{entry.entry_type}</td>
                        <td className="mono">{entry.inode}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => handleInspectInode(entry)}
                          >
                            istat
                          </button>
                          {entry.entry_type.startsWith("r/r") && selectedPartId && (
                            <button
                              className="btn btn-sm"
                              onClick={() =>
                                focus({
                                  partition_id: selectedPartId,
                                  inode: entry.inode,
                                  name:
                                    "/" +
                                    [...breadcrumbs.slice(1).map((c) => c.label), entry.name].join(
                                      "/"
                                    ) +
                                    (entry.deleted ? " (deleted)" : ""),
                                })
                              }
                            >
                              Open file
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div className="panel-card" style={{ marginBottom: 0 }}>
            <div className="panel-header">
              <span className="panel-title">
                Inode Metadata {istatTarget ? `(${istatTarget})` : ""}
              </span>
            </div>
            {istatLoading ? (
              <p className="muted">Running istat...</p>
            ) : istatResult ? (
              <pre className="pre-box">{istatResult.stdout || istatResult.stderr}</pre>
            ) : (
              <p className="muted">
                Select an entry and click istat to inspect $SI / $FN timestamps and data runs.
              </p>
            )}
          </div>
        </div>
      </div>

      <div className="panel-card">
        <div className="panel-header">
          <span className="panel-title">Extracted Artifacts ({extractedFiles.length})</span>
        </div>
        <div className="split-grid">
          <div className="table-wrap" style={{ maxHeight: 300 }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Original Path</th>
                  <th>Size</th>
                  <th>SHA-256</th>
                  <th>Audit</th>
                </tr>
              </thead>
              <tbody>
                {extractedFiles.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="muted">
                      No extracted files recorded for this source.
                    </td>
                  </tr>
                ) : (
                  extractedFiles.map((ef) => (
                    <tr key={ef.id} className={ef.id === selectedFileId ? "row-highlight" : ""}>
                      <td className="mono">
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{
                            border: "none",
                            background: "transparent",
                            padding: 0,
                            textAlign: "left",
                          }}
                          onClick={() => handleSelectExtractedRow(ef)}
                        >
                          p{ef.partition_id} · {ef.original_path}
                        </button>
                      </td>
                      <td className="mono">{ef.size_bytes} B</td>
                      <td className="mono muted" title={ef.sha256}>
                        {ef.sha256.slice(0, 12)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="audit-chip"
                          onClick={() => onSelectAuditId(ef.audit_id)}
                        >
                          #{ef.audit_id}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="panel-card" style={{ marginBottom: 0 }}>
            <div className="panel-header">
              <span className="panel-title">
                File Viewer{" "}
                {selectedFile
                  ? `(${selectedFile.original_path})`
                  : inspectResult
                    ? `(${inspectResult.original_path})`
                    : ""}
              </span>
            </div>

            {selectedFileId !== null && (
              <div
                style={{
                  display: "flex",
                  gap: 6,
                  marginBottom: 8,
                  alignItems: "center",
                  flexWrap: "wrap",
                }}
              >
                {isImageFile && (
                  <button
                    type="button"
                    className={`btn btn-sm ${showImagePreview ? "btn-primary" : ""}`}
                    onClick={() => setShowImagePreview(true)}
                  >
                    image
                  </button>
                )}
                {(["text", "hex", "strings"] as InspectMode[]).map((m) => (
                  <button
                    key={m}
                    type="button"
                    className={`btn btn-sm ${!showImagePreview && inspectMode === m ? "btn-primary" : ""}`}
                    onClick={() => handleInspectExtracted(selectedFileId, m, inspectOffset)}
                  >
                    {m}
                  </button>
                ))}
                {!showImagePreview && (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={inspectOffset === 0}
                      onClick={() =>
                        handleInspectExtracted(
                          selectedFileId,
                          inspectMode,
                          Math.max(0, inspectOffset - 8192)
                        )
                      }
                    >
                      Prev 8K
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={
                        !inspectResult ||
                        inspectOffset + inspectResult.bytes_read >= inspectResult.total_size_bytes
                      }
                      onClick={() =>
                        handleInspectExtracted(selectedFileId, inspectMode, inspectOffset + 8192)
                      }
                    >
                      Next 8K
                    </button>
                  </>
                )}
              </div>
            )}

            {inspectError && <div className="error-banner">{inspectError}</div>}
            {showImagePreview && selectedFile ? (
              <div>
                <div className="muted mono" style={{ fontSize: 11, marginBottom: 6 }}>
                  {selectedFile.size_bytes} bytes | sha256 {selectedFile.sha256.slice(0, 16)}
                </div>
                <img
                  src={`/api/cases/${encodeURIComponent(caseName)}/extracted/${selectedFile.id}/raw`}
                  alt={selectedFile.original_path}
                  style={{
                    maxWidth: "100%",
                    maxHeight: 300,
                    borderRadius: 4,
                    border: "1px solid var(--border)",
                  }}
                />
              </div>
            ) : inspectLoading ? (
              <p className="muted">Reading file slice...</p>
            ) : inspectResult ? (
              <>
                <div className="muted mono" style={{ fontSize: 11, marginBottom: 6 }}>
                  offset {inspectResult.offset} | read {inspectResult.bytes_read} /{" "}
                  {inspectResult.total_size_bytes} bytes | sha256{" "}
                  {inspectResult.sha256.slice(0, 16)}
                </div>
                <pre className="pre-box">{inspectResult.content || "(empty slice)"}</pre>
              </>
            ) : (
              <p className="muted">
                Click an extracted file to inspect image, text, hex, or strings.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
