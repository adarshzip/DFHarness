import { useEffect, useState } from "react";
import { FileText, Folder, HardDrive } from "lucide-react";
import {
  getInodeMetadata,
  inspectExtractedFile,
  listPartitionDir,
} from "../api/client";
import type {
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
  onSelectAuditId: (auditId: number) => void;
  onAuditRecorded: () => void;
}

interface Crumb {
  label: string;
  inode?: string;
}

export function EvidenceTree({
  caseName,
  partitions,
  extractedFiles,
  onSelectAuditId,
  onAuditRecorded,
}: EvidenceTreeProps) {
  const [selectedPartId, setSelectedPartId] = useState<number | null>(
    partitions[0]?.id ?? null
  );
  const [breadcrumbs, setBreadcrumbs] = useState<Crumb[]>([{ label: "/" }]);
  const [entries, setEntries] = useState<FlsEntry[]>([]);
  const [dirAuditId, setDirAuditId] = useState<number | null>(null);
  const [dirLoading, setDirLoading] = useState(false);
  const [dirError, setDirError] = useState<string | null>(null);

  const [istatResult, setIstatResult] = useState<IstatResult | null>(null);
  const [istatTarget, setIstatTarget] = useState<string | null>(null);
  const [istatLoading, setIstatLoading] = useState(false);

  const [selectedFileId, setSelectedFileId] = useState<number | null>(null);
  const [inspectMode, setInspectMode] = useState<InspectMode>("text");
  const [inspectOffset, setInspectOffset] = useState(0);
  const [inspectResult, setInspectResult] = useState<InspectResult | null>(null);
  const [inspectError, setInspectError] = useState<string | null>(null);
  const [inspectLoading, setInspectLoading] = useState(false);

  useEffect(() => {
    setSelectedPartId(partitions[0]?.id ?? null);
    setBreadcrumbs([{ label: "/" }]);
    setEntries([]);
    setIstatResult(null);
    setSelectedFileId(null);
    setInspectResult(null);
  }, [caseName, partitions]);

  useEffect(() => {
    if (!selectedPartId) return;
    const current = breadcrumbs[breadcrumbs.length - 1];
    let cancelled = false;
    setDirLoading(true);
    setDirError(null);
    listPartitionDir(caseName, selectedPartId, current?.inode)
      .then((res) => {
        if (cancelled) return;
        setEntries(res.entries);
        setDirAuditId(res.audit_id);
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
          {dirAuditId !== null && (
            <button
              type="button"
              className="audit-chip"
              onClick={() => onSelectAuditId(dirAuditId)}
            >
              audit #{dirAuditId}
            </button>
          )}
        </div>

        {partitions.length === 0 ? (
          <p className="muted">No partitions discovered.</p>
        ) : (
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
            {partitions.map((part) => (
              <button
                key={part.id}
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

        <div style={{ display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap", marginBottom: 8 }}>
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
              {istatResult && (
                <button
                  type="button"
                  className="audit-chip"
                  onClick={() => onSelectAuditId(istatResult.audit_id)}
                >
                  audit #{istatResult.audit_id}
                </button>
              )}
            </div>
            {istatLoading ? (
              <p className="muted">Running istat...</p>
            ) : istatResult ? (
              <pre className="pre-box">{istatResult.stdout || istatResult.stderr}</pre>
            ) : (
              <p className="muted">Select an entry and click istat to inspect $SI / $FN timestamps and data runs.</p>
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
                      No extracted files recorded for this case.
                    </td>
                  </tr>
                ) : (
                  extractedFiles.map((ef) => (
                    <tr
                      key={ef.id}
                      className={ef.id === selectedFileId ? "row-highlight" : ""}
                    >
                      <td className="mono">
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ border: "none", background: "transparent", padding: 0, textAlign: "left" }}
                          onClick={() => handleInspectExtracted(ef.id, inspectMode, 0)}
                        >
                          {ef.original_path}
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
                File Viewer {inspectResult ? `(${inspectResult.original_path})` : ""}
              </span>
              {inspectResult && (
                <button
                  type="button"
                  className="audit-chip"
                  onClick={() => onSelectAuditId(inspectResult.audit_id)}
                >
                  audit #{inspectResult.audit_id}
                </button>
              )}
            </div>

            {selectedFileId !== null && (
              <div style={{ display: "flex", gap: 6, marginBottom: 8, alignItems: "center" }}>
                {(["text", "hex", "strings"] as InspectMode[]).map((m) => (
                  <button
                    key={m}
                    type="button"
                    className={`btn btn-sm ${inspectMode === m ? "btn-primary" : ""}`}
                    onClick={() => handleInspectExtracted(selectedFileId, m, inspectOffset)}
                  >
                    {m}
                  </button>
                ))}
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
              </div>
            )}

            {inspectError && <div className="error-banner">{inspectError}</div>}
            {inspectLoading ? (
              <p className="muted">Reading file slice...</p>
            ) : inspectResult ? (
              <>
                <div className="muted mono" style={{ fontSize: 11, marginBottom: 6 }}>
                  offset {inspectResult.offset} | read {inspectResult.bytes_read} /{" "}
                  {inspectResult.total_size_bytes} bytes | sha256 {inspectResult.sha256.slice(0, 16)}
                </div>
                <pre className="pre-box">{inspectResult.content || "(empty slice)"}</pre>
              </>
            ) : (
              <p className="muted">Click an extracted file to inspect text, hex, or strings.</p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
