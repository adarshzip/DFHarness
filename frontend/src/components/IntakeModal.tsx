import { useEffect, useRef, useState, type FormEvent } from "react";
import { FolderOpen } from "lucide-react";
import { getIntakeJob, inspectImagePath, pickImageDialog, startIntakeJob } from "../api/client";
import type { PathInspectResult } from "../api/types";

interface IntakeModalProps {
  targetCase?: string;
  onClose: () => void;
  onSuccess: (caseName: string) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(2)} ${units[idx]}`;
}

export function IntakeModal({ targetCase, onClose, onSuccess }: IntakeModalProps) {
  const [imagePath, setImagePath] = useState("");
  const [caseName, setCaseName] = useState(targetCase || "");
  const [label, setLabel] = useState("");
  const [acquired, setAcquired] = useState("");
  const [notes, setNotes] = useState("");
  const caseNameTouched = useRef(false);
  const pathRequest = useRef(0);
  const [pathInfo, setPathInfo] = useState<PathInspectResult | null>(null);
  const [picking, setPicking] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const pollTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (pollTimerRef.current !== null) {
        window.clearInterval(pollTimerRef.current);
      }
    };
  }, []);

  async function handleInspect(rawPath: string) {
    const request = ++pathRequest.current;
    const trimmed = rawPath.trim();
    if (!trimmed) {
      setPathInfo(null);
      return;
    }
    try {
      const info = await inspectImagePath(trimmed);
      if (request !== pathRequest.current) return;
      setPathInfo(info);
      setImagePath(info.resolved_path);
      if (!targetCase && !caseNameTouched.current) {
        setCaseName(info.suggested_case_name);
      }
      setError(null);
    } catch (err) {
      setPathInfo(null);
      setError(err instanceof Error ? err.message : "Could not inspect path");
    }
  }

  async function handleBrowse() {
    pathRequest.current++;
    setPicking(true);
    setError(null);
    try {
      const res = await pickImageDialog();
      if (!res.cancelled && res.resolved_path) {
        setImagePath(res.resolved_path);
        setPathInfo({
          resolved_path: res.resolved_path,
          suggested_case_name: res.suggested_case_name || "case_01",
          segments: res.segments || [],
          segment_count: res.segment_count || 1,
          total_size_bytes: res.total_size_bytes || 0,
        });
        if (!targetCase && !caseNameTouched.current) {
          setCaseName(res.suggested_case_name || "case_01");
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "File picker failed");
    } finally {
      setPicking(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!imagePath.trim()) {
      setError("Image path is required.");
      return;
    }
    setSubmitting(true);
    setError(null);
    setLogs([]);

    try {
      const job = await startIntakeJob(imagePath.trim(), caseName.trim() || undefined, {
        add: Boolean(targetCase),
        label: label.trim(),
        acquired_at: acquired.trim(),
        notes: notes.trim(),
      });
      setLogs(job.logs);

      pollTimerRef.current = window.setInterval(() => {
        void getIntakeJob(job.job_id)
          .then((latest) => {
            setLogs(latest.logs);
            if (latest.status === "completed") {
              if (pollTimerRef.current !== null) {
                window.clearInterval(pollTimerRef.current);
                pollTimerRef.current = null;
              }
              setSubmitting(false);
              onSuccess(latest.case_name);
            } else if (latest.status === "failed") {
              if (pollTimerRef.current !== null) {
                window.clearInterval(pollTimerRef.current);
                pollTimerRef.current = null;
              }
              setSubmitting(false);
              setError(latest.error || "Intake failed");
            }
          })
          .catch((pollErr) => {
            if (pollTimerRef.current !== null) {
              window.clearInterval(pollTimerRef.current);
              pollTimerRef.current = null;
            }
            setSubmitting(false);
            setError(pollErr instanceof Error ? pollErr.message : "Failed to poll intake job");
          });
      }, 1000);
    } catch (err) {
      setSubmitting(false);
      setError(err instanceof Error ? err.message : "Intake failed");
    }
  }

  return (
    <div className="modal-backdrop" onClick={submitting ? undefined : onClose}>
      <div className="modal-card" style={{ width: 540 }} onClick={(e) => e.stopPropagation()}>
        <div className="panel-header">
          <span className="panel-title">
            {targetCase ? "Add evidence to " + targetCase : "Create case"}
          </span>
          <button type="button" className="btn btn-sm" onClick={onClose} disabled={submitting}>
            Close
          </button>
        </div>
        <p className="muted" style={{ marginTop: 0 }}>
          Select a disk image (.E01, .dd, .raw) or paste its path. Quotes from Finder or Terminal
          are stripped automatically.
        </p>
        {error && <div className="error-banner">{error}</div>}
        <form onSubmit={handleSubmit}>
          <div className="form-field">
            <label htmlFor="intake-image-path">Host Disk Image Path</label>
            <div style={{ display: "flex", gap: 6 }}>
              <input
                id="intake-image-path"
                className="input mono"
                style={{ flex: 1 }}
                placeholder="/path/to/evidence/disk.E01"
                value={imagePath}
                onChange={(e) => {
                  pathRequest.current++;
                  setPathInfo(null);
                  setImagePath(e.target.value);
                }}
                onBlur={() => {
                  if (imagePath.trim() && !submitting) {
                    void handleInspect(imagePath);
                  }
                }}
                disabled={submitting || picking}
              />
              <button
                type="button"
                className="btn"
                onClick={() => void handleBrowse()}
                disabled={submitting || picking}
              >
                <FolderOpen size={13} />
                <span>{picking ? "Opening..." : "Browse..."}</span>
              </button>
            </div>
            {pathInfo && (
              <div className="muted mono" style={{ fontSize: 11, marginTop: 4 }}>
                {pathInfo.segment_count} segment(s) | {formatBytes(pathInfo.total_size_bytes)}
                {pathInfo.segment_count > 1
                  ? ` (${pathInfo.segments[0]} .. ${pathInfo.segments[pathInfo.segments.length - 1]})`
                  : ""}
              </div>
            )}
          </div>
          <div className="form-field">
            <label htmlFor="intake-case-name">Case Name (alphanumeric, ., _, -)</label>
            <input
              id="intake-case-name"
              className="input mono"
              placeholder="auto-derived from image filename"
              value={caseName}
              onChange={(e) => {
                setCaseName(e.target.value);
                caseNameTouched.current = true;
              }}
              disabled={submitting || !!targetCase}
            />
          </div>
          <div className="form-field">
            <label htmlFor="source-label">Evidence label</label>
            <input
              className="input"
              id="source-label"
              value={label}
              maxLength={160}
              disabled={submitting}
              placeholder="e.g. SanDisk USB · defaults to filename"
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label htmlFor="source-date">Acquisition time and zone (optional)</label>
            <input
              className="input"
              id="source-date"
              value={acquired}
              maxLength={80}
              disabled={submitting}
              placeholder="YYYY-MM-DD HH:mm UTC"
              onChange={(e) => setAcquired(e.target.value)}
            />
          </div>
          <div className="form-field">
            <label htmlFor="source-notes">Examiner notes (optional)</label>
            <textarea
              className="input"
              id="source-notes"
              rows={2}
              value={notes}
              maxLength={2000}
              disabled={submitting}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>

          {logs.length > 0 && (
            <div className="form-field">
              <label>Worker Progress</label>
              <pre className="pre-box" style={{ maxHeight: 160 }}>
                {logs.join("\n")}
              </pre>
            </div>
          )}

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
            <button type="button" className="btn" onClick={onClose} disabled={submitting}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Running Intake..." : "Start Intake"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
