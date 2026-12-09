import { useState, type FormEvent } from "react";
import { runIntake } from "../api/client";

interface IntakeModalProps {
  onClose: () => void;
  onSuccess: (caseName: string) => void;
}

export function IntakeModal({ onClose, onSuccess }: IntakeModalProps) {
  const [imagePath, setImagePath] = useState("");
  const [caseName, setCaseName] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!imagePath.trim() || !caseName.trim()) {
      setError("Both image path and case name are required.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await runIntake(imagePath.trim(), caseName.trim());
      onSuccess(caseName.trim());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Intake failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="panel-header">
          <span className="panel-title">New Disk Image Intake</span>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>
        <p className="muted" style={{ marginTop: 0 }}>
          Mounts the image read-only inside the network-isolated worker, computes SHA-256,
          discovers partitions, and runs baseline artifact extraction.
        </p>
        {error && <div className="error-banner">{error}</div>}
        <form onSubmit={handleSubmit}>
          <div className="form-field">
            <label htmlFor="intake-image-path">Host Disk Image Path (.dd, .raw, .E01)</label>
            <input
              id="intake-image-path"
              className="input mono"
              placeholder="/path/to/evidence/disk.E01"
              value={imagePath}
              onChange={(e) => setImagePath(e.target.value)}
              disabled={submitting}
            />
          </div>
          <div className="form-field">
            <label htmlFor="intake-case-name">Case Name (alphanumeric, ., _, -)</label>
            <input
              id="intake-case-name"
              className="input mono"
              placeholder="workstation_01"
              value={caseName}
              onChange={(e) => setCaseName(e.target.value)}
              disabled={submitting}
            />
          </div>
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
