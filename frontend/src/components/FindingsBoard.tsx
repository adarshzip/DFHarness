import { useState } from "react";
import { Check, RotateCcw, X } from "lucide-react";
import { updateFindingStatus } from "../api/client";
import type { Finding, FindingStatus } from "../api/types";

interface FindingsBoardProps {
  caseName: string;
  findings: Finding[];
  onFindingsChanged: () => void;
  onSelectAuditId: (auditId: number) => void;
}

export function FindingsBoard({
  caseName,
  findings,
  onFindingsChanged,
  onSelectAuditId,
}: FindingsBoardProps) {
  const [filter, setFilter] = useState<"all" | FindingStatus>("all");
  const [busyId, setBusyId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const visible =
    filter === "all" ? findings : findings.filter((item) => item.status === filter);

  async function handleStatusChange(findingId: number, status: FindingStatus) {
    setBusyId(findingId);
    setError(null);
    try {
      await updateFindingStatus(caseName, findingId, status);
      onFindingsChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update finding");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div>
      <div className="panel-card">
        <div className="panel-header" style={{ marginBottom: 0 }}>
          <span className="panel-title">Findings Ledger ({findings.length})</span>
          <div style={{ display: "flex", gap: 6 }}>
            {(["all", "unverified", "verified", "rejected"] as const).map((statusKey) => (
              <button
                key={statusKey}
                type="button"
                className={`btn btn-sm ${filter === statusKey ? "btn-primary" : ""}`}
                onClick={() => setFilter(statusKey)}
              >
                {statusKey}
              </button>
            ))}
          </div>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {visible.length === 0 ? (
        <div className="panel-card">
          <p className="muted" style={{ margin: 0 }}>
            No findings match the current filter. Ask the agent to investigate artifacts and record
            leads.
          </p>
        </div>
      ) : (
        visible.map((finding) => (
          <div key={finding.id} className="panel-card">
            <div className="panel-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span className="mono muted">#{finding.id}</span>
                <span className="panel-title">{finding.title}</span>
                <span className={`badge badge-${finding.status}`}>{finding.status}</span>
              </div>
              <div style={{ display: "flex", gap: 6 }}>
                {finding.status !== "verified" && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyId === finding.id}
                    onClick={() => handleStatusChange(finding.id, "verified")}
                  >
                    <Check size={12} color="#22c55e" />
                    <span>Verify</span>
                  </button>
                )}
                {finding.status !== "rejected" && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyId === finding.id}
                    onClick={() => handleStatusChange(finding.id, "rejected")}
                  >
                    <X size={12} color="#ef4444" />
                    <span>Reject</span>
                  </button>
                )}
                {finding.status !== "unverified" && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyId === finding.id}
                    onClick={() => handleStatusChange(finding.id, "unverified")}
                  >
                    <RotateCcw size={12} />
                    <span>Reset</span>
                  </button>
                )}
              </div>
            </div>

            <div className="split-grid" style={{ marginBottom: 8 }}>
              <div>
                <div className="muted" style={{ fontSize: 11, fontWeight: 600 }}>
                  OBSERVATION
                </div>
                <p style={{ margin: "4px 0 0 0" }}>{finding.observation}</p>
              </div>
              <div>
                <div className="muted" style={{ fontSize: 11, fontWeight: 600 }}>
                  ASSESSMENT
                </div>
                <p style={{ margin: "4px 0 0 0" }}>{finding.assessment}</p>
              </div>
            </div>

            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <span className="muted" style={{ fontSize: 11 }}>
                  Audit Citations:
                </span>
                {finding.audit_ids.map((aid) => (
                  <button
                    key={aid}
                    type="button"
                    className="audit-chip"
                    onClick={() => onSelectAuditId(aid)}
                  >
                    audit #{aid}
                  </button>
                ))}
              </div>
              <span className="mono muted" style={{ fontSize: 11 }}>
                {JSON.stringify(finding.artifact_ref)}
              </span>
            </div>
          </div>
        ))
      )}
    </div>
  );
}
