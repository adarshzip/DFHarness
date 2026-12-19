import { useState } from "react";
import { Check, Download, RotateCcw, X } from "lucide-react";
import { getExportUrl, updateFindingStatus } from "../api/client";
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
  const [includeUnverified, setIncludeUnverified] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const visible = filter === "all" ? findings : findings.filter((item) => item.status === filter);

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
        <div className="panel-header" style={{ flexWrap: "wrap" }}>
          <span className="panel-title">Findings Ledger ({findings.length})</span>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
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
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 8,
            paddingTop: 8,
            borderTop: "1px solid var(--border)",
          }}
        >
          <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12 }}>
            <input
              type="checkbox"
              checked={includeUnverified}
              onChange={(e) => setIncludeUnverified(e.target.checked)}
            />
            <span className="muted">Include unverified leads in export</span>
          </label>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            <a
              className="btn btn-sm"
              style={{ textDecoration: "none" }}
              href={getExportUrl(caseName, "markdown", includeUnverified)}
              download={`${caseName}_report.md`}
            >
              <Download size={12} />
              <span>Export MD</span>
            </a>
            <a
              className="btn btn-sm"
              style={{ textDecoration: "none" }}
              href={getExportUrl(caseName, "json", includeUnverified)}
              download={`${caseName}_report.json`}
            >
              <Download size={12} />
              <span>Export JSON</span>
            </a>
            <a
              className="btn btn-sm"
              style={{ textDecoration: "none" }}
              href={getExportUrl(caseName, "reproduce", includeUnverified)}
              download={`${caseName}_reproduce.sh`}
            >
              <Download size={12} />
              <span>Reproduce (.sh)</span>
            </a>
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
                <span className="panel-title">
                  {finding.sources?.length ? `${finding.sources.join(" + ")} · ` : ""}
                  {finding.title}
                </span>
                <span className={`badge badge-${finding.status}`}>{finding.status}</span>
              </div>
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  className="btn btn-sm btn-primary"
                  disabled={!finding.audit_ids?.length}
                  onClick={() => onSelectAuditId(finding.audit_ids[0])}
                >
                  Review evidence
                </button>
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

            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                flexWrap: "wrap",
                gap: 8,
              }}
            >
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
