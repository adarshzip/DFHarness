import { useMemo, useState } from "react";
import type { AuditEntry } from "../api/types";

interface AuditLogProps {
  entries: AuditEntry[];
  open: (id: number) => void;
}

export function AuditLog({ entries, open }: AuditLogProps) {
  const [initiatorFilter, setInitiatorFilter] = useState<string>("agent");
  const [search, setSearch] = useState("");

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((entry) => {
      if (initiatorFilter !== "all" && entry.initiator !== initiatorFilter) {
        return false;
      }
      if (!q) return true;
      return (
        (entry.evidence_id || "case").toLowerCase().includes(q) ||
        entry.tool_name.toLowerCase().includes(q) ||
        entry.command_line.toLowerCase().includes(q) ||
        String(entry.id) === q
      );
    });
  }, [entries, initiatorFilter, search]);

  const [lookup, setLookup] = useState("");
  return (
    <div>
      <form
        className="actions"
        onSubmit={(e) => {
          e.preventDefault();
          open(Number(lookup));
        }}
      >
        <input
          className="input"
          type="number"
          min={1}
          required
          placeholder="Any audit ID"
          value={lookup}
          onChange={(e) => setLookup(e.target.value)}
        />
        <button className="btn">Look up</button>
      </form>
      <div className="panel-card">
        <div className="panel-header" style={{ marginBottom: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span className="panel-title">
              Recent audit records ({filtered.length} / {entries.length})
            </span>
          </div>
          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
            <select
              className="select"
              value={initiatorFilter}
              onChange={(e) => setInitiatorFilter(e.target.value)}
            >
              <option value="all">All Initiators</option>
              <option value="intake">intake</option>
              <option value="human">human</option>
              <option value="agent">agent</option>
            </select>
            <input
              className="input"
              style={{ width: 200 }}
              placeholder="Search tool or command..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>
      </div>

      <div className="table-wrap" style={{ maxHeight: 540 }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Timestamp (UTC)</th>
              <th>Initiator</th>
              <th>Tool</th>
              <th>Command</th>
              <th>Exit</th>
              <th>Output SHA-256</th>
              <th>Duration</th>
            </tr>
          </thead>
          <tbody>
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={8} className="muted">
                  No audit records match the current filter.
                </td>
              </tr>
            ) : (
              filtered.map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">
                    <button className="audit-chip" onClick={() => open(entry.id)}>
                      #{entry.id} · {entry.evidence_id || "Case"}
                    </button>
                  </td>
                  <td className="mono muted">{entry.timestamp_utc}</td>
                  <td>
                    <span className={`badge badge-${entry.initiator}`}>{entry.initiator}</span>
                  </td>
                  <td className="mono">{entry.tool_name}</td>
                  <td className="mono" style={{ maxWidth: 360, wordBreak: "break-word" }}>
                    {entry.command_line}
                  </td>
                  <td className="mono">{entry.exit_code}</td>
                  <td className="mono muted" title={entry.output_sha256}>
                    {entry.output_sha256.slice(0, 12)}
                  </td>
                  <td className="mono muted">{entry.duration_ms} ms</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
