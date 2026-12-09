import { useEffect, useMemo, useState } from "react";
import {
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { Play } from "lucide-react";
import { queryArtifacts } from "../api/client";
import type { QueryResult } from "../api/types";

interface ArtifactTablesProps {
  caseName: string;
  artifactTables: Record<string, number>;
  onSelectAuditId: (auditId: number) => void;
  onAuditRecorded: () => void;
}

export function ArtifactTables({
  caseName,
  artifactTables,
  onSelectAuditId,
  onAuditRecorded,
}: ArtifactTablesProps) {
  const tableNames = Object.keys(artifactTables);
  const [sql, setSql] = useState("");
  const [limit, setLimit] = useState(100);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sorting, setSorting] = useState<SortingState>([]);
  const [globalFilter, setGlobalFilter] = useState("");

  async function executeSql(queryText: string, rowLimit = limit) {
    if (!queryText.trim()) return;
    setLoading(true);
    setError(null);
    setSorting([]);
    try {
      const res = await queryArtifacts(caseName, queryText, rowLimit);
      setResult(res);
      onAuditRecorded();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Query failed");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setResult(null);
    setError(null);
    setGlobalFilter("");
    const firstTable = Object.keys(artifactTables)[0];
    if (firstTable) {
      const initialSql = `SELECT * FROM ${firstTable} LIMIT 100`;
      setSql(initialSql);
      void executeSql(initialSql, 100);
    } else {
      setSql("");
    }
  }, [caseName]);

  const rowsData = useMemo(() => {
    if (!result) return [];
    return result.rows.map((row) => {
      const obj: Record<string, string> = {};
      result.columns.forEach((col, idx) => {
        const val = row[idx];
        obj[col] = val === null || val === undefined ? "" : String(val);
      });
      return obj;
    });
  }, [result]);

  const columns = useMemo<ColumnDef<Record<string, string>>[]>(() => {
    if (!result) return [];
    return result.columns.map((col) => ({
      id: col,
      accessorFn: (row) => row[col] ?? "",
      header: col,
      cell: (info) => <span className="mono">{String(info.getValue() ?? "")}</span>,
    }));
  }, [result]);

  const table = useReactTable({
    data: rowsData,
    columns,
    state: { sorting, globalFilter },
    onSortingChange: setSorting,
    onGlobalFilterChange: setGlobalFilter,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
  });

  if (tableNames.length === 0) {
    return (
      <div className="panel-card">
        <p className="muted" style={{ margin: 0 }}>
          No artifact tables are indexed in artifacts.duckdb for this case.
        </p>
      </div>
    );
  }

  return (
    <div>
      <div className="panel-card">
        <div className="panel-header">
          <span className="panel-title">Indexed Artifact Tables (Read-Only DuckDB)</span>
          {result && (
            <button
              type="button"
              className="audit-chip"
              onClick={() => onSelectAuditId(result.audit_id)}
            >
              audit #{result.audit_id}
            </button>
          )}
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 10 }}>
          {tableNames.map((tbl) => (
            <button
              key={tbl}
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const nextSql = `SELECT * FROM ${tbl} LIMIT ${limit}`;
                setSql(nextSql);
                void executeSql(nextSql, limit);
              }}
            >
              <span className="mono">{tbl}</span>
              <span className="tab-count">{artifactTables[tbl]}</span>
            </button>
          ))}
        </div>

        <div style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
          <textarea
            className="textarea mono"
            rows={2}
            style={{ flex: 1, resize: "vertical" }}
            value={sql}
            onChange={(e) => setSql(e.target.value)}
            placeholder="SELECT * FROM mft_entries LIMIT 100"
          />
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <select
              className="select"
              value={limit}
              onChange={(e) => setLimit(Number(e.target.value))}
            >
              <option value={50}>Limit 50</option>
              <option value={100}>Limit 100</option>
              <option value={500}>Limit 500</option>
              <option value={1000}>Limit 1000</option>
            </select>
            <button
              type="button"
              className="btn btn-primary"
              disabled={loading || !sql.trim()}
              onClick={() => executeSql(sql, limit)}
            >
              <Play size={13} />
              <span>{loading ? "Running..." : "Run SQL"}</span>
            </button>
          </div>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {result && (
        <div className="panel-card">
          <div className="panel-header">
            <span className="muted" style={{ fontSize: 12 }}>
              Showing {table.getRowModel().rows.length} of {result.row_count} returned rows
              {result.truncated ? " (truncated at limit)" : ""}
            </span>
            <input
              className="input"
              style={{ width: 220 }}
              placeholder="Filter visible rows..."
              value={globalFilter}
              onChange={(e) => setGlobalFilter(e.target.value)}
            />
          </div>

          <div className="table-wrap" style={{ maxHeight: 440 }}>
            <table className="data-table">
              <thead>
                {table.getHeaderGroups().map((headerGroup) => (
                  <tr key={headerGroup.id}>
                    {headerGroup.headers.map((header) => (
                      <th
                        key={header.id}
                        style={{ cursor: "pointer" }}
                        onClick={header.column.getToggleSortingHandler()}
                      >
                        {flexRender(header.column.columnDef.header, header.getContext())}
                        {{ asc: " ▲", desc: " ▼" }[header.column.getIsSorted() as string] ?? ""}
                      </th>
                    ))}
                  </tr>
                ))}
              </thead>
              <tbody>
                {table.getRowModel().rows.length === 0 ? (
                  <tr>
                    <td colSpan={result.columns.length || 1} className="muted">
                      No matching rows.
                    </td>
                  </tr>
                ) : (
                  table.getRowModel().rows.map((row) => (
                    <tr key={row.id}>
                      {row.getVisibleCells().map((cell) => (
                        <td key={cell.id}>
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </td>
                      ))}
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
