import { useMemo, useState } from "react";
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
import type { Target } from "./Files";
import { ResultValue } from "./ResultValue";

interface ArtifactTablesProps {
  caseName: string;
  artifactTables: Record<string, number>;
  onAuditRecorded: () => void;
  open: (id: number) => void;
  focus: (file: Target) => void;
}

function selectTable(name: string) {
  return name ? 'SELECT * FROM "' + name.replaceAll('"', '""') + '"' : "";
}
type QueryState =
  | { status: "idle" | "running" }
  | { status: "error"; message: string }
  | { status: "done"; sql: string; limit: number; result: QueryResult };

export function ArtifactTables({
  caseName,
  artifactTables,
  onAuditRecorded,
  open,
  focus,
}: ArtifactTablesProps) {
  const names = Object.keys(artifactTables);
  const [sql, setSql] = useState(() => selectTable(names[0]));
  const [limit, setLimit] = useState(100);
  const [state, setState] = useState<QueryState>({ status: "idle" });
  const loading = state.status === "running";
  const changed = state.status === "done" && (state.sql !== sql || state.limit !== limit);
  async function execute() {
    if (loading || !sql.trim()) return;
    setState({ status: "running" });
    try {
      const result = await queryArtifacts(caseName, sql, limit);
      setState({ status: "done", sql, limit, result });
      onAuditRecorded();
    } catch (e) {
      setState({ status: "error", message: e instanceof Error ? e.message : "Query failed" });
    }
  }
  if (!names.length) return <p className="muted">No artifact tables are indexed for this case.</p>;
  return (
    <section className="review-page sql-view">
      <div className="review-heading">
        <h2>SQL</h2>
        <span className="muted">Entire case · Read only</span>
      </div>
      <div className="actions sql-controls">
        <select
          className="select mono"
          aria-label="Load table query"
          value={names.find((n) => selectTable(n) === sql) ?? ""}
          onChange={(e) => {
            setSql(selectTable(e.target.value));
            if (state.status === "error") setState({ status: "idle" });
          }}
        >
          <option value="" disabled>
            Load a table query…
          </option>
          {names.map((n) => (
            <option key={n} value={n}>
              {n} · {artifactTables[n].toLocaleString()}
            </option>
          ))}
        </select>
        <select
          className="select"
          aria-label="Row limit"
          value={limit}
          onChange={(e) => setLimit(Number(e.target.value))}
        >
          {[50, 100, 500, 1000].map((n) => (
            <option key={n} value={n}>
              Limit {n}
            </option>
          ))}
        </select>
      </div>
      <textarea
        className="textarea mono"
        aria-label="SQL query"
        placeholder="SELECT …"
        rows={4}
        value={sql}
        spellCheck={false}
        onChange={(e) => {
          setSql(e.target.value);
          if (state.status === "error") setState({ status: "idle" });
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && !e.nativeEvent.isComposing) {
            e.preventDefault();
            void execute();
          }
        }}
      />
      <div className="actions sql-run">
        <span role="status" className="muted">
          {changed ? "Draft changed. Results show the previous query." : "SQL time zone · UTC"}
        </span>
        <button
          className="btn btn-primary"
          title="Run SQL (Ctrl or Cmd + Enter)"
          disabled={loading || !sql.trim()}
          onClick={() => void execute()}
        >
          <Play size={14} />
          {loading ? "Running…" : "Run SQL"}
        </button>
      </div>
      <QueryOutput state={state} open={open} focus={focus} />
    </section>
  );
}
type OutputProps = Pick<ArtifactTablesProps, "open" | "focus">;
export function QueryOutput({ state, open, focus }: OutputProps & { state: QueryState }) {
  if (state.status === "error")
    return (
      <div className="error-banner" role="alert">
        {state.message}
      </div>
    );
  if (state.status !== "done") return null;
  return (
    <ResultTable key={state.result.audit_id} result={state.result} open={open} focus={focus} />
  );
}
function ResultTable({ result, open, focus }: OutputProps & { result: QueryResult }) {
  const [sorting, setSorting] = useState<SortingState>([]);
  const [globalFilter, setGlobalFilter] = useState("");
  // Positional access preserves duplicate column labels and the original value types.
  const columns = useMemo<ColumnDef<unknown[]>[]>(
    () =>
      result.columns.map((name, index) => ({
        id: String(index),
        header: () => name,
        accessorFn: (row) => row[index],
        cell: ({ row }) => (
          <ResultValue columns={result.columns} row={row.original} index={index} focus={focus} />
        ),
      })),
    [result, focus]
  );
  const table = useReactTable({
    data: result.rows,
    columns,
    state: { sorting, globalFilter },
    onSortingChange: setSorting,
    onGlobalFilterChange: setGlobalFilter,
    getCoreRowModel: getCoreRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getColumnCanGlobalFilter: () => true,
    globalFilterFn: (row, id, value) =>
      String(row.getValue(id) ?? "")
        .toLowerCase()
        .includes(value.toLowerCase()),
  });
  return (
    <>
      <div className="review-heading sql-results">
        <div className="actions">
          <button className="audit-chip" onClick={() => open(result.audit_id)}>
            Audit #{result.audit_id}
          </button>
          <span role="status">
            {globalFilter ? table.getRowModel().rows.length + " of " : ""}
            {result.row_count} {result.row_count === 1 ? "row" : "rows"}
            {result.truncated ? " · Limit reached" : ""}
          </span>
        </div>
        <input
          type="search"
          className="input"
          placeholder="Filter results"
          aria-label="Filter results"
          value={globalFilter}
          onChange={(e) => setGlobalFilter(e.target.value)}
        />
      </div>
      <div className="table-wrap" tabIndex={0} aria-label="SQL results" role="region">
        <table className="data-table">
          <thead>
            {table.getHeaderGroups().map((group) => (
              <tr key={group.id}>
                {group.headers.map((h) => {
                  const order = h.column.getIsSorted();
                  return (
                    <th
                      key={h.id}
                      aria-sort={
                        order === "asc" ? "ascending" : order === "desc" ? "descending" : "none"
                      }
                    >
                      <button onClick={h.column.getToggleSortingHandler()}>
                        {flexRender(h.column.columnDef.header, h.getContext())}
                        {order === "asc" ? " ▲" : order === "desc" ? " ▼" : ""}
                      </button>
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {table.getRowModel().rows.length === 0 ? (
              <tr>
                <td colSpan={columns.length || 1} className="muted">
                  {result.row_count ? "No matching rows." : "Query returned no rows."}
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
    </>
  );
}
