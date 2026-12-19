import type { ReactNode } from "react";
import type { Target } from "./Files";

// A join may have multiple "name" or "inode" columns. Never infer which pair belongs together.
export function ResultValue({
  columns,
  row,
  index,
  focus,
  mark,
}: {
  columns: string[];
  row: unknown[];
  index: number;
  focus?: (file: Target) => void;
  mark?: (value: string) => ReactNode;
}) {
  const value = row[index];
  if (value === null) return <em className="result-placeholder">NULL</em>;
  if (value === "") return <em className="result-placeholder">Empty text</em>;
  const text = typeof value === "object" ? JSON.stringify(value) : String(value);
  const content = mark ? mark(text) : text;
  if (
    focus &&
    columns[index] === "name" &&
    typeof value === "string" &&
    ["name", "partition_id", "inode"].every(
      (key) => columns.indexOf(key) >= 0 && columns.indexOf(key) === columns.lastIndexOf(key)
    )
  ) {
    const partition_id = Number(row[columns.indexOf("partition_id")]);
    const inode = row[columns.indexOf("inode")];
    const mode = row[columns.indexOf("mode")];
    if (
      Number.isSafeInteger(partition_id) &&
      partition_id > 0 &&
      inode != null &&
      (mode == null || String(mode).startsWith("r/r"))
    ) {
      return (
        <button
          className="result-link"
          onClick={() => focus({ name: value, partition_id, inode: String(inode) })}
        >
          {content}
        </button>
      );
    }
  }
  return <span className="mono">{content}</span>;
}
