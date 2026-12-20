import type { Evidence, Partition, SectorRange } from "../api/types";
import { bytes, Disclosure } from "./Workspace";

type Scan = NonNullable<Evidence["volume_scan"]>;
type Kind = "listed" | "unlisted" | "gap" | "unknown" | "overlap";
type Span = { start: number; end: number; kind: Kind; part?: Partition };
const labels = {
  listed: "Listed",
  unlisted: "Unlisted",
  gap: "Unallocated",
  unknown: "Other / unknown",
  overlap: "Overlap",
};
const number = (n: number) => n.toLocaleString("en-US");

// Split at each boundary. Unlisted filesystems occupy part of a table gap by design.
export function layout(scan: Scan, parts: Partition[]): Span[] {
  const limit = scan.image_sectors ?? 0;
  if (
    !limit ||
    !scan.sector_size ||
    !Number.isSafeInteger(limit * scan.sector_size) ||
    limit <= 0 ||
    scan.sector_size <= 0
  )
    return [];
  const events = new Map<number, { add: boolean; part?: Partition }[]>();
  function addRange(range: SectorRange, part?: Partition) {
    const start = range.start_sector,
      end = Math.min(limit, start + range.length_sectors);
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start >= end)
      return;
    for (const point of [start, end]) {
      if (!events.has(point)) events.set(point, []);
      events.get(point)!.push({ add: point === start, part });
    }
  }
  for (const gap of scan.gap_ranges ?? scan.gap_windows ?? []) addRange(gap);
  for (const part of parts) addRange(part, part);
  const spans: Span[] = [];
  const active = new Set<Partition>();
  let gaps = 0,
    start = 0;
  events.set(limit, []);
  for (const end of [...events.keys()].sort((a, b) => a - b)) {
    if (end > start) {
      const part: Partition | undefined =
        active.size === 1 ? active.values().next().value : undefined;
      const conflict =
        active.size > 1 || (part && part.slot !== "unlisted" && gaps > 0) || gaps > 1;
      const kind = conflict
        ? "overlap"
        : part
          ? part.slot === "unlisted"
            ? "unlisted"
            : "listed"
          : gaps
            ? "gap"
            : "unknown";
      const previous = spans.at(-1);
      const volume = conflict ? undefined : part;
      if (previous?.kind === kind && previous.part === volume) previous.end = end;
      else spans.push({ start, end, kind, part: volume });
    }
    for (const { add, part } of events.get(end)!) {
      if (!part) gaps += add ? 1 : -1;
      else if (add) active.add(part);
      else active.delete(part);
    }
    start = end;
  }
  return spans;
}

export function PartitionMap({
  scan,
  parts,
  browse,
  open,
}: {
  scan: Scan;
  parts: Partition[];
  browse: (p: Partition) => void;
  open: (id: number) => void;
}) {
  const spans = layout(scan, parts);
  if (
    !spans.length ||
    !scan.sector_size ||
    !scan.image_sectors ||
    (!scan.gap_count && !parts.some((p) => p.start_sector > 0))
  )
    return null;
  const unit = scan.sector_size,
    total = scan.image_sectors;
  const label = (s: Span) =>
    s.part
      ? "P" + s.part.id + " · " + s.part.fs_type + " · " + labels[s.kind]
      : s.kind === "gap" && !scan.gap_ranges
        ? "Sampled gap"
        : labels[s.kind];
  const range = (s: Span) =>
    s.end === s.start + 1 ? number(s.start) : number(s.start) + "–" + number(s.end - 1);
  const target = (s: Span) =>
    s.part && s.part.profile !== "unsupported" ? () => browse(s.part!) : () => open(scan.audit_id);
  return (
    <div className="partition-map" role="group" aria-label="Partition map">
      <div className="disk-scale">
        <span>{bytes(total * unit)} logical disk</span>
        <span>
          {number(total)} sectors · {number(unit)} B each
        </span>
      </div>
      <div className="disk-track">
        {spans.map((s) => {
          const fraction = (s.end - s.start) / total;
          const title =
            label(s) + " · sectors " + range(s) + " · " + bytes((s.end - s.start) * unit);
          return (
            <button
              key={s.start}
              className={"disk-fill " + s.kind}
              style={{ width: fraction * 100 + "%" }}
              title={title}
              aria-label={title}
              tabIndex={fraction < 0.01 ? -1 : 0}
              onClick={target(s)}
            >
              {fraction >= 0.19 && s.part ? "P" + s.part.id : null}
            </button>
          );
        })}
      </div>
      <div className="disk-key">
        {Array.from(new Set(spans.map((s) => s.kind))).map((kind) => (
          <span key={kind}>
            <i className={"disk-fill " + kind} />
            {kind === "gap" && !scan.gap_ranges ? "Sampled gap" : labels[kind]}
          </span>
        ))}
      </div>
      <Disclosure title="Sector ranges" extra={spans.length}>
        {spans.map((s) => (
          <button key={s.start} className="disk-range" onClick={target(s)}>
            <i className={"disk-fill " + s.kind} />
            <span>
              {label(s)}
              <small>{range(s)}</small>
            </span>
            <span>{bytes((s.end - s.start) * unit)}</span>
          </button>
        ))}
        {scan.partition_table_audit_id && (
          <button className="audit-chip" onClick={() => open(scan.partition_table_audit_id!)}>
            Partition table #{scan.partition_table_audit_id}
          </button>
        )}
      </Disclosure>
    </div>
  );
}
