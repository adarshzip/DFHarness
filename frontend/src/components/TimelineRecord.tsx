import { useEffect, useRef, useState } from "react";
import { caseRequest } from "../api/client";

export type RecordActions = {
  caseName: string;
  open: (id: number) => void;
  refresh: () => void;
};

export function TimelineRecord({
  caseName,
  open,
  refresh,
  audit,
  index,
}: RecordActions & {
  audit: number;
  index: number;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef(false);
  useEffect(
    () => () => {
      pending.current = false;
    },
    [],
  );
  async function lookup() {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      const result = await caseRequest<{ audit_id: number }>(
        caseName,
        "audit/" + audit + "/events/" + index + "/record",
        "POST",
      );
      if (!pending.current) return;
      open(result.audit_id);
      refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }
  return (
    <span className="record-action">
      <button className="btn btn-sm" disabled={busy} onClick={() => void lookup()}>
        {busy ? "Looking up…" : "Find source record"}
      </button>
      {error && (
        <span className="warn" role="alert">
          {error}
        </span>
      )}
    </span>
  );
}

export function TimelineClock() {
  return (
    <p className="muted">
      The timeline treats timestamps without an offset as UTC. Check the indexed value and source
      clock.
    </p>
  );
}

export function TimelinePicker({
  events,
  audit,
  ...actions
}: RecordActions & {
  audit: number;
  events: { time_utc: string; evidence_id: string; partition_id: number; event: string }[];
}) {
  const [index, setIndex] = useState(0);
  if (!events.length) return null;
  return (
    <>
      <TimelineClock />
      <div className="actions record-picker">
        <select
          className="select"
          aria-label="Saved timeline event"
          value={index}
          onChange={(e) => setIndex(Number(e.target.value))}
        >
          {events.map((event, i) => (
            <option key={i} value={i}>
              {i + 1} · {event.evidence_id} · p{event.partition_id} · {event.time_utc} ·{" "}
              {event.event}
            </option>
          ))}
        </select>
        <TimelineRecord key={index} {...actions} audit={audit} index={index} />
      </div>
    </>
  );
}

export function RecordSummary({
  result,
}: {
  result: { source: string; field: string; rows: unknown[]; shortened: boolean };
}) {
  const count = result.rows.length;
  return (
    <div>
      <strong>
        {result.source}.{result.field}
      </strong>
      <p className={count === 1 ? "" : "warn"}>
        {count === 0
          ? "No current index row matches this saved event."
          : count === 1
            ? "One current index row matches the saved event."
            : "Multiple index rows match. The saved event cannot identify a unique record."}
      </p>
      {result.shortened && <p className="warn">Some values are shortened to 2,048 characters.</p>}
      <TimelineClock />
    </div>
  );
}
