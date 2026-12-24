import { useEffect, useRef, useState, type FormEvent } from "react";
import { CheckCircle2, FolderOpen, HardDrive, LoaderCircle, TriangleAlert } from "lucide-react";
import {
  stopIntakeJob,
  getIntakeJob,
  inspectImagePath,
  pickImageDialog,
  startIntakeJob,
} from "../api/client";
import type { CaseSummary, IntakeJob, PathInspectResult } from "../api/types";
import { bytes, Disclosure } from "./Workspace";
import { SetupDialog } from "./SetupDialog";

const storageKey = "dfharness_intake_v1";
type Ticket = { id: string; started: number };
function restore(): Ticket | undefined {
  try {
    const t = JSON.parse(sessionStorage.getItem(storageKey) || "null");
    if (typeof t?.id === "string" && Number.isFinite(t.started)) return t;
  } catch {
    /* Session storage may be unavailable. */
  }
}
function describe(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

// Only the job reference survives reload. Polling never resubmits an image.
export function useIntake(onFinish: (name: string) => void, active?: CaseSummary["active_intake"]) {
  const [ticket, setTicket] = useState(restore);
  const [job, setJob] = useState<IntakeJob>();
  const [lost, setLost] = useState("");
  const [retry, setRetry] = useState(0);
  const finish = useRef(onFinish);
  finish.current = onFinish;
  const running = !!ticket && (!job || job.status === "running");
  const dismissed = useRef<string>();
  function remember(ref?: Ticket) {
    try {
      if (ref) sessionStorage.setItem(storageKey, JSON.stringify(ref));
      else sessionStorage.removeItem(storageKey);
    } catch {
      /* Continue tracking in memory. */
    }
    setLost("");
    setTicket(ref);
  }
  function track(next?: IntakeJob) {
    if (!next) dismissed.current = ticket?.id;
    remember(next ? { id: next.job_id, started: Date.now() } : undefined);
    setJob(next);
  }
  useEffect(() => {
    if (!active || ticket || dismissed.current === active.job_id) return;
    const started = Date.parse(active.started_at);
    remember({ id: active.job_id, started: Number.isFinite(started) ? started : Date.now() });
    setJob(undefined);
  }, [active, ticket]);
  useEffect(() => {
    if (job && job.status !== "running") finish.current(job.case_name);
  }, [job]);
  useEffect(() => {
    if (!ticket || !running) return;
    let stopped = false,
      failures = 0;
    let timer: number;
    let controller: AbortController | undefined;
    async function poll(id: string) {
      controller = new AbortController();
      const timeout = window.setTimeout(() => controller?.abort(), 12000);
      try {
        const latest = await getIntakeJob(id, controller.signal);
        if (stopped) return;
        failures = 0;
        setLost("");
        setJob(latest);
        if (latest.status !== "running") return;
      } catch (e) {
        if (stopped) return;
        failures++;
        setLost(controller.signal.aborted ? "Status check timed out." : describe(e));
      } finally {
        clearTimeout(timeout);
      }
      timer = window.setTimeout(() => void poll(id), Math.min(15000, 1000 * 2 ** failures));
    }
    void poll(ticket.id);
    return () => {
      stopped = true;
      controller?.abort();
      clearTimeout(timer);
    };
  }, [ticket, running, retry]);
  const partial = job?.result?.status === "partial";
  const status = lost
    ? "Status unavailable"
    : running
      ? job?.stopping
        ? "Stopping intake"
        : "Processing image"
      : job?.status === "failed"
        ? job.error === "Intake stopped by user"
          ? "Intake stopped"
          : "Intake failed"
        : partial
          ? "Partially indexed"
          : "Intake complete";
  return {
    ticket,
    job,
    lost,
    running,
    partial,
    status,
    track,
    reconnect: () => setRetry((n) => n + 1),
  };
}

type Props = {
  visible: boolean;
  targetCase?: string;
  existing: string[];
  onClose: () => void;
  monitor: ReturnType<typeof useIntake>;
  openCase: (name: string) => void;
};
function Elapsed({ started }: { started: number }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const seconds = Math.max(0, Math.floor((now - started) / 1000));
  return (
    <span className="mono muted">
      {Math.floor(seconds / 60)}m {seconds % 60}s
    </span>
  );
}
function IntakeProgress({
  monitor,
  onClose,
  openCase,
  canEdit,
}: { canEdit: boolean } & Pick<Props, "monitor" | "onClose" | "openCase">) {
  const { job, running, partial, status, lost, ticket, track, reconnect } = monitor;
  const failed = job?.status === "failed";
  const logs = job?.logs ?? [];
  const latest = logs
    .filter((line) => line.startsWith("[intake] "))
    .at(-1)
    ?.slice(9);
  const result = job?.result;
  const Icon = lost || partial || failed ? TriangleAlert : running ? LoaderCircle : CheckCircle2;
  const done = () => {
    track();
    onClose();
  };
  return (
    <SetupDialog
      title={status}
      subtitle={job?.case_name}
      close={running ? onClose : done}
      closeLabel={running ? "Hide progress" : "Close"}
      footer={
        <>
          {running ? (
            <>
              {job && !lost && !job.stopping && (
                <button
                  className="btn"
                  onClick={async () => {
                    if (
                      !confirm(
                        "Stop after the current operation? Indexed records will remain in the case. Use a new case for a clean rerun.",
                      )
                    )
                      return;
                    try {
                      await stopIntakeJob(job.job_id);
                    } catch {
                      alert("Could not request a stop. Check the job status and try again.");
                    }
                  }}
                >
                  Stop intake
                </button>
              )}
              {lost && (
                <button
                  className="btn"
                  onClick={() => {
                    if (confirm("Stop tracking this job? Processing may continue on the server."))
                      done();
                  }}
                >
                  Stop tracking
                </button>
              )}
              <button className="btn" onClick={onClose}>
                Hide progress
              </button>
              {lost && (
                <button className="btn btn-primary" onClick={reconnect}>
                  Check now
                </button>
              )}
            </>
          ) : (
            <>
              <button className="btn" onClick={done}>
                Close
              </button>
              {failed && !partial
                ? canEdit && (
                    <button className="btn" onClick={() => track()}>
                      Review details
                    </button>
                  )
                : job && (
                    <button
                      className="btn btn-primary"
                      onClick={() => {
                        track();
                        openCase(job.case_name);
                      }}
                    >
                      Open case
                    </button>
                  )}
            </>
          )}
        </>
      }
    >
      <div className="intake-state">
        <Icon
          className={lost || partial || failed ? "warn" : running ? "spinning" : "success"}
          size={20}
        />
        <div role="status">
          <strong>{job?.image_path.split("/").at(-1) || "Checking job status"}</strong>
          {running && !lost && (
            <p>
              {job?.stopping
                ? "Waiting for the current operation to finish…"
                : latest || "Starting worker…"}
            </p>
          )}
          {result && (
            <p>
              {String(result.evidence_id || "")}{" "}
              {Array.isArray(result.partitions) &&
                " · " +
                  result.partitions.length +
                  (result.partitions.length === 1 ? " volume" : " volumes")}
              {Array.isArray(result.partitions) &&
                result.partitions.some((p) => p.slot === "unlisted") &&
                " · Unlisted volume detected"}
            </p>
          )}
        </div>
        {running && ticket && <Elapsed started={ticket.started} />}
      </div>
      {lost && (
        <div role="alert" className="error-banner">
          Reconnecting to the existing job. {lost}
        </div>
      )}
      {failed && (
        <p className="error-banner" role="alert">
          {/docker.*(connect|daemon)|connect.*docker/i.test(job.error || "")
            ? "Docker is unavailable. Start Docker before retrying."
            : job.error || "Intake failed."}
        </p>
      )}
      {partial && (
        <p className="warn">
          {String(
            failed
              ? "Partial results remain in the case. Review coverage before using them."
              : result?.diagnostic || "Some data could not be indexed. Review the processing log.",
          )}
        </p>
      )}
      <Disclosure title="Processing log" extra={logs.length}>
        <div className="muted">Job {ticket?.id}</div>
        <pre className="pre-box">{logs.join("\n") || "No worker output yet."}</pre>
      </Disclosure>
    </SetupDialog>
  );
}

export function IntakeModal({ visible, targetCase, existing, onClose, monitor, openCase }: Props) {
  const [imagePath, setPath] = useState("");
  const [name, setName] = useState<string>();
  const [label, setLabel] = useState("");
  const [acquired, setAcquired] = useState("");
  const [notes, setNotes] = useState("");
  const [info, setInfo] = useState<PathInspectResult>();
  const [deepScan, setDeepScan] = useState(false);
  const [picking, setPicking] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [pathError, setPathError] = useState("");
  const trimmed = imagePath.trim();
  const caseName = targetCase ?? name ?? info?.suggested_case_name ?? "";
  const resolvedName = caseName.trim() || info?.suggested_case_name || "";
  const problem =
    targetCase || !resolvedName
      ? ""
      : !/^[a-zA-Z0-9._-]+$/.test(resolvedName) || [".", ".."].includes(resolvedName)
        ? "Use letters, numbers, periods, hyphens or underscores."
        : existing.includes(resolvedName)
          ? "That case already exists. Choose a different name or add evidence from the existing case."
          : "";
  const busy = starting || picking;
  useEffect(() => {
    if (!trimmed || picking || info || monitor.ticket) return;
    let stale = false;
    const timer = setTimeout(() => {
      void inspectImagePath(trimmed)
        .then((value) => {
          if (!stale) setInfo(value);
        })
        .catch((e) => {
          if (!stale) setPathError(describe(e));
        });
    }, 350);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [imagePath, trimmed, picking, info, monitor.ticket, attempt]);
  function changePath(value: string) {
    setPath(value);
    setInfo(undefined);
    setPathError("");
    setError("");
  }
  async function browse() {
    setPicking(true);
    setError("");
    try {
      const res = await pickImageDialog();
      if (!res.cancelled && res.resolved_path) changePath(res.resolved_path);
    } catch (e) {
      setError(describe(e));
    } finally {
      setPicking(false);
    }
  }
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy || problem || !info) return;
    setStarting(true);
    setError("");
    try {
      const job = await startIntakeJob(info.resolved_path, resolvedName || undefined, {
        add: !!targetCase,
        label: label.trim(),
        notes: notes.trim(),
        acquired_at: acquired.trim(),
        deep_scan: deepScan,
      });
      monitor.track(job);
    } catch (e) {
      setError(describe(e));
    } finally {
      setStarting(false);
    }
  }
  if (!visible) return null;
  if (monitor.ticket)
    return (
      <IntakeProgress canEdit={!!info} monitor={monitor} onClose={onClose} openCase={openCase} />
    );
  return (
    <SetupDialog
      title={targetCase ? "Add evidence" : "New case"}
      subtitle={targetCase}
      close={busy ? undefined : onClose}
      footer={
        <>
          <button className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button
            className="btn btn-primary"
            form="intake-form"
            disabled={busy || !!problem || !info}
          >
            {starting ? "Starting…" : targetCase ? "Add evidence" : "Create case"}
          </button>
        </>
      }
    >
      <form id="intake-form" onSubmit={submit}>
        <fieldset disabled={busy}>
          <label htmlFor="intake-image-path">Disk image</label>
          <div className="setup-line">
            <input
              id="intake-image-path"
              className="input mono"
              value={imagePath}
              onChange={(e) => changePath(e.target.value)}
              placeholder="Paste a local image path"
            />
            <button type="button" className="btn" onClick={() => void browse()}>
              <FolderOpen size={15} />
              {picking ? "Opening…" : "Browse…"}
            </button>
          </div>
          {pathError ? (
            <div className="setup-error" role="alert">
              {pathError}{" "}
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setPathError("");
                  setAttempt((n) => n + 1);
                }}
              >
                Retry
              </button>
            </div>
          ) : info ? (
            <div className="image-info" role="status">
              <HardDrive size={17} />
              <div>
                <strong>{info.resolved_path.split("/").at(-1)}</strong>
                <small>
                  {bytes(info.total_size_bytes)} · {info.segment_count}{" "}
                  {info.segment_count === 1 ? "segment" : "segments"}
                </small>
              </div>
              <span>Read-only</span>
            </div>
          ) : (
            trimmed && <small role="status">Checking path…</small>
          )}
          {info && info.segment_count > 1 && (
            <Disclosure
              title={
                info.remapped
                  ? "Review segment order · download suffixes detected"
                  : "Image segments"
              }
            >
              <pre className="pre-box">{info.segments.join("\n")}</pre>
            </Disclosure>
          )}
          {!targetCase && (
            <>
              <label htmlFor="intake-case-name">Case name</label>
              <input
                id="intake-case-name"
                className="input"
                placeholder={info?.suggested_case_name || "Uses the image filename"}
                value={caseName}
                aria-invalid={!!problem}
                onChange={(e) => setName(e.target.value)}
              />
              {problem && (
                <small role="alert" className="setup-error">
                  {problem}
                </small>
              )}
            </>
          )}
          <label htmlFor="source-label">Evidence label</label>
          <input
            id="source-label"
            className="input"
            maxLength={160}
            placeholder={info?.resolved_path.split("/").at(-1) || "Defaults to the image filename"}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
          />
          <label htmlFor="deep-scan">
            Deep scan
            <input
              id="deep-scan"
              type="checkbox"
              checked={deepScan}
              aria-describedby="scan-hint"
              onChange={(e) => setDeepScan(e.target.checked)}
            />
          </label>
          <small id="scan-hint">
            {deepScan
              ? "Searches up to 64 GiB of gaps between and around partitions. Large gaps can take several minutes."
              : "Quick scan checks the edges of gaps for unlisted volumes."}
          </small>
          <label htmlFor="source-date">
            Acquisition time and zone <small>Optional</small>
          </label>
          <input
            id="source-date"
            className="input"
            maxLength={80}
            placeholder="YYYY-MM-DD HH:mm UTC"
            value={acquired}
            onChange={(e) => setAcquired(e.target.value)}
          />
          <label htmlFor="source-notes">
            Examiner notes <small>Optional</small>
          </label>
          <textarea
            id="source-notes"
            className="input"
            maxLength={2000}
            rows={3}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </fieldset>
        {error && (
          <div role="alert" className="error-banner">
            {error}
          </div>
        )}
      </form>
    </SetupDialog>
  );
}
