import { useState } from "react";
import { caseRequest } from "../api/client";
import type { CaseSummary } from "../api/types";
import { CopyValue } from "./Workspace";

type Hit = { encoding?: string; offset: number; before_hex: string; after_hex: string };
type Page = {
  audit_id: number;
  evidence_id: string;
  term: string;
  encoding: string;
  start: number;
  end?: number;
  image_bytes?: number;
  searched_end: number;
  next_offset?: number;
  complete: boolean;
  needle_hex?: string;
  patterns_hex?: Record<string, string>;
  hits: Hit[];
  error?: string;
};

function decode(hex: string, encoding: string, before: boolean) {
  // Align a UTF-16 preview to the match, including hits at odd disk offsets.
  if (encoding !== "utf-8" && hex.length % 4) hex = before ? hex.slice(2) : hex.slice(0, -2);
  const bytes = Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
  return new TextDecoder(encoding, { ignoreBOM: true }).decode(bytes).replace(/[\x00-\x1f\x7f]/g, "·");
}

export function DiskResults({ page, open }: { page: Page; open: (id: number) => void }) {
  const { start, searched_end: stop, hits, encoding } = page;
  return (
    <section className="disk-results">
      <div className="file-toolbar">
        <strong>
          {page.evidence_id} · {hits.length} {hits.length === 1 ? "hit" : "hits"}
          {!page.complete && (page.error ? " · Incomplete" : " · More hits")}
        </strong>
        <button className="audit-chip" onClick={() => open(page.audit_id)}>Audit #{page.audit_id}</button>
      </div>
      {page.error && <p role="alert" className="error-banner">{page.error}</p>}
      <p className="muted">
        {stop > start
          ? `Checked start offsets ${start.toLocaleString()}–${(stop - 1).toLocaleString()}`
          : "No offsets checked"}
        {page.image_bytes !== undefined && ` · Disk size ${page.image_bytes.toLocaleString()} bytes`}
      </p>
      {encoding === "common" && hits.length > 1 && (
        <p className="muted">Different encodings can match overlapping bytes. Check offsets before counting separate records.</p>
      )}
      {hits.map((h) => {
        const codec = h.encoding ?? encoding;
        return (
          <details key={h.offset + codec}>
            <summary>
              <span className="mono">Byte {h.offset} · {codec.toUpperCase()}</span>{" "}
              <bdi>{decode(h.before_hex, codec, true)}<mark>{page.term}</mark>{decode(h.after_hex, codec, false)}</bdi>
            </summary>
            <CopyValue value={String(h.offset)} label="Byte offset" />
            <div className="mono">{h.before_hex}<mark>{page.patterns_hex?.[codec] ?? page.needle_hex}</mark>{h.after_hex}</div>
          </details>
        );
      })}
    </section>
  );
}

export function continuation(page: Page, rangeLength: number) {
  if (page.error || page.end === undefined) return;
  if (page.next_offset !== undefined) {
    return { start: page.next_offset, length: page.end - page.next_offset, label: "More hits" };
  }
  if (!page.complete || !page.image_bytes || page.end >= page.image_bytes) return;
  // Include the last n-1 bytes, which could start a match spanning the boundary.
  const sizes = page.patterns_hex
    ? Object.values(page.patterns_hex).map(hex => hex.length / 2)
    : [(page.needle_hex?.length ?? 0) / 2];
  const width = Math.max(...sizes);
  if (!width || rangeLength < width) return;
  const start = Math.max(0, page.end - width + 1);
  if (start <= page.start && page.end - page.start === rangeLength) return;
  return { start, length: rangeLength, label: "Search next range" };
}

export function DiskSearch({ caseName, sources, open, refresh }: {
  caseName: string;
  sources: CaseSummary["evidence"];
  open: (id: number) => void;
  refresh: () => void;
}) {
  const [id, setId] = useState(sources.find(s => s.media_status === "available")?.evidence_id ?? "");
  const [term, setTerm] = useState("");
  const [encoding, setEncoding] = useState("common");
  const [start, setStart] = useState("0");
  const [length, setLength] = useState(String(64 * 1024 * 1024));
  const [page, setPage] = useState<Page>();
  const [rangeLength, setRangeLength] = useState(Number(length));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const available = sources.some(s => s.evidence_id === id && s.media_status === "available");

  const next = page && continuation(page, rangeLength);
  async function run(offset: number, count: number) {
    if (busy || !available) return;
    setBusy(true);
    setError("");
    setPage(undefined);
    setStart(String(offset));
    setLength(String(count));
    try {
      setPage(await caseRequest<Page>(caseName, "files/search-disk", "POST", {
        evidence_id: id, term, encoding, start: offset, length: count,
      }));
      refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <form className="file-options" onChange={() => { setPage(undefined); setError(""); }}
        onSubmit={e => {
          e.preventDefault();
          setRangeLength(Number(length));
          void run(Number(start), Number(length));
        }}>
        <fieldset className="disk-search" disabled={busy}>
          <label>Evidence
            <select value={id} onChange={e => setId(e.target.value)}>
              {!available && <option value="">Choose evidence</option>}
              {sources.map(s => <option key={s.evidence_id} value={s.evidence_id} disabled={s.media_status !== "available"}>
                {s.evidence_id} · {s.label}{s.media_status !== "available" && ` (${s.media_status})`}
              </option>)}
            </select>
          </label>
          <label>Encoding
            <select value={encoding} onChange={e => setEncoding(e.target.value)}>
              <option value="common">UTF-8 + UTF-16LE/BE</option>
              {["utf-8", "utf-16le", "utf-16be"].map(v => <option key={v} value={v}>{v.toUpperCase()}</option>)}
            </select>
          </label>
          <label>Start byte
            <input type="number" min="0" max={Number.MAX_SAFE_INTEGER} required value={start} onChange={e => setStart(e.target.value)} />
          </label>
          <label>Length in bytes (up to 2 GiB)
            <input type="number" min="1" max={2**31} required value={length} onChange={e => setLength(e.target.value)} />
          </label>
          <label>Exact text
            <input required maxLength={128} value={term} onChange={e => setTerm(e.target.value)} />
          </label>
          <button className="btn" disabled={!available}>{busy ? "Searching…" : "Search disk"}</button>
        </fieldset>
        <p className="muted">Case-sensitive. Includes unallocated space. A hit alone cannot identify a file or show that it was deleted.</p>
        {!available && <p role="status">Connect and verify the source in Evidence to search disk bytes.</p>}
      </form>
      {error && <p className="error-banner" role="alert">{error}</p>}
      {page && <DiskResults page={page} open={open} />}
      {next && (
        <button className="btn" disabled={!available} onClick={() => {
          void run(next.start, next.length);
        }}>{next.label} from byte {next.start}</button>
      )}
    </>
  );
}
