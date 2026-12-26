import { after, test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

// Use the application's TSX transform, without listening on a port or starting the backend.
const vite = await createServer({
  cacheDir: "node_modules/.vite-test",
  server: { ws: false, middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true },
});
after(() => vite.close());
const { QueryOutput } = await vite.ssrLoadModule("/src/components/ArtifactTables.tsx");

function render(columns, row, state = {}) {
  const result = { audit_id: 17, columns, rows: [row], row_count: 1, truncated: false };
  return renderToStaticMarkup(
    createElement(QueryOutput, {
      state: { status: "done", result, ...state },
      open() {},
      focus() {},
    }),
  );
}

test("duplicate labels preserve each value by position", () => {
  const html = render(["value", "value"], [1, 2]);
  assert.match(html, /Audit #17/);
  assert.match(html, /<tbody>.*>1<.*>2<.*<\/tbody>/);
});

test("null, empty text and literal strings remain distinguishable", () => {
  const html = render(["a", "b", "c", "d"], [null, "", "NULL", "Empty text"]);
  assert.match(html, /<em[^>]*>NULL<\/em>.*<em[^>]*>Empty text<\/em>/);
  assert.match(html, /<span[^>]*>NULL<\/span>.*<span[^>]*>Empty text<\/span>/);
});

test("only unambiguous regular file references are clickable", () => {
  const columns = ["partition_id", "inode", "name"];
  const row = [1, "42", "/sample"];
  assert.match(render(columns, row), /result-link/);
  assert.doesNotMatch(render([...columns, "inode"], [...row, "43"]), /result-link/);
  assert.doesNotMatch(render([...columns, "mode"], [...row, "d/d"]), /result-link/);
});

test("pending and failed runs cannot show stale results or citations", () => {
  for (const status of ["running", "error"]) {
    const html = render(["old"], ["previous"], { status, message: "Query failed" });
    assert.doesNotMatch(html, /previous|Audit #17|<table/);
    if (status === "error") assert.match(html, /Query failed/);
  }
});

const { layout } = await vite.ssrLoadModule("/src/components/PartitionMap.tsx");
const geometry = { image_sectors: 100, sector_size: 512 };
const extent = (start_sector, length_sectors, slot = "000") => ({
  start_sector,
  length_sectors,
  slot,
});
const ranges = (scan, parts) => layout(scan, parts).map((s) => [s.start, s.end, s.kind]);

test("unlisted volumes split gaps without double counting or merging adjacent partitions", () => {
  assert.deepEqual(
    ranges({ ...geometry, gap_ranges: [extent(50, 50)] }, [
      extent(60, 39, "unlisted"),
      extent(20, 30),
      extent(0, 20),
    ]),
    [
      [0, 20, "listed"],
      [20, 50, "listed"],
      [50, 60, "gap"],
      [60, 99, "unlisted"],
      [99, 100, "gap"],
    ]
  );
});
test("overlaps are isolated and extents are clipped at the logical disk boundary", () => {
  assert.deepEqual(ranges(geometry, [extent(10, 60), extent(40, 72)]), [
    [0, 10, "unknown"],
    [10, 40, "listed"],
    [40, 70, "overlap"],
    [70, 100, "listed"],
  ]);
  assert.deepEqual(ranges({ ...geometry, gap_ranges: [extent(0, 10)] }, [extent(8, 92)]), [
    [0, 8, "gap"],
    [8, 10, "overlap"],
    [10, 100, "listed"],
  ]);
});
test("legacy windows leave unsampled space unknown and missing geometry produces no map", () => {
  assert.deepEqual(
    ranges({ ...geometry, gap_windows: [extent(1, 9), extent(10, 10), extent(98, 2)] }, []),
    [
      [0, 1, "unknown"],
      [1, 20, "gap"],
      [20, 98, "unknown"],
      [98, 100, "gap"],
    ]
  );
  assert.deepEqual(ranges({}, [extent(1, 10)]), []);
});

const { around } = await vite.ssrLoadModule("/src/components/Timeline.tsx");
test("nearby events use all devices and cross midnight in UTC", () => {
  const view = around("2025-04-01T00:01:12.123000Z");
  assert.equal(view.start_utc, "2025-03-31T23:56:12.123");
  assert.equal(view.end_utc, "2025-04-01T00:06:12.123");
  assert.equal(view.evidence_id + view.partition + view.source + view.search, "");
  assert.equal(view.newest, false);
});

test("Coverage identifies unfinished intake reads without inventing an audit ID", async () => {
  const { Coverage } = await vite.ssrLoadModule("/src/components/Review.tsx");
  const report = { sources: [], intake_errors: [], partitions: [
    { evidence_id: "E002", partition_id: 7, profile: "windows" },
  ] };
  const view = () => renderToStaticMarkup(createElement(Coverage, { report, open() {} }));
  assert.doesNotMatch(view(), /Intake coverage gaps/);
  report.partitions[0].unfinished_reads = [
    { target: "Directory inode 42-144-1", started: "2026-02-03T01:02:03Z" },
  ];
  const html = view();
  assert.match(html, /Intake coverage gaps/);
  assert.match(html, /E002 · p7.*Directory inode 42-144-1.*01:02:03 UTC/);
  assert.doesNotMatch(html, /audit-chip/);
  report.partitions[0].unconfirmed_indexes = [
    { audit_id: 24, started: "2026-02-03T01:04:03Z" },
  ];
  assert.match(view(), /Import unconfirmed.*Scan #24/);
});

test("collapsed activity names only completed UTF-8 searches with no matches", async () => {
  const { Activity } = await vite.ssrLoadModule("/src/components/AgentPanel.tsx");
  const trace = ["missing", "present", "pending"].map((pattern, i) => ({
    name: "search_extracted_file",
    arguments: { pattern, extracted_file_id: 3 },
    result: { total_matches: i === 1 ? 1 : 0 },
    audit_id: i === 2 ? null : 70 + i,
  }));
  const html = renderToStaticMarkup(
    createElement(Activity, { trace, notes: [], verbose: false, select() {} }),
  );
  assert.match(html, /No matching UTF-8 lines/);
  assert.match(html, /#70.*missing/);
  assert.doesNotMatch(html, /present|pending/);
});

test("disk search separates incomplete coverage from zero hits and escapes evidence", async () => {
  const { DiskResults } = await vite.ssrLoadModule("/src/components/DiskSearch.tsx");
  const page = { evidence_id: "E002", start: 17, searched_end: 73, encoding: "utf-16le",
    audit_id: 92, term: "<img>", needle_hex: "3c0069006d0067003e00", complete: false };
  function display(data) {
    return renderToStaticMarkup(createElement(DiskResults, { page: { ...page, ...data }, open() {} }));
  }
  const error = display({ hits: [], error: "Short read" });
  assert.match(error, /Incomplete/);
  assert.match(error, /Short read/);
  assert.match(error, /17–72/);
  assert.match(error, /#92/);
  const hit = display({ hits: [{ offset: 31, before_hex: "ff4100", after_hex: "4200ab" }] });
  assert.match(hit, /More hits/);
  assert.match(hit, /A<mark>&lt;img&gt;<\/mark>B/);
  assert.doesNotMatch(hit, /<img>/);
});

test("disk ranges overlap by encoded byte length minus one and stop at EOF", async () => {
  const { continuation } = await vite.ssrLoadModule("/src/components/DiskSearch.tsx");
  const page = { start: 0, end: 512, image_bytes: 1024, complete: true, needle_hex: "41004200" };
  assert.equal(continuation(page, 512).start, 509);
  const more = continuation({ ...page, complete: false, next_offset: 32 }, 512);
  assert.equal(more.start, 32);
  assert.equal(more.length, 480);
  assert.equal(continuation({ ...page, end: 1024 }, 512), undefined);
  assert.equal(continuation({ ...page, complete: false, error: "failed" }, 512), undefined);
});

test("mixed search shows each matching encoding with its own bytes", async () => {
  const { DiskResults, continuation } = await vite.ssrLoadModule("/src/components/DiskSearch.tsx");
  const page = { evidence_id: "E004", encoding: "common", term: "Q", start: 0, end: 90,
    complete: true, searched_end: 90, image_bytes: 300, audit_id: 14,
    patterns_hex: { "utf-8": "51", "utf-16le": "5100" },
    hits: ["utf-8", "utf-16le"].map(encoding => ({ encoding, offset: 20, before_hex: "", after_hex: "" })) };
  const html = renderToStaticMarkup(createElement(DiskResults, { page, open() {} }));
  assert.match(html, /UTF-8.*<mark>51<\/mark>.*UTF-16LE.*<mark>5100<\/mark>/);
  assert.match(html, /overlapping bytes/);
  assert.equal(continuation(page, 90).start, 89);
});

test("file review keeps extraction and text citations distinct across devices", async () => {
  const { Activity } = await vite.ssrLoadModule("/src/components/AgentPanel.tsx");
  const files = [
    { evidence_id: "E001", partition_id: 1, name: "/log.txt", read_text: true,
      text_audit_id: 15, extraction_audit_id: 13, truncated: true },
    { evidence_id: "E002", partition_id: 2, name: "/log.txt", read_text: false, extraction_audit_id: 16 },
    { evidence_id: "E002", partition_id: 2, name: "/<img>", error: "Media unavailable" },
  ];
  const trace = [{ name: "review_files", audit_id: 19, result: { failed: 1, files, exit_code: 1 } }];
  const render = verbose => renderToStaticMarkup(createElement(Activity, { trace, notes: [], verbose, select() {} }));
  assert.match(render(false), /incomplete for 1 of 3/);
  const html = render(true);
  assert.match(html, /E001.*Extraction #13.*Text #15.*Preview only.*E002.*Extraction #16.*Hash only/);
  assert.match(html, /&lt;img&gt;.*Media unavailable/);
});
