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
