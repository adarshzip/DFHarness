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
