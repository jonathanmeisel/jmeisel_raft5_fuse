// The re-seal bar's one line (src/lib/resealSummary.js).
//
// Run: node --test tests/resealSummary.test.js
import { test } from "node:test";
import assert from "node:assert/strict";
import { commonFolder, resealCounter, resealLine } from "../src/lib/resealSummary.js";

const node = (path, state = "waiting", by = null) => ({ path, state, by, detail: null });

test("the folder that holds them all", () => {
  assert.equal(commonFolder(["/docs"]), "/docs");
  assert.equal(commonFolder(["/docs/a.txt", "/docs/b/c.txt"]), "/docs");
  assert.equal(commonFolder(["/docs", "/docs/a.txt"]), "/docs");
  assert.equal(commonFolder(["/docs/a", "/photos/b"]), "/");
});

test("the count grows as a re-seal finds more, and starts again when done", () => {
  const count = resealCounter();
  assert.deepEqual(count(1), { done: 0, total: 1 });
  // The folder is done, and its 200 files wait now.
  assert.deepEqual(count(200), { done: 0, total: 200 });
  assert.deepEqual(count(198), { done: 2, total: 200 });
  assert.deepEqual(count(0), { done: 0, total: 0 });
  assert.deepEqual(count(3), { done: 0, total: 3 });
});

test("many files make one line", () => {
  const files = Array.from({ length: 198 }, (_, i) => node(`/docs/${i}.jpg`));
  files[0].state = "pruning";
  assert.equal(resealLine(files, "alice", { done: 2, total: 200 }), "Re-sealed 2 of 200 files in /docs");
  files[0].by = "bob";
  assert.equal(resealLine(files, "alice", { done: 2, total: 200 }), "bob is re-sealing /docs: 2 of 200 files done");
  files[0].by = "alice";
  assert.equal(
    resealLine(files, "alice", { done: 2, total: 200 }),
    "Re-sealing /docs on another device: 2 of 200 files done",
  );
});

test("what only waits", () => {
  assert.equal(resealLine([node("/docs")], "alice", { done: 0, total: 1 }), "/docs waits to be re-sealed");
  assert.equal(
    resealLine([node("/docs/a"), node("/docs/b")], "alice", { done: 0, total: 2 }),
    "/docs waits to be re-sealed (2 files)",
  );
  assert.equal(
    resealLine([node("/docs/a", "incomplete")], "alice", { done: 0, total: 1 }),
    "Re-sealing /docs/a couldn't finish yet: it will try again",
  );
});
