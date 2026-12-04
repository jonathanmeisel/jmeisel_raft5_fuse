// The preview cache (src/lib/previews.js), with a fake worker.
//
// SVAR draws a card for every file in the open folder and asks each for its
// preview on every render. So a folder with more pictures than the cache
// keeps must not drop its own previews: each dropped one is asked for again
// at once, and its return pushes out the next, for ever.
//
// Run: node --test tests/previews.test.js
import { test } from "node:test";
import assert from "node:assert/strict";
import { previews } from "../src/lib/previews.js";

const MAX_KEPT = 300;

/// A worker that draws every preview, and counts what it was asked for.
function fakeFs() {
  const asked = [];
  return {
    asked,
    preview: async (id) => {
      asked.push(id);
      return new Blob(["png"], { type: "image/png" });
    },
  };
}

const files = (dir, count) =>
  Array.from({ length: count }, (_, i) => ({
    id: `${dir}/p${i}.png`,
    name: `p${i}.png`,
    type: "file",
    size: 1000,
    date: new Date(0),
  }));

/// Asks for every file's preview, as SVAR's cards do on each render, until
/// the worker gets no new work. Returns how many each file has.
async function render(cache, shown) {
  let urls;
  for (let pass = 0; pass < 2000; pass++) {
    urls = shown.map((f) => cache.url(f));
    await new Promise((r) => setTimeout(r, 0));
    if (urls.every((u) => u)) break;
  }
  return urls.filter(Boolean).length;
}

test("a folder with more pictures than the cache keeps draws each once", async () => {
  const fs = fakeFs();
  const cache = previews(fs);
  const big = files("/big", MAX_KEPT + 40);
  assert.equal(await render(cache, big), big.length);
  // More renders ask the worker for nothing.
  const before = fs.asked.length;
  await render(cache, big);
  await render(cache, big);
  assert.equal(fs.asked.length, before);
  assert.equal(before, big.length);
  cache.clear();
});

test("previews of a folder left are dropped past the limit", async () => {
  const fs = fakeFs();
  const cache = previews(fs);
  const big = files("/big", MAX_KEPT + 40);
  await render(cache, big);
  cache.folderChanged();
  const small = files("/small", 10);
  assert.equal(await render(cache, small), small.length);
  // Going back draws again only what was dropped to make room.
  fs.asked.length = 0;
  cache.folderChanged();
  await render(cache, big);
  assert.ok(fs.asked.length > 0, "nothing of the folder left was dropped");
  assert.ok(fs.asked.length <= small.length + 40, `drew ${fs.asked.length} again`);
  cache.clear();
});
