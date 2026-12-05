// One line for the re-seal bar, however many files wait. A revoke re-seals
// each file and folder below the folder on its own, so a list would have a
// line for each of them.

/// The folder that holds every path in `paths`: the longest shared start,
/// cut at a `/`. `paths` are from the root, such as "/docs/a.txt".
export function commonFolder(paths) {
  if (paths.length === 0) return "";
  if (paths.length === 1) return paths[0];
  const split = paths.map((p) => p.split("/"));
  const shared = [];
  for (let i = 0; i < split[0].length; i++) {
    const part = split[0][i];
    if (split.some((s) => s[i] !== part)) break;
    shared.push(part);
  }
  return shared.join("/") || "/";
}

const files = (n) => `${n} ${n === 1 ? "file" : "files"}`;

/// Counts what finished while the bar showed. A re-seal adds a folder's
/// children to the list as it reaches them, so the total can grow.
export function resealCounter() {
  let done = 0;
  let last = 0;
  return (waiting) => {
    if (waiting === 0) done = 0;
    else if (waiting < last) done += last - waiting;
    last = waiting;
    return { done, total: done + waiting };
  };
}

/// The bar's line for `waiting` (from the wasm `pruneStatus`), seen by
/// account `me`, with `done` and `total` from `resealCounter`.
export function resealLine(waiting, me, { done, total }) {
  const where = commonFolder(waiting.map((w) => w.path));
  const progress = `${done} of ${files(total)}`;
  if (waiting.some((w) => w.state === "pruning" && !w.by)) return `Re-sealed ${progress} in ${where}`;
  const other = waiting.find((w) => w.state === "pruning");
  if (other?.by === me) return `Re-sealing ${where} on another device: ${progress} done`;
  if (other) return `${other.by} is re-sealing ${where}: ${progress} done`;
  if (waiting.some((w) => w.state === "incomplete")) {
    return `Re-sealing ${where} couldn't finish yet: it will try again`;
  }
  const count = waiting.length === 1 ? "" : ` (${files(waiting.length)})`;
  return `${where} waits to be re-sealed${count}`;
}
