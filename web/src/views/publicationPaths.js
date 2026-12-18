// SPDX-License-Identifier: AGPL-3.0-only

// /files uses SQLite binary ordering (UTF-8). JavaScript's default order puts
// some supplementary characters before BMP characters, which can lose matches
// at the end of a page. Compare scalar values instead.
function comparePath(left, right) {
  const chars = right[Symbol.iterator]();
  for (const a of left) {
    const { value: b, done } = chars.next();
    if (done) return 1;
    if (a !== b) return a.codePointAt(0) - b.codePointAt(0);
  }
  return chars.next().done ? 0 : -1;
}

// Scoped to one publication dialog and its pinned, permission-filtered version.
// A missing path on a partial page has unknown status until checked.
export function publicationPaths({ files, partial }, load) {
  const known = new Map(files.map(({ path }) => [path, true]));
  const has = (path) => (partial ? known.get(path) : known.has(path));
  async function check(paths, signal) {
    const pending = [...new Set(paths)].filter((path) => has(path) === undefined);
    if (!pending.length) return;

    // For a batch, seek just past the first target and check the remaining
    // targets inside one bounded window. Use point reads for the exclusive
    // cursor itself and any sparse paths beyond the returned window.
    if (pending.length >= 8) {
      pending.sort(comparePath);
      const first = pending[0];
      const folder = first.slice(0, first.lastIndexOf('/') + 1);
      const scope = folder && pending.at(-1).startsWith(folder) ? { mode: 'prefix', q: folder } : {};
      const limit = Math.min(1000, pending.length * 2);
      const page = await load({ ...scope, after: first, limit }, signal);
      signal.throwIfAborted();
      const hits = new Set(page.files.map(({ path }) => path));
      for (const path of pending.slice(1)) {
        if (page.files.length === limit && comparePath(path, page.files.at(-1).path) > 0) break;
        known.set(path, hits.has(path));
      }
    }
    async function pointReads() {
      while (pending.length) {
        signal.throwIfAborted();
        const path = pending.pop();
        if (known.has(path)) continue;
        const page = await load({ mode: 'exact', q: path, limit: 1 }, signal);
        signal.throwIfAborted();
        known.set(
          path,
          page.files.some((file) => file.path === path),
        );
      }
    }
    await Promise.all(Array.from({ length: Math.min(4, pending.length) }, pointReads));
  }
  return { has, check };
}
