// SPDX-License-Identifier: AGPL-3.0-only

// The server accepts a cursor only on a pinned snapshot. Stream aggregate
// reads in index order without retaining file objects from earlier pages.
export async function* fileWindows(load, params = {}, limit = 1000) {
  let cursor = {};
  for (;;) {
    const { files } = await load({ ...params, ...cursor, limit });
    yield files;
    if (files.length < limit) return;
    cursor = { after: files.at(-1).path };
  }
}

// /files can also match a digest. Public path search must never surface a
// digest-only match or let one truncate a page of matching paths.
export async function publicWindow(load, params) {
  const { q, limit } = params;
  if (!q || !/^[a-f0-9]{1,64}$/.test(q)) return load(params);
  const matches = [];
  for await (const files of fileWindows(load, params, limit)) {
    for (const file of files) {
      if (file.path.toLowerCase().includes(q)) matches.push(file);
      if (matches.length === limit) return { files: matches };
    }
  }
  return { files: matches };
}
