// SPDX-License-Identifier: AGPL-3.0-only
import { expect, test } from 'vitest';
import { fileWindows, publicWindow } from './fileWindows';

function catalog(paths) {
  const calls = [];
  const load = async ({ after, limit, ...filters }) => {
    calls.push({ after, limit, ...filters });
    const start = paths.indexOf(after) + 1;
    return { files: paths.slice(start, start + limit).map((path) => ({ path })) };
  };
  return { calls, load };
}

test('windowing retains the selector and uses the last raw path as cursor', async () => {
  const { calls, load } = catalog(['oci/a', 'oci/b', 'oci/c', 'oci/d']);
  const filter = { mode: 'prefix', q: 'oci/' };
  const paths = [];
  for await (const batch of fileWindows(load, filter, 2)) paths.push(...batch.map((f) => f.path));
  expect(paths).toEqual(['oci/a', 'oci/b', 'oci/c', 'oci/d']);
  expect(calls).toEqual([undefined, 'oci/b', 'oci/d'].map((after) => ({ ...filter, limit: 2, after })));
});

test('public path filtering skips digest matches across page boundaries', async () => {
  const { calls, load } = catalog(['1', '2', 'A', 'B', 'a', 'b']);
  const first = await publicWindow(load, { q: 'a', limit: 2 });
  expect(first.files).toEqual([{ path: 'A' }, { path: 'a' }]);
  expect(calls.map((c) => c.after)).toEqual([undefined, '2', 'B']);
  expect(await publicWindow(load, { q: 'a', limit: 2, after: 'a' })).toEqual({ files: [] });
});
