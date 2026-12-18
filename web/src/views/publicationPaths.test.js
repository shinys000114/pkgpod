// SPDX-License-Identifier: AGPL-3.0-only
import { expect, test } from 'vitest';
import { publicationPaths } from './publicationPaths';

const snapshot = { files: [{ path: 'README' }], partial: true };
const signal = new AbortController().signal;

test('only unknown paths require a read, including mandatory files beyond the first page', async () => {
  const calls = [];
  const load = async (params) => {
    calls.push(params);
    return { files: params.q === 'manifest' ? [{ path: 'manifest' }] : [] };
  };
  const full = publicationPaths({ ...snapshot, partial: false }, load);
  await full.check(['README', 'other'], signal);
  expect(full.has('other')).toBe(false);
  expect(calls).toHaveLength(0);
  const index = publicationPaths(snapshot, load);
  expect(index.has('README')).toBe(true);
  expect(index.has('manifest')).toBeUndefined();
  await index.check(['README', 'manifest', 'manifest'], signal);
  await index.check(['other', 'manifest'], signal);
  await index.check(['other'], signal);
  expect(index.has('manifest')).toBe(true);
  expect(index.has('other')).toBe(false);
  expect(calls).toEqual(['manifest', 'other'].map((q) => ({ q, mode: 'exact', limit: 1 })));
});

test('a directory upload reads one window plus its exclusive cursor', async () => {
  const calls = [];
  const paths = Array.from({ length: 1000 }, (_, i) => 'dir/' + String(i).padStart(4, '0'));
  const index = publicationPaths(snapshot, async (params) => {
    calls.push(params);
    return {
      files:
        params.mode === 'prefix' ? paths.slice(1, -1).map((path) => ({ path })) : [{ path: paths[0] }],
    };
  });
  await index.check(paths.toReversed(), signal);
  expect(calls).toEqual([
    { after: paths[0], limit: 1000, mode: 'prefix', q: 'dir/' },
    { q: paths[0], mode: 'exact', limit: 1 },
  ]);
  expect(index.has(paths[0])).toBe(true);
  expect(index.has(paths.at(-2))).toBe(true);
  expect(index.has(paths.at(-1))).toBe(false);
});

test('a truncated batch checks sparse paths beyond the UTF-8 cursor individually', async () => {
  const paths = ['a', 'b', 'c', 'd', 'e', 'f', 'g', '🙂'];
  const calls = [];
  const index = publicationPaths(snapshot, async (params) => {
    calls.push(params);
    return {
      files:
        params.mode === 'exact'
          ? [{ path: params.q }]
          : Array.from('bcdefghijklmnop\uE000', (path) => ({ path })),
    };
  });
  await index.check(paths, signal);
  expect(calls).toHaveLength(3);
  expect(index.has('🙂')).toBe(true);
  expect(index.has('b')).toBe(true);
});

test('failed and cancelled lookups remain unknown', async () => {
  const ctrl = new AbortController();
  const index = publicationPaths(snapshot, async ({ q }) => {
    if (q === 'offline') throw Error('offline');
    ctrl.abort();
    return { files: [] };
  });
  await expect(index.check(['offline'], signal)).rejects.toThrow('offline');
  await expect(index.check(['held'], ctrl.signal)).rejects.toMatchObject({ name: 'AbortError' });
  expect(index.has('held')).toBeUndefined();
  expect(index.has('offline')).toBeUndefined();
});
