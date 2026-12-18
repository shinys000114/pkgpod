// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import {
  authorize,
  client,
  forget,
  invalidateReads,
  leave,
  onLeave,
  readOnce,
  viewState,
} from './lifetime';

const session = { name: 'alice', admin: false };
const context = { repo: { name: 'demo', head: 1 }, access: { read: true } };

beforeEach(() => {
  vi.stubGlobal('location', { hash: '#/demo/packages' });
  vi.stubGlobal('history', {
    state: null,
    replaceState(state) {
      this.state = state;
    },
  });
  authorize(session, context);
});
afterEach(() => {
  leave();
  forget();
  client.clear();
  vi.unstubAllGlobals();
});

test('back restores per-entry state without placing terms in browser history', () => {
  const previous = history.state;
  viewState().term = 'private name';
  expect(JSON.stringify(previous)).not.toContain('private name');
  location.hash = '#/demo';
  history.state = null;
  const dispose = vi.fn();
  onLeave(dispose);
  leave();
  authorize(session, context);
  expect(viewState().term).toBeUndefined();
  leave();
  expect(dispose).toHaveBeenCalledOnce();
  history.state = previous;
  location.hash = '#/demo/packages';
  authorize(session, context);
  expect(viewState().term).toBe('private name');
  authorize(session, { ...context, access: null, paths: [{ prefix: 'limited' }] });
  expect(viewState().term).toBeUndefined();
});

test('shared reads are retired on writes, changed snapshots and session switches', async () => {
  let sequence = 0;
  const read = () => readOnce('snapshot', '/files', async () => ++sequence);
  expect(await Promise.all([read(), read()])).toEqual([1, 1]);
  expect(await read()).toBe(1);
  invalidateReads();
  expect(await read()).toBe(2);
  authorize(session, { ...context, repo: { name: 'demo', head: 2 } });
  expect(await read()).toBe(3);
  authorize({ name: 'bob' }, context);
  expect(await read()).toBe(4);
  await expect(
    readOnce('snapshot', '/denied', async () => {
      forget();
      throw new Error('denied');
    }),
  ).rejects.toThrow('denied');
  expect(await read()).toBe(5);
});
