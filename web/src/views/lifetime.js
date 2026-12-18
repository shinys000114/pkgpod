// SPDX-License-Identifier: AGPL-3.0-only
import { QueryClient } from '@tanstack/vue-query';

export const client = new QueryClient({
  defaultOptions: {
    queries: { retry: false, staleTime: 10000, gcTime: 30000, refetchOnWindowFocus: false },
    mutations: { retry: false },
  },
});

// History contains an opaque index only. Terms, selection and cursors stay
// within this tab and are discarded on identity/permission changes.
const entries = new Map();
let current = {};
let cleanup = [];
let owner;
let scope;
let revision = 0;
let epoch = 0;
export const viewState = () => current;
export function onLeave(fn) {
  cleanup.push(fn);
}
export function leave() {
  const retired = cleanup;
  cleanup = [];
  for (const dispose of retired) dispose();
}
function enter() {
  let id = history.state?.pkgpodView;
  if (!id || !entries.has(id) || entries.get(id).hash !== location.hash) {
    id = ++revision;
    history.replaceState({ ...history.state, pkgpodView: id }, '');
    entries.set(id, { hash: location.hash, state: {} });
    if (entries.size > 50) entries.delete(entries.keys().next().value);
  }
  current = entries.get(id).state;
}
export function invalidateReads() {
  // Retire the previous keys immediately, but let a failed authorization
  // reach the caller instead of replacing a 403 with a cancellation error.
  epoch++;
  client.removeQueries({ queryKey: ['console'], fetchStatus: 'idle' });
}
export function forget() {
  entries.clear();
  current = {};
  owner = scope = undefined;
  invalidateReads();
}
export function authorize(session, context) {
  const identity = JSON.stringify([session.name, session.dev, session.admin]);
  const next =
    context &&
    JSON.stringify([
      context.repo.name,
      context.repo.head,
      context.access,
      context.paths,
      context.profile,
      context.settings?.archived,
    ]);
  if (identity !== owner) forget();
  if (scope !== next) {
    client.removeQueries({ queryKey: ['console', 'snapshot'] });
    if (scope && next && JSON.parse(scope)[0] === context.repo.name) entries.clear();
  }
  owner = identity;
  scope = next;
  enter();
}
export function readOnce(kind, path, load, signal) {
  const queryKey = ['console', kind, epoch, owner, kind === 'snapshot' ? scope : null, path];
  const cancel = () => client.cancelQueries({ queryKey, exact: true });
  signal?.throwIfAborted();
  signal?.addEventListener('abort', cancel, { once: true });
  return client
    .fetchQuery({ queryKey, queryFn: ({ signal }) => load(signal), networkMode: 'always' })
    .finally(() => signal?.removeEventListener('abort', cancel));
}
