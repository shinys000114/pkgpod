// SPDX-License-Identifier: AGPL-3.0-only
import { current } from './brand';
import { defineStore } from 'pinia';
import { preferences } from './theme';
export interface Session {
  owner: string;
  destinations: Record<string, string>;
}
export const useShell = defineStore('shell', {
  state: () => ({
    owner: '',
    destinations: {} as Record<string, string>,
    prefs: preferences(current),
    mobile: false,
  }),
  actions: {
    enter(session: Session) {
      this.destinations = session.destinations;
      if (this.owner === session.owner) return;
      this.owner = session.owner;
      this.mobile = false;
      this.prefs = preferences(current);
      try {
        this.prefs = preferences(
          JSON.parse(localStorage.getItem('pkgpod.appearance.' + this.owner) || 'null') ?? current,
        );
      } catch {
        /* private storage */
      }
    },
    save() {
      try {
        localStorage.setItem('pkgpod.appearance.' + this.owner, JSON.stringify(this.prefs));
      } catch {
        /* session-only */
      }
    },
  },
});
