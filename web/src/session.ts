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
    personalAppearance: false,
    mobile: false,
  }),
  actions: {
    enter(session: Session) {
      this.destinations = session.destinations;
      if (this.owner === session.owner) return;
      this.owner = session.owner;
      this.mobile = false;
      this.prefs = preferences(current);
      this.personalAppearance = false;
      try {
        const saved = JSON.parse(localStorage.getItem('pkgpod.appearance.' + this.owner) || 'null');
        if (saved) {
          this.prefs = preferences(saved);
          this.personalAppearance = true;
        }
      } catch {
        /* private storage */
      }
    },
    save() {
      this.personalAppearance = true;
      try {
        localStorage.setItem('pkgpod.appearance.' + this.owner, JSON.stringify(this.prefs));
      } catch {
        /* session-only */
      }
    },
  },
});
