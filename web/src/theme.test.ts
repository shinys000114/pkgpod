// SPDX-License-Identifier: AGPL-3.0-only
import { test, expect } from 'vitest';
import { accessible, contrast, palettes, preferences } from './theme';
test('custom accents keep labels readable', () => {
  for (const value of [...Object.values(palettes), '#eeeeee', '#ffff00', '#000000', '#646464']) {
    for (const paper of ['#ffffff', '#17232f', '#101f2e', '#f7f9fb']) {
      expect(contrast(accessible(value, paper, 5.5), paper)).toBeGreaterThanOrEqual(5.5);
    }
  }
});
test('untrusted local preferences revert to safe defaults', () => {
  expect(preferences({ color: 'url(x)' })).toEqual(preferences(null));
});
