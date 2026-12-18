// SPDX-License-Identifier: AGPL-3.0-only
import { watch } from 'vue';
import { language, uiLanguage } from '../locale';
export { language, uiLanguage, uiLocale, localized, changeLanguage } from '../locale';

// Load the large catalog only when a management session actually needs it.
let korean;
export async function prepareLanguage(value) {
  if (value === 'ko' && !korean) korean = (await import('./korean.json')).default;
}
await prepareLanguage(uiLanguage);
export function tr(message) {
  return language.value === 'ko' && Object.hasOwn(korean, message) ? korean[message] : message;
}

// Field builders share dictionaries of translated labels across routes.
// Keep their identities stable and replace translated keys before rebuilding
// the current route. None of these maps contains user-provided strings.
export function labelMap(create) {
  const map = create();
  watch(
    language,
    () => {
      for (const key of Object.keys(map)) delete map[key];
      Object.assign(map, create());
    },
    { flush: 'sync' },
  );
  return map;
}
