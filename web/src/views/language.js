// SPDX-License-Identifier: AGPL-3.0-only
import { uiLanguage } from '../locale';
export { uiLanguage, uiLocale, localized, changeLanguage } from '../locale';
// Load the large catalog only for Korean management sessions.
const korean = uiLanguage === 'ko' ? (await import('./korean.json')).default : {};
export function tr(message) {
  return Object.hasOwn(korean, message) ? korean[message] : message;
}
