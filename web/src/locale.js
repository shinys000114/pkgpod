// SPDX-License-Identifier: AGPL-3.0-only
import { shallowRef } from 'vue';

// Each origin keeps its own preference. Anonymous pages bundle this module
// without the management catalog, so they never have to contact another host.
const key = 'pkgpod.language';
function initialLanguage() {
  try {
    const saved = localStorage.getItem(key);
    if (saved === 'ko' || saved === 'en') return saved;
  } catch {
    /* Storage may be blocked in a private browsing context. */
  }
  return /^ko(?:-|$)/i.test(navigator.language) ? 'ko' : 'en';
}
const language = shallowRef(initialLanguage());
let uiLanguage = language.value;
let uiLocale = uiLanguage === 'ko' ? 'ko-KR' : 'en-US';
document.documentElement.lang = uiLanguage;

function localized(en, ko) {
  return language.value === 'ko' ? ko : en;
}
function changeLanguage(picker) {
  const value = picker.value;
  if (value === uiLanguage || !['en', 'ko'].includes(value)) return false;
  try {
    localStorage.setItem(key, value);
  } catch {
    picker.value = uiLanguage;
    alert(localized('Cannot save language preference.', '언어 설정을 저장할 수 없습니다.'));
    return false;
  }
  document.documentElement.lang = uiLanguage = value;
  uiLocale = value === 'ko' ? 'ko-KR' : 'en-US';
  language.value = value;
  return true;
}
export { language, uiLanguage, uiLocale, localized, changeLanguage };
