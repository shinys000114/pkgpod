// SPDX-License-Identifier: AGPL-3.0-only

// Each origin keeps its own preference. Public pages embed this script and
// must not fetch the management console or send their URL to another host.
const uiLanguage = (() => {
  const key = 'pkgpod.language';

  const browser = /^ko(?:-|$)/i.test(navigator.language) ? 'ko' : 'en';
  let language = browser;
  try {
    const saved = localStorage.getItem(key);
    if (saved === 'ko' || saved === 'en') language = saved;
  } catch {
    /* Storage may be blocked in a private browsing context. */
  }
  document.documentElement.lang = language;
  return language;
})();
const uiLocale = uiLanguage === 'ko' ? 'ko-KR' : 'en-US';
function localized(en, ko) {
  return uiLanguage === 'ko' ? ko : en;
}

function changeLanguage(event) {
  const picker = event.target;
  try {
    localStorage.setItem('pkgpod.language', picker.value);
    location.reload();
  } catch {
    picker.value = uiLanguage;
    alert(localized('Cannot save language preference.', '언어 설정을 저장할 수 없습니다.'));
  }
}
export { uiLanguage, uiLocale, localized, changeLanguage };
