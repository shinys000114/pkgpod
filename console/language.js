// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

// Each origin keeps its own preference. Public pages embed this script and
// must not fetch the management console or send their URL to another host.
const uiLanguage = (() => {
  const key = 'pkgpod.language';
  const picker = document.querySelector('#language');
  const browser = /^ko(?:-|$)/i.test(navigator.language) ? 'ko' : 'en';
  let language = browser;
  try {
    const saved = localStorage.getItem(key);
    if (saved === 'ko' || saved === 'en') language = saved;
  } catch { /* Storage may be blocked in a private browsing context. */ }
  document.documentElement.lang = language;
  picker.value = language;
  picker.addEventListener('change', () => {
    try {
      localStorage.setItem(key, picker.value);
      location.reload();
    } catch {
      picker.value = language;
      alert(language === 'ko' ? '언어 설정을 저장할 수 없습니다.' : 'Cannot save language preference.');
    }
  });
  // Only explicitly marked, static labels may be replaced. Preserve child
  // controls and icons, and never inspect user data for translatable text.
  for (const node of document.querySelectorAll('[data-'+language+']')) {
    const label = [...node.childNodes].find(n => n.nodeType === Node.TEXT_NODE && n.data.trim());
    if (label) label.data = node.dataset[language];
  }
  for (const attr of ['aria-label','title']) {
    for (const node of document.querySelectorAll('[data-'+language+'-'+attr+']')) {
      node.setAttribute(attr,node.getAttribute('data-'+language+'-'+attr));
    }
  }
  return language;
})();
const uiLocale = uiLanguage === 'ko' ? 'ko-KR' : 'en-US';
function localized(en, ko) {
  return uiLanguage === 'ko' ? ko : en;
}
