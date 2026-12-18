// SPDX-License-Identifier: AGPL-3.0-only
import { createApp } from 'vue';
import Receive from './Receive.vue';
import Center from './Center.vue';
import { uiLanguage as language, changeLanguage } from '../locale';
const picker = document.querySelector('#language');
picker.value = language;
picker.addEventListener('change', changeLanguage);
// Only explicitly marked, static labels may be replaced. Preserve child
// controls and icons, and never inspect user data for translatable text.
for (const node of document.querySelectorAll('[data-' + language + ']')) {
  const label = [...node.childNodes].find((n) => n.nodeType === Node.TEXT_NODE && n.data.trim());
  if (label) label.data = node.dataset[language];
}
for (const attr of ['aria-label', 'title']) {
  for (const node of document.querySelectorAll('[data-' + language + '-' + attr + ']')) {
    node.setAttribute(attr, node.getAttribute('data-' + language + '-' + attr));
  }
}

if (document.querySelector('#receive')) createApp(Receive).mount('#receive');
else createApp(Center).mount('nav');
