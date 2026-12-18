// SPDX-License-Identifier: AGPL-3.0-only
import { createApp, watchEffect } from 'vue';
import Receive from './Receive.vue';
import Center from './Center.vue';
import { language, changeLanguage, localized } from '../locale';
const picker = document.querySelector('#language');
picker.value = language.value;
picker.addEventListener('change', () => changeLanguage(picker));

// Capture the static server-rendered fallback once. Only explicitly marked
// labels can be translated; controls, release names and user text stay intact.
const labels = [];
for (const node of document.querySelectorAll('[data-en],[data-ko]')) {
  const text = [...node.childNodes].find((n) => n.nodeType === Node.TEXT_NODE && n.data.trim());
  if (!text) continue;
  const en = node.dataset.en ?? text.data;
  const ko = node.dataset.ko ?? text.data;
  labels.push(() => {
    text.data = localized(en, ko);
  });
}
for (const attr of ['aria-label', 'title']) {
  for (const node of document.querySelectorAll('[data-en-' + attr + '],[data-ko-' + attr + ']')) {
    const en = node.getAttribute('data-en-' + attr) ?? node.getAttribute(attr);
    const ko = node.getAttribute('data-ko-' + attr) ?? node.getAttribute(attr);
    labels.push(() => node.setAttribute(attr, localized(en, ko)));
  }
}
watchEffect(
  () => {
    for (const update of labels) update();
  },
  { flush: 'sync' },
);

if (document.querySelector('#receive')) createApp(Receive).mount('#receive');
else createApp(Center).mount('nav');
