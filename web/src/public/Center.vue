<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup>
import { reactive, watchEffect, onScopeDispose } from 'vue';
import { localized, uiLanguage } from '../locale';
// Rust renders escaped, usable download links even without JavaScript.
if (uiLanguage === 'en') {
  document.title = document.querySelector('h1').textContent + ' · Downloads';
  for (const link of document.querySelectorAll('a.get'))
    link.textContent = 'Download ' + link.download + ' · ' + link.dataset.bytes + ' B';
}
const items = Array.from(document.querySelectorAll('article'));
const labels = {
  stage: localized('Release', '릴리스'),
  platform: localized('Platform', '플랫폼'),
  arch: localized('Architecture', '아키텍처'),
  format: localized('Format', '형식'),
};
const filters = reactive(Object.fromEntries(Object.keys(labels).map((k) => [k, ''])));
const choices = Object.fromEntries(
  Object.keys(labels).map((key) => [
    key,
    new Map(
      items.map((item) => [
        item.dataset[key],
        key === 'stage' ? item.querySelector('.line span').textContent : item.dataset[key],
      ]),
    ),
  ]),
);
watchEffect(() => {
  for (const item of items)
    item.hidden = Object.entries(filters).some(([k, v]) => v && item.dataset[k] !== v);
  document.querySelector('[role=status]').hidden = items.some((item) => !item.hidden);
});
async function copy(event) {
  const button = event.target.closest('button');
  if (!button) return;
  const code = button.parentElement.querySelector('code');
  try {
    await navigator.clipboard.writeText(code.textContent);
    button.textContent = localized('Copied', '복사됨');
  } catch {
    getSelection().selectAllChildren(code);
    button.textContent = localized('Copy the selected text', '선택한 내용을 복사하세요');
  }
}
const section = document.querySelector('section');
section.addEventListener('click', copy);
onScopeDispose(() => section.removeEventListener('click', copy));
</script>
<template>
  <template v-if="items.length">
    <label v-for="(text, key) in labels" :key="key"
      >{{ text }}
      <select v-model="filters[key]">
        <option value="">{{ localized('All', '전체') }}</option>
        <option v-for="[value, name] of choices[key]" :key="value" :value="value">{{ name }}</option>
      </select>
    </label>
  </template>
</template>
