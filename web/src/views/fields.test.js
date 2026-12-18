// SPDX-License-Identifier: AGPL-3.0-only
import { expect, test } from 'vitest';
import { nextTick, createSSRApp, h } from 'vue';
import { renderToString } from 'vue/server-renderer';
import { el, screenView, overlay, Surface } from './fields';
const option = (value) => el('option', { value }, value);
test('switching source mode resets old selections and accepts a grouped option index', () => {
  const select = el('select', {}, option('manifest'), option('directory'));
  select.value = 'directory';
  select.set(option('manifest'), el('optgroup', { label: 'proxy' }, option('on-demand')));
  expect(select.value).toBe('manifest');
  select.selectedIndex = 1;
  expect(select.value).toBe('on-demand');
  expect(select.selectedIndex).toBe(1);
});
test('replacing a view immediately retires its asynchronous callbacks', async () => {
  const action = el('button', {}, 'Save');
  const form = el('form', {}, action);
  screenView.set(form);
  expect(action.active).toBe(true);
  overlay.set(form);
  expect(screenView.items).toHaveLength(0);
  expect(action.active).toBe(true);
  overlay.set();
  expect(action.active).toBe(false);
  await nextTick();
  expect(action.element).toBeNull();
});
test('dynamic UI renders user data as text and omits inactive controls', async () => {
  const model = el(
    'main',
    {},
    el(
      'details',
      { open: true },
      el('summary', {}, '<img src=x>'),
      false,
      null,
      el('input', { disabled: true, value: '" autofocus' }),
    ),
  );
  const html = await renderToString(createSSRApp({ render: () => h(Surface, { model }) }));
  expect(html).toContain('&lt;img src=x&gt;');
  expect(html).toContain('value="&quot; autofocus"');
  expect(html).not.toContain('false');
});
