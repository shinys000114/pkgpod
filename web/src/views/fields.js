// SPDX-License-Identifier: AGPL-3.0-only
import { defineComponent, defineAsyncComponent, h, shallowReactive, nextTick } from 'vue';

export const panels = {
  'agent-center': defineAsyncComponent(() => import('../AgentCenter.vue')),
  'instance-branding': defineAsyncComponent(() => import('../BrandSettings.vue')),
  'package-browser': defineAsyncComponent(() => import('../PackageBrowser.vue')),
  'startup-settings': defineAsyncComponent(() => import('../StartupSettings.vue')),
  'personal-workspace': defineAsyncComponent(() => import('../Workspace.vue')),
};
export const chromeState = shallowReactive({
  page: '',
  count: '',
  session: null,
  account: null,
  busy: false,
  site: '',
});
let serial = 0;
const listener = (name) => 'on' + name[0].toUpperCase() + name.slice(1);
// Dynamic form sections own their field values independently of mount order.
// Vue tracks each section's props and children. Only browser interactions use refs.
class Field {
  key = ++serial;
  props = shallowReactive({});
  items = shallowReactive([]);
  element = null;
  bind = (node) => {
    this.element = node;
  };
  constructor(tag, attrs, children) {
    this.tag = tag;
    for (const [key, v] of Object.entries(attrs)) {
      if (v != null && v !== false) this.props[typeof v === 'function' ? listener(key) : key] = v;
    }
    this.add(...children);
  }
  *descendants() {
    for (const item of this.items)
      if (item instanceof Field) {
        yield item;
        yield* item.descendants();
      }
  }
  fields(tag) {
    return [...this.descendants()].filter((item) => item.tag === tag);
  }
  find(...tags) {
    for (const field of this.descendants()) if (tags.includes(field.tag)) return field;
  }
  get options() {
    return this.fields('option');
  }
  get selectedIndex() {
    const selected = this.value;
    return this.options.findIndex((o) => o.value === selected);
  }
  set selectedIndex(index) {
    this.value = this.options[index]?.value ?? '';
  }
  get value() {
    if (this.props.value != null) return String(this.props.value);
    if (this.tag === 'option') return this.text;
    if (this.tag === 'select') {
      const choices = this.options;
      return (choices.find((o) => o.props.selected) ?? choices[0])?.value ?? '';
    }
    return '';
  }
  set value(v) {
    this.props.value = String(v ?? '');
    if (this.props.type === 'file' && this.element && v === '') this.element.value = '';
  }
  get valueAsNumber() {
    return this.value.trim() ? Number(this.value) : NaN;
  }
  get checked() {
    return !!this.props.checked;
  }
  set checked(v) {
    this.props.checked = v;
  }
  get text() {
    return this.items.map((item) => (item instanceof Field ? item.text : item)).join('');
  }
  set text(v) {
    this.set(v);
  }
  get active() {
    if (this.parent) return this.parent.active;
    return this === screenView || this === overlay || this === toast;
  }
  insert(offset, ...items) {
    const values = items.flat(Infinity).filter((item) => item != null && item !== false);
    for (const item of values)
      if (item instanceof Field) {
        if (item.parent === this && this.items.indexOf(item) < offset) offset--;
        item.remove();
        item.parent = this;
      }
    this.items.splice(offset, 0, ...values);
  }
  set(...items) {
    for (const item of this.items) if (item instanceof Field) item.parent = null;
    this.items.length = 0;
    if (this.tag === 'select') delete this.props.value;
    this.add(...items);
  }
  add(...items) {
    this.insert(this.items.length, ...items);
  }
  prepend(...items) {
    this.insert(0, ...items);
  }
  before(...items) {
    this.parent?.insert(this.parent.items.indexOf(this), ...items);
  }
  after(...items) {
    this.parent?.insert(this.parent.items.indexOf(this) + 1, ...items);
  }
  remove() {
    if (this.parent) {
      this.parent.items.splice(this.parent.items.indexOf(this), 1);
      this.parent = null;
    }
  }
  focus(options) {
    nextTick(() => this.element?.focus(options));
  }
  select() {
    nextTick(() => this.element?.select());
  }
  scrollIntoView(options) {
    nextTick(() => this.element?.scrollIntoView(options));
  }
  click() {
    if (this.element) this.element.click();
    else if (this.tag === 'a' && this.props.download != null)
      Object.assign(document.createElement('a'), this.props).click();
    else this.props.onClick?.();
  }
}
export function el(tag, attrs, ...children) {
  return new Field(tag, attrs, children);
}
export const screenView = el('main', {});
export const overlay = el('dialog', {});
export const toast = el('div', {});

// Keep large tables and individual controls out of their parent render effects.
// Typing into one field should not diff every row in the background.
const Section = defineComponent({
  props: { field: { type: Field, required: true } },
  setup: (props) => () => renderField(props.field),
});
function render(field) {
  if (!(field instanceof Field)) return String(field);
  if (['table', 'input', 'textarea', 'select', 'details'].includes(field.tag))
    return h(Section, { key: field.key, field });
  return renderField(field);
}
function renderField(field) {
  const { tag, key } = field;
  const props = { ...field.props, key, ref: field.bind };
  if (typeof tag !== 'string') return h(tag, { key, ...field.viewProps });
  if (tag === 'select') props.value = field.value;
  if (['input', 'textarea', 'select'].includes(tag)) {
    const update = (event) => {
      const { type, value, checked } = event.target;
      if (type === 'checkbox' || type === 'radio') field.checked = checked;
      else if (type !== 'file') field.value = value;
    };
    for (const name of ['onInput', 'onChange'])
      props[name] = props[name] ? [update, props[name]] : update;
  }
  if (tag === 'details') {
    const toggle = (e) => {
      field.props.open = e.target.open;
    };
    props.onToggle = props.onToggle ? [toggle, props.onToggle] : toggle;
  }
  return h(tag, props, field.items.map(render));
}
export const Surface = defineComponent({
  props: { model: { type: Field, required: true } },
  setup:
    ({ model }) =>
    () =>
      model.items.map(render),
});
