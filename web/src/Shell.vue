<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup lang="ts">
import { watch, watchEffect, ref, nextTick, onUnmounted } from 'vue';
import NoticeHistory from './Activity.vue';
import { useRoute } from 'vue-router';
import { useI18n } from 'vue-i18n';
import { PopoverRoot, PopoverContent, PopoverTrigger, PopoverPortal, PopoverClose } from 'reka-ui';
import {
  LayoutDashboard,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Palette,
  X,
  Network,
  Users,
  KeyRound,
  Trash2,
  Activity,
  Blocks,
  BookOpen,
  ShieldCheck,
  Settings2,
  Globe,
  Layers,
  Folder,
  Search,
  Tags,
  ChevronDown,
  Terminal,
  RefreshCw,
} from '@lucide/vue';
import { current } from './brand';
import { useShell } from './session';
import { accessible, palettes, preferences } from './theme';
const { t } = useI18n();
const store = useShell();
const route = useRoute();
const sections = [
  { name: '', keys: ['workspace', 'search', 'guide', 'server'] },
  { name: 'repositories', keys: ['sources', 'groups', 'templates', 'trash'] },
  { name: 'delivery', keys: ['distributions', 'keys', 'releases', 'projects'] },
  { name: 'automation', keys: ['github', 'operations'] },
  { name: 'access', keys: ['users', 'teams', 'services'] },
];
const icons: Record<string, typeof Menu> = {
  workspace: LayoutDashboard,
  search: Search,
  guide: BookOpen,
  server: Settings2,
  sources: RefreshCw,
  groups: Layers,
  templates: Blocks,
  trash: Trash2,
  distributions: Globe,
  keys: KeyRound,
  releases: Tags,
  projects: Folder,
  github: Network,
  operations: Activity,
  users: Users,
  teams: ShieldCheck,
  services: Terminal,
};
const menuButton = ref<HTMLButtonElement>();
const compactWindow = window.matchMedia('(max-width: 815px)');
const narrow = ref(compactWindow.matches);
function resize() {
  narrow.value = compactWindow.matches;
  if (!narrow.value) store.mobile = false;
}
compactWindow.addEventListener('change', resize);
onUnmounted(() => compactWindow.removeEventListener('change', resize));
const darkMode = window.matchMedia('(prefers-color-scheme: dark)');
const dark = ref(darkMode.matches);
function updateDark() {
  dark.value = darkMode.matches;
}
darkMode.addEventListener('change', updateDark);
onUnmounted(() => darkMode.removeEventListener('change', updateDark));
function toggle(section: string) {
  const closed = store.prefs.closed;
  if (closed.includes(section)) store.prefs.closed = closed.filter((x) => x !== section);
  else closed.push(section);
  store.save();
}
function active(id: string) {
  return route.path.split('/')[2] === id && route.path.startsWith('/@/');
}
function closeMenu() {
  store.mobile = false;
  menuButton.value?.focus();
}
function openMenu() {
  store.mobile = true;
  nextTick(() => document.querySelector<HTMLElement>('aside nav a')?.focus());
}
function dismiss(e: KeyboardEvent) {
  if (store.mobile && e.key === 'Escape') {
    e.preventDefault();
    closeMenu();
  }
}
window.addEventListener('keydown', dismiss);
onUnmounted(() => window.removeEventListener('keydown', dismiss));
watch(
  () => route.fullPath,
  () => {
    store.mobile = false;
    for (const section of sections)
      if (section.keys.some(active) && store.prefs.closed.includes(section.name)) toggle(section.name);
  },
);
watchEffect(() => {
  const doc = document.documentElement;
  const p = store.prefs;
  const isDark = p.mode === 'auto' ? dark.value : p.mode === 'dark' || p.mode === 'contrast';
  const hi = p.mode === 'contrast';
  doc.dataset.theme = isDark ? 'dark' : 'light';
  doc.dataset.density = p.density;
  doc.toggleAttribute('data-contrast', hi);
  doc.style.setProperty('--accent', accessible(p.color, isDark ? '#22303f' : '#f2f6f9', hi ? 9 : 5.6));
  doc.style.setProperty('--btn', accessible(p.color, '#ffffff', hi ? 7 : 4.8));
  doc.style.setProperty('--nav-accent', accessible(p.color, '#192e41', 7));
  doc.toggleAttribute('data-rail', p.collapsed && !narrow.value);
  doc.toggleAttribute('data-menu', store.mobile);
  const workspace = document.querySelector<HTMLElement>('.workspace');
  if (workspace) workspace.inert = store.mobile;
});
</script>

<template>
  <Teleport to="#management">
    <template v-for="section in sections" :key="section.name">
      <template v-if="section.keys.some((k) => store.destinations[k])">
        <button
          v-if="section.name"
          class="section nav-toggle"
          type="button"
          :aria-expanded="!store.prefs.closed.includes(section.name)"
          @click="toggle(section.name)"
        >
          {{ t(section.name) }} <ChevronDown :size="14" />
        </button>
        <div v-show="(store.prefs.collapsed && !narrow) || !store.prefs.closed.includes(section.name)">
          <template v-for="id in section.keys" :key="id">
            <a
              v-if="store.destinations[id]"
              :href="'#/@/' + id"
              :title="store.destinations[id]"
              :aria-current="active(id) ? 'page' : undefined"
            >
              <component :is="icons[id]" :size="16" aria-hidden="true" /><span>{{
                store.destinations[id]
              }}</span>
            </a>
          </template>
        </div>
      </template>
    </template>
  </Teleport>
  <Teleport to="header">
    <button
      v-if="store.owner"
      ref="menuButton"
      class="mobile-menu"
      :aria-label="t('menu')"
      :aria-expanded="store.mobile"
      @click="openMenu"
    >
      <Menu :size="20" />
    </button>
    <NoticeHistory v-if="store.owner" />
    <PopoverRoot>
      <PopoverTrigger id="appearance" :title="t('appearance')" :aria-label="t('appearance')"
        ><Palette :size="18"
      /></PopoverTrigger>
      <PopoverPortal>
        <PopoverContent
          class="appearance stack"
          align="end"
          :collision-padding="10"
          :side-offset="10"
          :aria-label="t('appearance')"
        >
          <div class="row spread">
            <h2>{{ t('appearance') }}</h2>
            <PopoverClose class="icon" :aria-label="t('close')"><X :size="17" /></PopoverClose>
          </div>
          <div class="modes">
            <button
              v-for="mode in ['auto', 'light', 'dark', 'contrast'] as const"
              :key="mode"
              :aria-pressed="store.prefs.mode === mode"
              @click="
                store.prefs.mode = mode;
                store.save();
              "
            >
              {{ t(mode) }}
            </button>
          </div>
          <strong>{{ t('accent') }}</strong>
          <div class="row swatches">
            <button
              v-for="(hex, name) in palettes"
              :key="name"
              :title="name"
              :aria-label="name"
              :style="{ backgroundColor: hex }"
              :aria-pressed="store.prefs.color === hex"
              @click="
                store.prefs.color = hex;
                store.save();
              "
            ></button>
            <input
              v-model="store.prefs.color"
              :aria-label="t('custom')"
              type="color"
              @change="store.save()"
            />
          </div>
          <label class="field"
            >{{ t('density')
            }}<select v-model="store.prefs.density" @change="store.save()">
              <option
                v-for="value in ['comfortable', 'standard', 'compact']"
                :key="value"
                :value="value"
              >
                {{ t(value) }}
              </option>
            </select></label
          >
          <button
            @click="
              store.prefs = preferences(current);
              store.save();
            "
          >
            {{ t('reset') }}
          </button>
        </PopoverContent>
      </PopoverPortal>
    </PopoverRoot>
  </Teleport>
  <Teleport to="aside">
    <button
      class="nav-rail"
      :title="t(store.prefs.collapsed ? 'expand' : 'collapse')"
      :aria-label="t(store.prefs.collapsed ? 'expand' : 'collapse')"
      @click="
        store.prefs.collapsed = !store.prefs.collapsed;
        store.save();
      "
    >
      <component :is="store.prefs.collapsed ? PanelLeftOpen : PanelLeftClose" :size="17" />
    </button>
    <button v-if="store.mobile" class="mobile-close" :aria-label="t('close')" @click="closeMenu">
      <X :size="19" />
    </button>
  </Teleport>
  <div v-if="store.mobile" class="nav-mask" @click="closeMenu"></div>
</template>
