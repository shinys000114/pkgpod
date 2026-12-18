// SPDX-License-Identifier: AGPL-3.0-only
import { createApp } from 'vue';
import { createPinia } from 'pinia';
import { createI18n } from 'vue-i18n';
import { createRouter, createMemoryHistory } from 'vue-router';
import { VueQueryPlugin } from '@tanstack/vue-query';
import Shell from './Shell.vue';
import App from './App.vue';
import { toast } from './views/fields';
import './base.css';
import { useShell, type Session } from './session';
import './design.css';

import { client } from './views/lifetime';
const pinia = createPinia();
const i18n = createI18n({
  legacy: false,
  locale: document.documentElement.lang,
  fallbackLocale: 'en',
  messages: {
    en: {
      menu: 'Menu',
      appearance: 'Appearance',
      auto: 'System',
      light: 'Light',
      dark: 'Dark',
      contrast: 'High contrast',
      density: 'Row density',
      comfortable: 'Comfortable',
      standard: 'Standard',
      compact: 'Compact',
      accent: 'Accent color',
      custom: 'Custom',
      collapse: 'Collapse sidebar',
      expand: 'Expand sidebar',
      reset: 'Reset',
      repositories: 'Repositories',
      delivery: 'Delivery',
      access: 'Access',
      automation: 'Automation',
      operations: 'Server',
      close: 'Close',
    },
    ko: {
      menu: '전체 메뉴',
      appearance: '화면 설정',
      auto: '시스템',
      light: '밝게',
      dark: '어둡게',
      contrast: '고대비',
      density: '행 간격',
      comfortable: '넓게',
      standard: '표준',
      compact: '좁게',
      accent: '강조 색상',
      custom: '직접 선택',
      collapse: '사이드바 접기',
      expand: '사이드바 펼치기',
      reset: '초기화',
      repositories: '저장소 관리',
      delivery: '배포',
      access: '사용자 및 권한',
      automation: '자동화',
      operations: '서버 관리',
      close: '닫기',
    },
  },
});
const shell = useShell(pinia);
const router = createRouter({
  history: createMemoryHistory(),
  routes: [
    { path: '/', component: Shell },
    { path: '/@', children: [{ path: ':area/:rest(.*)*', component: Shell, name: 'management' }] },
    { path: '/:repo', children: [{ path: ':tab?/:rest(.*)*', component: Shell, name: 'repository' }] },
  ],
});
// The console owns browser history, including the bare OIDC callback root.
// Observe explicit navigation without rewriting / to /#/ on startup.
function syncRoute() {
  void router.replace(location.hash.slice(1) || '/');
}
window.addEventListener('hashchange', async () => {
  const destination = location.hash;
  await router.replace(destination.slice(1) || '/');
  if (destination === location.hash)
    window.dispatchEvent(new CustomEvent('pkgpod:route', { detail: router.currentRoute.value }));
});
window.addEventListener('pkgpod:cancel-route', syncRoute);
window.addEventListener('pkgpod:session', (event) => {
  const session = (event as CustomEvent<Session>).detail;
  if (session.owner !== shell.owner) client.clear();
  shell.enter(session);
});
window.addEventListener('vite:preloadError', () => {
  toast.text =
    document.documentElement.lang === 'ko'
      ? '새 버전이 있습니다. 작업을 저장하고 새로 고치세요.'
      : 'Update available. Save your work and reload.';
});
const app = createApp(App);
app.use(pinia).use(i18n).use(router).use(VueQueryPlugin, { queryClient: client }).mount('#app');
syncRoute();

if (import.meta.env.MODE === 'fixtures') void import('../tests/fixtures.js');
