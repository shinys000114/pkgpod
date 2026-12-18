<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup>
import { ref, onMounted } from 'vue';
import { Box, Server, Plus, Search, RefreshCw, User, CircleHelp } from '@lucide/vue';
import Shell from './Shell.vue';
import { current as brand, image } from './brand';
import { Surface, screenView, toast, overlay, chromeState as state } from './views/fields';
import { start, createRepo, navigate, help } from './views/app';
import { localized as t, language, changeLanguage, prepareLanguage, tr } from './views/language';
import { podNavigation } from './views/navigation';
import { useI18n } from 'vue-i18n';
import { useRoute } from 'vue-router';
const route = useRoute();
const host = location.host;
const production = document.querySelector('meta[name=production]')?.content === 'true';
const notices = document.querySelector('meta[name=notices]')?.content;
const main = ref(null),
  dialog = ref(null);
const { locale } = useI18n();
async function switchLanguage(event) {
  const picker = event.target;
  picker.disabled = true;
  try {
    await prepareLanguage(picker.value);
  } catch {
    picker.value = language.value;
    toast.text = t(
      'Could not load the language. Try again.',
      '언어를 불러오지 못했습니다. 다시 시도하세요.',
    );
    return;
  } finally {
    picker.disabled = false;
  }
  const dirty = main.value.querySelectorAll('[data-dirty=true]');
  if (
    dirty.length &&
    !confirm(
      t(
        'Change language and discard unsaved changes?',
        '저장하지 않은 변경 사항을 버리고 언어를 변경할까요?',
      ),
    )
  ) {
    picker.value = language.value;
    return;
  }
  if (!changeLanguage(picker)) return;
  locale.value = language.value;
  for (const form of dirty) form.dataset.dirty = 'false';
  navigate();
}
onMounted(() => start(main.value, dialog.value));
</script>
<template>
  <a class="skip" href="#content" @click.prevent="main.focus()">{{
    t('Skip to content', '본문으로 이동')
  }}</a>
  <aside>
    <a
      href="#/"
      class="brand"
      :title="brand.name"
      :aria-label="brand.name + ' · ' + tr('All repositories')"
    >
      <img v-if="brand.dark_logo" :src="image(brand.dark_logo)" class="night-logo" alt="" />
      <img v-if="brand.logo" :src="image(brand.logo)" :class="{ 'day-logo': brand.dark_logo }" alt="" />
      <svg
        v-else
        :class="{ 'day-logo': brand.dark_logo }"
        width="32"
        height="34"
        viewBox="0 0 32 34"
        aria-hidden="true"
      >
        <path fill="#5ce2cb" d="M1 8 7 5 22 13 16 16zM10 3.5 16 .5 31 8 25 11.5z" />
        <path fill="#14a996" d="M1 10.5 15 18v15L1 25z" />
        <path fill="#39cbb6" d="M17 18 23 15V21L25 20v-6l6-3.5V25L17 33z" />
      </svg>
      <span v-if="brand.show_name" class="brand-label">{{ brand.name }}</span>
    </a>
    <div class="host">
      <Server :size="17" />
      <div>
        <strong id="hostname" :title="host">{{ host }}</strong><small
          id="deployment"
          :data-production="production"
          >{{
            brand.environment ||
            (production ? t('Production', '운영 인스턴스') : t('Local instance', '로컬 인스턴스'))
          }}</small
        >
      </div>
    </div>
    <nav :aria-label="t('Repository navigation', '저장소 탐색')">
      <a
        href="#/"
        id="home"
        :aria-current="route.path === '/' ? 'page' : undefined"
        :aria-label="tr('All repositories')"
        ><Box :size="17" />{{ tr('All repositories') }} <span id="count">{{ state.count }}</span></a
      >
      <div id="management"></div>
    </nav>
    <button :hidden="!state.session?.admin" class="primary" id="add" @click="createRepo">
      <Plus :size="17" />{{ tr('Create repository') }}
    </button>
  </aside>
  <div class="workspace">
    <header>
      <a href="#/" class="home" :aria-label="tr('All repositories')"
        ><Box :size="17" />{{ t('Repositories', '저장소') }}</a
      >
      <span class="slash">/</span><strong id="location">{{ state.page }}</strong>
      <select
        id="language"
        :aria-label="t('Language', '언어')"
        :value="language"
        @change="switchLanguage"
      >
        <option lang="en" value="en">EN</option>
        <option lang="ko" value="ko">한국어</option>
      </select>
      <button
        :hidden="!state.session"
        id="palette"
        :aria-label="tr('Quick switcher')"
        :title="tr('Quick switcher') + ' (Ctrl+K)'"
        @click="podNavigation.open"
      >
        <Search :size="17" />
      </button>
      <button
        id="refresh"
        :aria-label="t('Refresh', '새로 고침')"
        :title="t('Refresh', '새로 고침')"
        @click="navigate"
      >
        <RefreshCw :size="17" />
      </button>
      <button
        :hidden="!state.session"
        id="account"
        :aria-label="state.session?.dev ? tr('Management') : tr('My account')"
        :title="state.session?.dev ? tr('Management') : tr('Account · ') + (state.session?.name || '')"
        @click="state.account?.()"
      >
        <Server v-if="state.session?.dev" :size="17" /><User v-else :size="17" /><span>{{
          state.session?.dev ? tr('Management') : state.session?.name
        }}</span>
      </button>
      <button
        id="help"
        :aria-label="tr('Keyboard shortcuts')"
        :title="tr('Keyboard shortcuts') + ' (?)'"
        @click="help"
      >
        <CircleHelp :size="17" />
      </button>
    </header>
    <main
      ref="main"
      id="content"
      tabindex="-1"
      :aria-busy="state.busy || undefined"
      :aria-label="tr('Repository')"
    >
      <Surface :model="screenView" />
    </main>
    <footer>
      {{ state.session?.dev ? tr('pkgpod · Local development · Authentication disabled') : brand.name
      }}<small v-if="brand.footer">{{ brand.footer }}</small>
    </footer>
    <a v-if="notices" class="attribution" :href="notices">{{
      t('Open source notices', '오픈소스 고지')
    }}</a>
  </div>
  <dialog ref="dialog" :data-site="state.site" aria-labelledby="dialog-title">
    <Surface :model="overlay" />
  </dialog>
  <div role="status" id="toast"><Surface :model="toast" /></div>
  <Shell />
</template>
