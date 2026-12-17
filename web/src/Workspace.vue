<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup lang="ts">
import { computed } from 'vue';
import { useI18n } from 'vue-i18n';
import { Star, History, ArrowRight, PackageOpen, BookOpen, KeyRound, Settings } from '@lucide/vue';
import { useShell } from './session';
type Repo = { name: string; head: number; format: string; published?: string; live?: number };
const props = defineProps<{ repos: Repo[]; recent: string[]; stars: string[]; create: () => void }>();
const store = useShell();
const { locale } = useI18n();
const t = (en: string, ko: string) => (locale.value === 'ko' ? ko : en);
const index = computed(() => new Map(props.repos.map((r) => [r.name, r])));
const resolve = (names: string[]) =>
  names.map((name) => index.value.get(name)).filter((r): r is Repo => !!r);
const blocks = computed(() => [
  {
    title: t('Favorites', '즐겨찾기'),
    icon: Star,
    rows: resolve(props.stars),
    empty: t('Select a star in All repositories.', '전체 저장소에서 별을 선택하세요.'),
  },
  {
    title: t('Recently visited', '최근 방문'),
    icon: History,
    rows: resolve(props.recent),
    empty: t('Open a repository to see it here.', '저장소를 열면 여기에 표시됩니다.'),
  },
  {
    title: t('Different public version', '공개 버전과 다른 저장소'),
    icon: PackageOpen,
    rows: props.repos.filter((r) => r.live != null && r.live !== r.head),
    empty: t(
      'All visible public versions match the working version.',
      '조회 가능한 공개 버전과 작업 버전이 일치합니다.',
    ),
  },
]);
const shortcuts = [
  ['guide', BookOpen],
  ['tokens', KeyRound],
  ['server', Settings],
] as const;
</script>
<template>
  <div class="stack">
    <nav class="row wrap">
      <button v-if="store.destinations.server" type="button" class="primary" @click="create">
        {{ t('Create repository', '저장소 만들기') }}
      </button>
      <template v-for="[page, icon] in shortcuts" :key="page"
        ><a v-if="store.destinations[page]" class="btn" :href="'#/@/' + page"
          ><component :is="icon" :size="16" />{{ store.destinations[page] }}</a
        ></template
      >
    </nav>
    <div class="workspace-blocks">
      <article v-for="block in blocks" :key="block.title" class="card">
        <h2 class="row">
          <component :is="block.icon" :size="18" />{{ block.title }}
          <small>{{ block.rows.length }}</small>
        </h2>
        <small v-if="!block.rows.length">{{ block.empty }}</small>
        <a v-for="r in block.rows.slice(0, 10)" :key="r.name" :href="'#/' + r.name" class="row">
          <div class="flex">
            <strong>{{ r.name }}</strong><small
              >{{ r.format }} · v{{ r.head }}
              <template v-if="r.published">
                · {{ t('Public', '공개 중') }} {{ r.published }} v{{ r.live }}</template
              ></small
            >
          </div>
          <ArrowRight :size="16"
        /></a>
        <a v-if="block.rows.length > 10" href="#/">{{ t('All repositories', '전체 저장소') }} →</a>
      </article>
    </div>
  </div>
</template>
<style scoped>
.workspace-blocks {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(320px, 100%), 1fr));
  gap: 16px;
  align-items: start;
}
h2 {
  font-size: 16px;
  margin-bottom: 12px;
}
article a {
  border-top: 1px solid var(--border);
  padding-block: 10px;
  overflow-wrap: anywhere;
}
article a:hover {
  background: var(--soft);
}
</style>
