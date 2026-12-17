<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup lang="ts">
import { computed, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { Search, X } from '@lucide/vue';
type Entry = {
  name: string;
  environment: string;
  active: string | null;
  saved: string | null;
  next: string | null;
  changed: boolean;
  source: string;
  active_source: string | null;
  overridden: string[];
  format: string;
};
const props = defineProps<{ entries: Entry[]; invalid: boolean; sources: Record<string, string> }>();
const { locale } = useI18n();
const t = (en: string, ko: string) => (locale.value === 'ko' ? ko : en);
const categories = [
  [
    'Storage',
    '저장장치',
    'volume|cache|data|storage|disk|staging|reserve|backup',
    '디스크 경로 용량 캐시 데이터 백업 복원',
  ],
  [
    'Access',
    '로그인 및 보안',
    'oidc|auth|passkey|tls|cert|key|session|login|ldap',
    '인증 인증서 로그인 키',
  ],
  ['Network', '네트워크', 'listen|host|bind|port|origin|address|url', '주소 도메인 포트 접속'],
  ['Automation', '자동화', 'github|mcp|webhook|event', '깃허브 웹훅 에이전트 연동'],
  ['Upstreams', '미러 및 프록시', 'proxy|mirror|sync|upstream|bandwidth', '원본 동기화 대역폭'],
  ['Limits', '한도', 'upload|limit|bytes|size|quota', '용량 업로드 할당량'],
  ['Other', '기타', '.*', ''],
] as const;
const query = ref('');
const group = ref('');
const changes = ref(false);
const mapped = computed(() =>
  props.entries.map((entry) => {
    const matches = categories.filter(([, , keys]) => new RegExp(keys).test(entry.name.toLowerCase()));
    return {
      entry,
      section: matches[0]![0],
      words: [entry.name, entry.environment, props.sources[entry.source], ...matches.flat()]
        .join(' ')
        .toLowerCase(),
    };
  }),
);
const filtered = computed(() =>
  mapped.value.filter(
    (item) =>
      (!group.value || item.section === group.value) &&
      (!changes.value || item.entry.changed) &&
      query.value
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .every((word) => item.words.includes(word)),
  ),
);
const show = (value: string | null) =>
  value === null ? t('Unset', '미지정') : value === '[file]' ? t('File reference', '파일 참조') : value;
const planned = (value: string | null) => (props.invalid ? t('Unknown', '알 수 없음') : show(value));
function clear() {
  query.value = '';
  group.value = '';
  changes.value = false;
}
</script>
<template>
  <section class="stack">
    <div class="row wrap">
      <label class="find flex"
        ><Search :size="16" aria-hidden="true" /><input
          v-model="query"
          type="search"
          :placeholder="t('Find a setting or environment variable', '설정 이름 또는 환경 변수 검색')"
          :aria-label="t('Find a setting or environment variable', '설정 이름 또는 환경 변수 검색')"
      /></label>
      <select v-model="group" :aria-label="t('Category', '분류')">
        <option value="">{{ t('All categories', '전체 분류') }}</option>
        <option v-for="[en, ko] in categories" :key="en" :value="en">{{ t(en, ko) }}</option>
      </select>
      <label class="row"
        ><input v-model="changes" type="checkbox" />{{ t('Pending changes', '변경 예정만') }}</label
      >
      <small role="status">{{ filtered.length }} / {{ entries.length }}</small>
      <button v-if="query || changes || group" type="button" @click="clear">
        <X :size="14" />{{ t('Reset', '초기화') }}
      </button>
    </div>
    <div v-if="!filtered.length" class="box">
      {{
        t(
          'No settings match. Clear the filters or include unchanged values.',
          '일치하는 설정이 없습니다. 검색어 또는 변경 필터를 지우세요.',
        )
      }}
    </div>
    <div v-else class="panel">
      <div class="setting header" aria-hidden="true">
        <span>{{ t('Setting', '설정') }}</span><span>{{ t('Running', '실행 중') }}</span
        ><span>{{ t('After restart', '재시작 후') }}</span>
      </div>
      <details v-for="{ entry: e } in filtered" :key="e.name">
        <summary class="setting">
          <strong>{{ e.name }}</strong>
          <span
            ><small>{{ t('Running', '실행 중') }} </small>{{ show(e.active) }}</span
          >
          <span
            ><small>{{ t('After restart', '재시작 후') }} </small>{{ planned(e.next) }}
            <span v-if="e.changed" class="badge">{{ t('Pending', '변경 예정') }}</span></span
          >
        </summary>
        <div class="details">
          <p>
            {{ t('Source', '설정 출처') }} · {{ sources[e.active_source || 'unset'] }} →
            {{ sources[e.source] }} · {{ e.format }}
          </p>
          <p>{{ t('Saved value', '저장값') }} · {{ planned(e.saved) }}</p>
          <p>
            {{ t('Environment variable', '환경 변수') }} · <code>{{ e.environment }}</code>
          </p>
          <p v-if="e.overridden.length">
            {{ t('Overridden', '우선순위에 따라 무시됨') }} · {{ e.overridden.join(', ') }}
          </p>
          <code>pkgpod settings get {{ e.name }}</code>
        </div>
      </details>
    </div>
  </section>
</template>
<style scoped>
.find {
  position: relative;
  min-width: min(100%, 260px);
}
.find svg {
  position: absolute;
  left: 11px;
  top: 50%;
  transform: translateY(-50%);
}
.find input {
  padding-left: 36px;
}
select {
  width: auto;
}
.setting {
  display: grid;
  grid-template-columns: 1.2fr 1fr 1fr;
  gap: 16px;
  align-items: center;
  overflow-wrap: anywhere;
  padding: 10px 16px;
}
.setting small {
  display: none;
}
.setting strong:before {
  content: '›';
  color: var(--accent);
  margin-right: 10px;
}
details[open] strong:before {
  content: '⌄';
}
summary::-webkit-details-marker {
  display: none;
}
details {
  border-top: 1px solid var(--border);
}
.header,
.details,
summary:hover,
details[open] {
  background: var(--soft);
}
.header {
  font-size: 12px;
  color: var(--muted);
}
.details {
  padding: 0 20px 14px;
  overflow-wrap: anywhere;
}
.details p {
  margin: 4px;
}
@media (max-width: 800px) {
  .setting.header {
    display: none;
  }
  .setting {
    grid-template-columns: 100%;
    gap: 3px;
  }
  .setting small {
    display: inline;
  }
}
</style>
