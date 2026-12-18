<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup lang="ts">
import { ref, computed, watch, onBeforeUnmount } from 'vue';
import { useI18n } from 'vue-i18n';
import { useQuery, useMutation, useQueryClient } from '@tanstack/vue-query';
import { useShell } from './session';
import { type Brand, defaults, image, applyBrand, current } from './brand';
import { palettes, accessible, preferences } from './theme';
import * as v from 'valibot';
const { locale, t } = useI18n();
const label = (en: string, ko: string) => (locale.value === 'ko' ? ko : en);
const endpoint = '/api/v1/branding';
async function request(init?: RequestInit): Promise<Brand> {
  const res = await fetch(endpoint, { cache: 'no-store', ...init });
  if (!res.ok)
    throw new Error(
      res.status === 409
        ? label(
            'Settings changed. Reload and review the current values.',
            '설정이 변경되었습니다. 새로 고친 뒤 현재 값을 확인하세요.',
          )
        : label('Check permissions and image limits.', '관리자 권한과 이미지 제한을 확인하세요.'),
    );
  return res.json();
}
const store = useShell();
const draft = ref<Brand>();
const saved = ref(false);
const initial = ref('');
const error = ref('');
const client = useQueryClient();
const queryKey = ['branding', store.owner];
const { data, isError, refetch } = useQuery({
  queryKey,
  gcTime: 0,
  refetchOnReconnect: false,
  refetchOnMount: 'always',
  queryFn: ({ signal }) => request({ signal }),
});
const dirty = computed(() => draft.value && JSON.stringify(draft.value) !== initial.value);
function initialize(result: Brand) {
  // A rapid remount (e.g. changing language) can reuse the current query.
  // Keep form edits out of the query cache and honor the server revision.
  draft.value = { ...result };
  initial.value = JSON.stringify(result);
}
watch(
  data,
  (result) => {
    if (result && !dirty.value) initialize(result);
  },
  { immediate: true },
);
const name = v.pipe(v.string(), v.trim(), v.minLength(1), v.maxLength(64));
const save = useMutation({
  mutationFn: async () => {
    saved.value = false;
    error.value = '';
    const data = draft.value!;
    data.name = v.parse(name, data.name);
    return request({
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
  },
  onSuccess: (result) => {
    initialize(result);
    if (store.owner === queryKey[1]) client.setQueryData(queryKey, result);
    applyBrand(result);
    if (!store.personalAppearance) store.prefs = preferences(current);
    saved.value = true;
  },
  onError: (e) => {
    error.value = e.message;
  },
});
const fields = [
  ['name', label('Instance name', '인스턴스 이름'), 64],
  ['environment', label('Environment', '환경 표시'), 32],
  ['description', label('Description', '서버 설명'), 180],
  ['login_message', label('Sign-in message', '로그인 안내 문구'), 300],
  ['footer', label('Public footer', '공개 페이지 하단 안내'), 300],
] as const;
const logos = [
  ['logo', label('Logo', '기본 로고')],
  ['dark_logo', label('Dark logo', '어두운 테마 로고')],
  ['favicon', label('Favicon', '파비콘')],
] as const;
async function upload(event: Event, key: 'logo' | 'dark_logo' | 'favicon') {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  if (!file || !draft.value) return;
  input.value = '';
  error.value = '';
  try {
    if (file.size > 65536 || file.type !== 'image/png') throw Error();
    const bytes = new Uint8Array(await file.arrayBuffer());
    const head = new DataView(bytes.buffer);
    if (head.getUint32(0) !== 0x89504e47 || head.getUint32(16) > 512 || head.getUint32(20) > 512)
      throw Error();
    const bitmap = await createImageBitmap(file);
    bitmap.close();
    let raw = '';
    for (const b of bytes) raw += String.fromCharCode(b);
    draft.value[key] = btoa(raw);
  } catch {
    error.value = label(
      'Choose a PNG up to 512 × 512 and 64 KiB.',
      '512 × 512 이하, 64 KiB 이하의 PNG를 선택하세요.',
    );
  }
}
function preventLoss(e: BeforeUnloadEvent) {
  if (dirty.value) e.preventDefault();
}
window.addEventListener('beforeunload', preventLoss);
onBeforeUnmount(() => window.removeEventListener('beforeunload', preventLoss));
</script>
<template>
  <div v-if="isError" class="error">
    {{ label('Unable to load branding.', '브랜드 설정을 불러오지 못했습니다.') }}
    <button @click="refetch()">{{ label('Retry', '다시 시도') }}</button>
  </div>
  <form v-else-if="draft" class="stack" :data-dirty="dirty" @submit.prevent="save.mutate()">
    <fieldset class="brand-edit stack" :disabled="save.isPending.value">
      <div class="identity-preview" :style="{ borderColor: accessible(draft.color, '#ffffff') }">
        <img v-if="draft.logo" :src="image(draft.logo)" alt="" />
        <div>
          <strong v-if="draft.show_name || !draft.logo">{{ draft.name }}</strong><small>{{
            draft.description
          }}</small>
        </div>
        <span class="badge subtle">{{ draft.environment }}</span>
      </div>
      <p>
        {{
          label(
            'These details are public. Personal preferences override the server defaults.',
            '이 정보는 외부에 공개됩니다. 개인 화면 설정이 서버 기본값보다 우선합니다.',
          )
        }}
      </p>
      <div class="brand-fields">
        <label v-for="[field, title, limit] in fields" :key="field" class="field"
          >{{ title }}<input v-model="draft[field]" :maxlength="limit" :required="field === 'name'"
        /></label>
        <label class="field"
          >{{ t('appearance')
          }}<select v-model="draft.mode">
            <option v-for="mode in ['auto', 'light', 'dark', 'contrast']" :key="mode" :value="mode">
              {{ t(mode) }}
            </option>
          </select></label
        >
        <label class="field"
          >{{ t('density')
          }}<select v-model="draft.density">
            <option v-for="size in ['comfortable', 'standard', 'compact']" :key="size" :value="size">
              {{ t(size) }}
            </option>
          </select></label
        >
        <label class="field"
          >{{ t('accent') }}<input v-model="draft.color" type="color" list="palette-values" /><datalist
            id="palette-values"
          >
            <option v-for="(hex, key) in palettes" :key="key" :value="hex">{{ key }}</option>
          </datalist></label
        >
      </div>
      <small>PNG · 512 × 512 px · 64 KiB</small>
      <div v-for="[key, title] in logos" :key="key" class="row wrap">
        <label class="field flex"
          >{{ title }}<input type="file" accept="image/png" @change="upload($event, key)"
        /></label>
        <template v-if="draft[key]"
          ><img width="32" :src="image(draft[key])" alt="" /><button
            type="button"
            @click="
              draft[key] = '';
              if (key === 'logo') draft.show_name = true;
            "
          >
            {{ label('Remove', '제거') }}
          </button></template
        >
      </div>
      <label v-if="draft.logo"
        ><input v-model="draft.show_name" type="checkbox" />
        {{ label('Show name beside logo', '로고 옆에 이름 표시') }}</label
      >
      <div v-if="error" role="alert" class="error">{{ error }}</div>
      <div class="row wrap">
        <button
          type="submit"
          class="primary"
          :disabled="!dirty || save.isPending.value || !draft.name.trim()"
        >
          {{ label('Save appearance', '브랜드 설정 저장') }}
        </button>
        <button type="button" @click="draft = { ...defaults, revision: draft.revision }">
          {{ label('Restore defaults', '기본값 복원') }}
        </button>
      </div>
    </fieldset>
    <small v-if="saved && !dirty" role="status">{{
      label('Appearance saved.', '브랜드 설정을 저장했습니다.')
    }}</small>
  </form>
</template>

<style scoped>
.brand-edit {
  margin: 0;
  padding: 0;
  border: 0;
  min-width: 0;
}
</style>
