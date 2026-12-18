<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup>
import { computed, nextTick, ref, watch } from 'vue';
import { tr, localized as t } from './views/language';
import { formats, registries, registryProxies } from './views/distribution';
import { formatAdvice } from './views/workflows';
import { ociComponent } from './views/oci';
import { templatesUrl } from './views/standards';
import { symbols } from './views/icons';

const props = defineProps({
  create: { type: Function, required: true },
  close: { type: Function, required: true },
});
const format = ref('files'),
  mode = ref('hosted'),
  name = ref(''),
  search = ref(''),
  error = ref(''),
  pending = ref(false);
const purpose = ref(null),
  tiles = ref(null),
  nameField = ref(null);
const labels = { ...formats, deb: 'APT · Debian / Ubuntu', rpm: 'RPM · DNF / YUM', oci: 'OCI / Docker' };
const prompt = t('Find a format, e.g. Docker or Ubuntu', '형식 찾기 · Docker, Ubuntu 등');
const matches = computed(() => {
  const q = search.value.trim().toLowerCase();
  return q
    ? Object.keys(labels).filter((id) => (id + ' ' + labels[id]).toLowerCase().includes(q))
    : ['files', 'deb', 'rpm', 'oci', 'pypi', 'npm'];
});
const proxyOnly = computed(() => registryProxies.includes(format.value));
watch(proxyOnly, (limited) => {
  if (limited && mode.value === 'mirror') mode.value = 'proxy';
});
watch([format, name, mode], () => {
  error.value = '';
});
function choose(event) {
  if (event.isComposing) return;
  if (matches.value.length === 1) {
    format.value = matches.value[0];
    purpose.value.focus();
  } else tiles.value.querySelector('button')?.focus();
}
async function submit() {
  if (pending.value) return;
  pending.value = true;
  try {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name.value))
      throw Error(tr('Check the name. Try release-files.'));
    if (mode.value === 'hosted' && format.value === 'oci' && !ociComponent(name.value))
      throw Error(formatAdvice('oci'));
    await props.create({ name: name.value, format: format.value, mode: mode.value });
  } catch (err) {
    error.value = err.message;
  } finally {
    pending.value = false;
    if (error.value) await nextTick(() => nameField.value?.focus());
  }
}
</script>
<template>
  <form class="stack new-repo" @submit.prevent="submit">
    <div class="stack">
      <div class="format-step">
        <strong>{{ t('1 · Format', '1 · 형식') }}</strong>
        <input
          type="search"
          v-model="search"
          :placeholder="prompt"
          :aria-label="prompt"
          @keydown.enter.prevent="choose"
        />
        <div ref="tiles" class="format-tiles">
          <button
            type="button"
            v-for="id in matches"
            :key="id"
            :data-format="id"
            :aria-pressed="format === id"
            @click="format = id"
          >
            <svg
              class="format-icon"
              width="17"
              height="17"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="1.7"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <path :d="symbols[id]" /></svg
            >{{ formats[id] }}
          </button>
          <small role="status" v-if="!matches.length">{{
            t('No matching formats', '일치하는 형식 없음')
          }}</small>
        </div>
        <label class="field"
          ><span class="label"
            >{{ t('All formats', '전체 형식') }} ({{ Object.keys(formats).length }})</span
          >
          <select v-model="format" :aria-label="tr('Distribution format')">
            <option v-for="id in ['files', 'oci', 'deb', 'rpm']" :key="id" :value="id">
              {{ labels[id] }}
            </option>
            <optgroup v-for="(items, group) in registries" :key="group" :label="group">
              <option v-for="id in Object.keys(items)" :key="id" :value="id">{{ labels[id] }}</option>
            </optgroup>
          </select></label
        >
      </div>
      <label class="field"
        ><span class="label">{{ t('2 · Purpose', '2 · 사용 목적') }}</span>
        <select v-model="mode" ref="purpose" :aria-label="t('Purpose', '사용 목적')">
          <option value="hosted">
            {{ t('Publish my files or packages · Hosted', '직접 파일·패키지 게시 · Hosted') }}
          </option>
          <option value="mirror" :disabled="proxyOnly">
            {{ t('Keep a local copy · Mirror', '선택한 범위 전체 동기화 · Mirror') }}
          </option>
          <option value="proxy">
            {{ t('Cache on request · Proxy', '요청할 때 가져와 캐시 · Proxy') }}
          </option>
          <option value="group">
            {{ t('Combine repositories · Group', '여러 저장소를 하나로 제공 · Group') }}
          </option>
        </select></label
      >
      <div class="box" aria-live="polite">
        <strong>{{ formats[format] }}</strong>
        <template v-if="mode === 'hosted'"
          ><small>{{
            t(
              'Creates an empty repository. Public distribution is a separate step.',
              '빈 저장소를 만듭니다. 외부 공개는 별도 단계입니다.',
            )
          }}</small
          >{{ formatAdvice(format) }}</template
        >
        <small v-else-if="mode === 'group'">{{
          t(
            'Next, pin member versions and review conflicts.',
            '다음 단계에서 멤버 버전을 고정하고 충돌을 확인합니다.',
          )
        }}</small>
        <small v-else>{{
          t(
            'Next, choose an upstream and review public access before syncing.',
            '다음 단계에서 원본과 공개 범위를 검토한 뒤 동기화합니다.',
          )
        }}</small>
        <small v-if="proxyOnly">{{
          t(
            'This format supports proxying but not full mirroring.',
            '이 형식은 프록시를 지원하며 전체 미러는 지원하지 않습니다.',
          )
        }}</small>
      </div>
      <small>{{
        t(
          'For an editable copy, open an existing version and choose Fork.',
          '기존 버전을 복사해 수정하려면 해당 저장소에서 포크를 선택하세요.',
        )
      }}</small>
    </div>
    <label class="field"
      ><span class="label">3 · {{ tr('Repository name') }}</span>
      <input
        ref="nameField"
        v-model="name"
        :placeholder="format === 'files' ? 'release-files' : format + '-stable'"
        autocomplete="off"
        required
        aria-describedby="repo-hint repo-error"
        :aria-invalid="error ? 'true' : undefined"
        autofocus
      />
    </label>
    <small id="repo-hint">{{
      tr(
        'Start with a letter or digit. Use up to 64 ASCII letters, digits, dots, underscores and hyphens.',
      )
    }}</small>
    <div id="repo-error" role="alert" class="error">{{ error }}</div>
    <a class="text" :href="templatesUrl" @click="close">{{ tr('Create from template') }}</a>
    <div class="dialog-actions">
      <button type="button" @click="close">{{ tr('Cancel') }}</button><button
        class="primary"
        :disabled="pending"
      >
        {{ mode === 'hosted' ? tr('Create') : t('Continue', '계속') }}
      </button>
    </div>
  </form>
</template>
