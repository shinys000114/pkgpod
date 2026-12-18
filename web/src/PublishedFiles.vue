<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup>
import { computed, nextTick, onBeforeUnmount, ref, shallowRef, watch } from 'vue';
import { useRoute } from 'vue-router';
import { Check, Copy, File, Folder } from '@lucide/vue';
import { api, bytes, endpoint, explain, navigate, route, validPath } from './views/app';
import { formats, publicObject } from './views/distribution';
import { localized, tr } from './views/language';

const props = defineProps({ repo: { type: Object, required: true } });
const { name, profile } = props.repo;
const activeRoute = useRoute();
const root = route(name, '/published');
const folder = (path) => root + '/' + encodeURIComponent(path);
const listing = shallowRef(null);
const config = computed(() => listing.value?.distribution.config);
const base = computed(() => (listing.value?.directory ? listing.value.directory + '/' : ''));
const crumbs = computed(() => {
  if (!config.value) return [];
  const { format, version } = config.value;
  const result = [{ label: formats[format] + ' v' + version, href: folder('') }];
  if (listing.value.directory) {
    listing.value.directory.split('/').forEach((label, i, parts) => {
      result.push({ label, href: folder(parts.slice(0, i + 1).join('/')) });
    });
  }
  return result;
});
const pending = ref(false);
const failure = shallowRef(null);
const table = ref(null);
const copied = ref('');
const fallback = ref('');
let copyTimer;
let controller;
let requested = '';

async function copy(url) {
  clearTimeout(copyTimer);
  copied.value = fallback.value = '';
  try {
    await navigator.clipboard.writeText(url);
    copied.value = url;
    copyTimer = setTimeout(() => {
      copied.value = '';
    }, 1800);
  } catch {
    fallback.value = url;
    await nextTick();
    table.value?.querySelector('input[readonly]')?.select();
  }
}

function parseFolder(encoded) {
  let path;
  try {
    path = decodeURIComponent(encoded);
  } catch (cause) {
    throw Error(tr('Check the URL.'), { cause });
  }
  if (path && !validPath(path)) throw Error(tr('Check the URL.'));
  return path;
}

function rows(page, config) {
  const prefix = page.directory ? page.directory + '/' : '';
  return page.items.map((item) => {
    const path = prefix + item.path;
    const directory = item.path.endsWith('/');
    const href = directory ? folder(path.slice(0, -1)) : publicObject(config, path);
    return { ...item, directory, href };
  });
}

async function load(append = false) {
  controller?.abort();
  controller = new AbortController();
  const { signal } = controller;
  const previous = listing.value;
  const after = append ? previous.items.at(-1).path : '';
  pending.value = true;
  failure.value = null;
  let directory;
  try {
    directory = parseFolder(requested);
    const distribution =
      previous?.distribution ??
      (await api(endpoint(name) + '/install', undefined, undefined, signal)).distribution;
    if (signal.aborted) return;
    const page = await api(
      '/published-directory',
      { name, directory, after, generation: distribution.generation },
      'POST',
      signal,
    );
    if (signal.aborted) return;
    // Commit the breadcrumb, public URL and rows together. Never pair old
    // entries with the new folder's URL or append across publications.
    if (!append) copied.value = fallback.value = '';
    const restoreFocus = table.value?.contains(document.activeElement);
    const items = rows(page, distribution.config);
    listing.value = {
      directory,
      distribution,
      items: append ? previous.items.concat(items) : items,
      more: page.more,
    };
    if (restoreFocus && !append) {
      await nextTick();
      if (!signal.aborted) table.value?.focus({ preventScroll: true });
    }
  } catch (err) {
    if (signal.aborted || err.status === 401) return;
    if (err.status === 403) listing.value = null;
    failure.value = {
      message: explain(err),
      directory,
      append,
      refresh: [400, 403, 409].includes(err.status),
    };
  } finally {
    if (!signal.aborted) pending.value = false;
  }
}
watch(
  () => activeRoute.path,
  (path) => {
    const prefix = root.slice(1);
    if (path !== prefix && !path.startsWith(prefix + '/')) return;
    requested = path.slice(prefix.length + 1);
    load();
  },
  { immediate: true },
);
onBeforeUnmount(() => {
  controller?.abort();
  clearTimeout(copyTimer);
});
</script>

<template>
  <div class="stack published-files">
    <div v-if="config" class="row wrap spread">
      <div class="row wrap" role="navigation" :aria-label="tr('File path')">
        <template v-for="(part, i) in crumbs" :key="part.href">
          <span v-if="i" aria-hidden="true">/</span>
          <a
            class="text"
            :href="part.href"
            :aria-current="i === crumbs.length - 1 ? 'location' : undefined"
            >{{ part.label }}</a
          >
        </template>
      </div>
      <a v-if="profile.browse" class="btn" :href="publicObject(config, base)">{{ tr('Public URL') }}</a>
      <a v-else class="btn" :href="route(name, profile.mode === 'group' ? '/settings' : '/overview')">{{
        localized('Enable browser listing', '브라우저 목록 설정')
      }}</a>
    </div>
    <small>{{
      localized(
        'Active distribution, including generated indexes. Mirrors and proxies can fetch file bodies on download.',
        '생성된 색인을 포함한 실제 배포 경로입니다. 미러와 프록시는 다운로드할 때 파일을 가져올 수 있습니다.',
      )
    }}</small>
    <div v-if="failure" role="alert" class="row wrap error">
      <code v-if="failure.directory">{{ failure.directory }}</code>{{ failure.message }}
      <button v-if="failure.refresh" @click="navigate">
        {{ localized('Refresh distribution', '배포 정보 새로고침') }}
      </button>
      <button v-else @click="load(failure.append)">{{ tr('Retry') }}</button>
    </div>
    <div class="panel listing">
      <small v-if="pending" role="status" class="progress">{{ tr('Loading…') }}</small>
      <table ref="table" class="table" tabindex="-1" :aria-label="tr('File path')" :aria-busy="pending">
        <thead>
          <tr>
            <th scope="col">{{ tr('File path') }}</th>
            <th scope="col" width="20%">{{ tr('Size') }}</th>
            <th scope="col" width="23%" class="medium">SHA-256</th>
            <th scope="col" width="52"></th>
          </tr>
        </thead>
        <tbody v-if="listing" :key="listing.directory">
          <tr v-for="item in listing.items" :key="item.path">
            <td>
              <div class="row">
                <Folder v-if="item.directory" :size="17" />
                <File v-else :size="17" />
                <a class="text" data-entry :href="item.href">{{ item.path }}</a>
              </div>
              <input
                v-if="fallback === item.href"
                readonly
                :value="fallback"
                :aria-label="tr('Public URL')"
                @blur="fallback = ''"
              />
            </td>
            <td>{{ item.directory ? '—' : bytes(item.size) }}</td>
            <td class="medium">
              <code>{{ item.sha256.slice(0, 12) }}</code>
            </td>
            <td>
              <button
                v-if="!item.directory"
                class="icon"
                :title="tr('Public URL')"
                :aria-label="tr('Public URL') + ' ' + item.path"
                @click="copy(item.href)"
              >
                <Check v-if="copied === item.href" :size="17" /><Copy v-else :size="17" />
              </button>
            </td>
          </tr>
          <tr v-if="!listing.items.length">
            <td colspan="4">{{ tr('No files') }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <button v-if="listing?.more && !failure" :disabled="pending" @click="load(true)">
      {{ tr('More files') }}
    </button>
  </div>
</template>

<style scoped>
.listing {
  position: relative;
}
.progress {
  position: absolute;
  top: 2px;
  right: 4px;
  background: var(--paper);
  padding: 4px 8px;
  border-radius: 6px;
  animation: reveal 0s 150ms backwards;
}
@keyframes reveal {
  from {
    visibility: hidden;
  }
}
td a {
  min-width: 0;
  overflow-wrap: anywhere;
}
td svg {
  flex: none;
}
</style>
