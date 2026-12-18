<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup lang="ts">
import { ref, onUnmounted, watch, computed } from 'vue';
import { Bell, X } from '@lucide/vue';
import { PopoverRoot, PopoverContent, PopoverTrigger, PopoverPortal, PopoverClose } from 'reka-ui';
import { useI18n } from 'vue-i18n';
import { useShell } from './session';
const { locale } = useI18n();
const store = useShell();
const title = computed(() => (locale.value === 'ko' ? '알림' : 'Notifications'));
const recent = ref<{ text: string; time: string }[]>([]);
const fresh = ref(false);
function add(e: Event) {
  if (!store.owner) return;
  const text = (e as CustomEvent<string>).detail;
  if (typeof text !== 'string' || !text.trim()) return;
  recent.value.unshift({ text: text.slice(0, 360), time: new Date().toLocaleTimeString(locale.value) });
  recent.value.length = Math.min(recent.value.length, 20);
  fresh.value = true;
}
function clear() {
  recent.value = [];
  fresh.value = false;
}
watch(() => store.owner, clear, { flush: 'sync' });
window.addEventListener('pkgpod:notice', add);
onUnmounted(() => window.removeEventListener('pkgpod:notice', add));
</script>
<template>
  <PopoverRoot
    @update:open="
      (show) => {
        if (show) fresh = false;
      }
    "
  >
    <PopoverTrigger class="activity" :title="title" :aria-label="title"
      ><Bell :size="17" /><i v-if="fresh"></i
    ></PopoverTrigger>
    <PopoverPortal>
      <PopoverContent
        class="appearance stack"
        align="end"
        :collision-padding="10"
        :side-offset="10"
        :aria-label="title"
      >
        <div class="row spread">
          <strong>{{ title }}</strong><PopoverClose :aria-label="locale === 'ko' ? '닫기' : 'Close'"
            ><X :size="16"
          /></PopoverClose>
        </div>
        <small>{{
          locale === 'ko'
            ? '이 탭에서 받은 최근 알림 20개입니다. 새로고침하거나 로그아웃하면 삭제됩니다.'
            : 'Last 20 notices in this tab. Reloading or signing out clears them.'
        }}</small>
        <a v-if="store.destinations.operations" href="#/@/operations/alerts"
          ><PopoverClose as="span"
            >{{ locale === 'ko' ? '서버 경보 보기' : 'Server alerts' }} →</PopoverClose
          ></a
        >
        <p v-if="!recent.length">
          {{ locale === 'ko' ? '새 알림이 없습니다.' : 'No notifications yet.' }}
        </p>
        <div v-for="(entry, i) in recent" :key="i" class="entry">
          <small>{{ entry.time }}</small>{{ entry.text }}
        </div>
        <button v-if="recent.length" @click="clear">
          {{ locale === 'ko' ? '모두 지우기' : 'Clear all' }}
        </button>
      </PopoverContent>
    </PopoverPortal></PopoverRoot
  >
</template>
<style scoped>
.activity {
  position: relative;
}
.activity i {
  position: absolute;
  right: 3px;
  top: 3px;
  width: 7px;
  height: 7px;
  background: var(--accent);
  border-radius: 50%;
}
.entry {
  border-top: 1px solid var(--border);
  padding-top: 6px;
  overflow-wrap: anywhere;
}
</style>
