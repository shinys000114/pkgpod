<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup lang="ts">
import { watch } from 'vue';
import { useI18n } from 'vue-i18n';
import { Download, ArrowDown, ArrowUp, ArrowUpDown } from '@lucide/vue';
import { type SortingState, useVueTable, getCoreRowModel, getSortedRowModel } from '@tanstack/vue-table';
type Entry = {
  name: string;
  version?: string;
  target?: string;
  path: string;
  size: number;
  displaySize: string;
  open: () => void;
  url: string;
};
const props = defineProps<{ rows: Entry[]; initialSorting: SortingState }>();
const emit = defineEmits<{ sort: [sorting: SortingState] }>();
const { locale } = useI18n();
const label = (en: string, ko: string) => (locale.value === 'ko' ? ko : en);
const table = useVueTable({
  initialState: { sorting: props.initialSorting },
  get data() {
    return props.rows;
  },
  getRowId: (row) => row.path,
  columns: [
    { accessorKey: 'name', header: label('Package', '패키지') },
    { accessorKey: 'version', header: label('Version', '버전'), sortingFn: 'alphanumeric' },
    { accessorKey: 'size', header: label('Size', '크기') },
  ],
  getCoreRowModel: getCoreRowModel(),
  getSortedRowModel: getSortedRowModel(),
});
watch(
  () => table.getState().sorting,
  (sorting) => emit('sort', sorting),
);
const download = label('Download', '다운로드');
</script>
<template>
  <div class="panel">
    <table class="table" :aria-label="label('Packages', '패키지')">
      <thead>
        <tr>
          <th
            v-for="column in table.getAllColumns()"
            :key="column.id"
            scope="col"
            :aria-sort="
              column.getIsSorted() === 'desc'
                ? 'descending'
                : column.getIsSorted() === 'asc'
                  ? 'ascending'
                  : 'none'
            "
          >
            <button
              type="button"
              class="text"
              :title="label('Sort this page', '현재 페이지 정렬')"
              @click="column.toggleSorting()"
            >
              {{ column.columnDef.header }}
              <component
                :is="
                  column.getIsSorted() === 'desc'
                    ? ArrowDown
                    : column.getIsSorted() === 'asc'
                      ? ArrowUp
                      : ArrowUpDown
                "
                :size="14"
                aria-hidden="true"
              />
            </button>
          </th>
          <th :aria-label="download"></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="{ id, original: file } in table.getRowModel().rows" :key="id">
          <td>
            <div class="row wrap">
              <button class="text" data-entry :title="file.path" @click="file.open">
                {{ file.name }}</button><span v-if="file.target" class="badge">{{ file.target }}</span>
            </div>
          </td>
          <td>
            <code>{{ file.version || '—' }}</code><small class="brief-size">
              · {{ file.displaySize }}</small
            >
          </td>
          <td class="medium">{{ file.displaySize }}</td>
          <td>
            <a
              class="btn icon"
              :aria-label="download + ' ' + file.path"
              :title="download + ' ' + file.path"
              :href="file.url"
              :download="file.path.split('/').at(-1)"
              ><Download :size="16" aria-hidden="true"
            /></a>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
<style scoped>
th:nth-child(2) {
  width: 34%;
}
th:nth-child(3) {
  width: 15%;
}
th:last-child {
  width: 56px;
}
td .text[data-entry] {
  width: auto;
  font-weight: 600;
  color: var(--ink);
  max-width: 100%;
  min-width: 0;
  overflow-wrap: anywhere;
}
td .badge {
  background: var(--soft);
  color: var(--muted);
  border-radius: 4px;
  padding: 1px 6px;
}
td {
  height: 44px;
  padding-block: 4px;
  min-width: 0;
}
td code {
  overflow-wrap: anywhere;
}
.brief-size {
  display: none;
}
@media (max-width: 900px) {
  .table,
  tbody {
    display: block;
  }
  thead {
    display: block;
  }
  thead tr {
    display: flex;
    gap: 12px;
    background: var(--soft);
    padding: 3px 10px;
  }
  thead tr th:nth-child(n) {
    width: auto;
    padding: 0;
  }
  thead th:last-child {
    display: none;
  }
  thead .text {
    font-size: 12px;
    gap: 3px;
    min-height: 36px;
  }
  tbody tr:hover {
    background: var(--soft);
  }
  tbody tr:hover td {
    background: transparent;
  }
  tr {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 44px;
    align-items: center;
    padding: 10px;
    border-bottom: 1px solid var(--border);
    gap: 4px 6px;
  }
  tr td {
    padding: 0;
    border: 0;
    height: auto;
  }
  tr td:last-child {
    grid-area: 1/2/3/3;
  }
  tr td:last-child a {
    width: 44px;
    height: 44px;
  }
  td.medium {
    display: none;
  }
  td .text[data-entry] {
    font-size: 14px;
  }
  .brief-size {
    display: inline;
    font-size: 12px;
  }
  td code {
    display: inline;
    font-size: 13px;
  }
  td .row {
    gap: 0 9px;
  }
}
</style>
