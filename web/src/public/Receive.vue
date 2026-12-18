<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup>
import { ref, reactive, computed } from 'vue';
import { localized, uiLocale } from '../locale';
const limits = ref(null);
const statusLine = ref(() => '');
const failed = ref(false);
const title = computed(() =>
  failed.value
    ? localized('Check file request', '파일 요청 확인 필요')
    : (limits.value?.title ?? localized('Checking request', '요청 확인 중')),
);
const ready = ref(false),
  busy = ref(false),
  picker = ref(),
  refresh = ref(null);
const progress = reactive({ value: 0, max: 1 });
function submissionError(en, ko) {
  const message = () => localized(en, ko);
  return Object.assign(Error(message()), { localized: message });
}
const explain = (e) => e.localized?.() ?? e.message;

const bytes = (n) => n.toLocaleString(uiLocale) + ' B';
const hex = (buffer) =>
  Array.from(new Uint8Array(buffer), (n) => n.toString(16).padStart(2, '0')).join('');
const digest = async (data) => hex(await crypto.subtle.digest('SHA-256', data));

async function request(path, body) {
  const options = { cache: 'no-store' };
  if (body instanceof Blob) {
    options.method = 'PUT';
    options.headers = { 'Content-Type': 'application/octet-stream' };
    options.body = body;
  } else if (body !== undefined) {
    options.method = 'POST';
    if (body) {
      options.headers = { 'Content-Type': 'application/json' };
      options.body = JSON.stringify(body);
    }
  }
  const response = await fetch(location.pathname + path, options);
  if (response.ok) return response.json();
  if ([401, 403].includes(response.status))
    throw submissionError(
      'Sign in with the designated pkgpod account and try again.',
      '지정된 계정으로 pkgpod에 로그인한 뒤 다시 시도하세요.',
    );
  if (response.status === 404)
    throw submissionError(
      'Link unavailable. Check the deadline with the requester.',
      '사용할 수 없는 링크입니다. 담당자에게 요청 기한을 확인하세요.',
    );
  if (response.status === 409)
    throw submissionError(
      'Check the file count, size limits and transfer state.',
      '요청의 제출 횟수와 용량 한도 또는 전송 상태를 확인하세요.',
    );
  throw submissionError(
    'Submission failed. Check the filename and size before retrying.',
    '파일을 접수하지 못했습니다. 파일 이름과 크기를 확인하고 다시 시도하세요.',
  );
}

const summary = computed(() => {
  const info = limits.value;
  if (!info) return '';
  return (
    localized('Per file ', '파일당 ') +
    bytes(info.max_file_bytes) +
    localized(' · Up to ', ' · 최대 ') +
    info.max_files +
    localized(' files · Total ', '개 · 합계 ') +
    bytes(info.max_total_bytes) +
    localized(' · Deadline ', ' · 마감 ') +
    new Date(info.expires_at * 1000).toLocaleString(uiLocale)
  );
});
request('/details')
  .then((info) => {
    limits.value = info;
    if (!crypto.subtle)
      throw submissionError('Use HTTPS to verify files.', '파일 검증을 위해 HTTPS로 연결하세요.');
    ready.value = true;
  })
  .catch((error) => {
    failed.value = true;
    statusLine.value = () => explain(error);
  });

function showReceipt(file, receipt) {
  statusLine.value = () => {
    const state = {
      pending: localized('Submitted · Awaiting review', '접수 완료 · 검토 대기'),
      approved: localized('Approved and published', '승인 및 게시 완료'),
      rejected: localized('Rejected', '반려됨'),
    };
    return (
      state[receipt.state] +
      '\n' +
      file.name +
      ' · ' +
      bytes(file.size) +
      localized('\nReceipt ID · ', '\n접수 ID · ') +
      receipt.id
    );
  };
  if (receipt.state !== 'pending') {
    refresh.value = null;
    return;
  }
  refresh.value = async () => {
    busy.value = true;
    try {
      showReceipt(file, await request('/uploads/' + receipt.id + '/status'));
    } catch (error) {
      statusLine.value = () =>
        explain(error) + localized('\nReceipt ID · ', '\n접수 ID · ') + receipt.id;
    } finally {
      busy.value = false;
    }
  };
}

async function submit() {
  const file = picker.value.files[0];
  busy.value = true;
  refresh.value = null;
  progress.value = 0;
  try {
    if (file.size > limits.value.max_file_bytes)
      throw submissionError('File exceeds the size limit.', '파일별 허용 크기를 초과했습니다.');
    statusLine.value = () => localized('Verifying file.', '파일을 확인하고 있습니다.');
    const sha256 = await digest(await file.arrayBuffer());
    const slot =
      'pkgpod:upload:' +
      (await digest(new TextEncoder().encode(location.pathname + ':' + sha256 + ':' + file.name)));
    const key = localStorage.getItem(slot) || hex(crypto.getRandomValues(new Uint8Array(32)));
    localStorage.setItem(slot, key);
    let receipt = await request('/uploads', { name: file.name, size: file.size, sha256, key });
    const path = '/uploads/' + receipt.id;
    progress.max = Math.max(file.size, 1);
    while (receipt.state === 'uploading' && receipt.offset < file.size) {
      const start = receipt.offset;
      progress.value = start;
      statusLine.value = () =>
        bytes(start) + ' / ' + bytes(file.size) + localized(' uploading', ' 전송 중');
      receipt = await request(
        path + '?offset=' + start,
        file.slice(start, start + limits.value.chunk_bytes),
      );
    }
    if (receipt.state === 'uploading') receipt = await request(path + '/finish', null);
    progress.value = progress.max;
    showReceipt(file, receipt);
  } catch (error) {
    statusLine.value = () => explain(error);
  } finally {
    busy.value = false;
  }
}
</script>
<template>
  <h1 id="title">{{ title }}</h1>
  <p id="description">{{ limits?.description }}</p>
  <small id="limits">{{ summary }}</small>
  <form v-if="ready" @submit.prevent="submit">
    <label
      >{{ localized('File to submit', '제출할 파일') }}
      <input ref="picker" type="file" required :disabled="busy"
    /></label>
    <small>{{
      localized(
        'To resume a transfer, select the same file in this browser. Files are published only after review and approval.',
        '전송이 중단되면 같은 브라우저에서 같은 파일을 다시 선택하세요. 접수 후에는 담당자가 검토하고 승인한 파일만 저장소에 게시됩니다.',
      )
    }}</small>
    <button :disabled="busy">{{ localized('Submit file', '파일 제출') }}</button>
    <progress
      :aria-label="localized('Transfer progress', '전송 진행률')"
      :value="progress.value"
      :max="progress.max"
    ></progress>
  </form>
  <p role="status">{{ statusLine() }}</p>
  <button v-if="refresh" type="button" id="refresh" :disabled="busy" @click="refresh()">
    {{ localized('Check review status', '검토 상태 확인') }}
  </button>
</template>
