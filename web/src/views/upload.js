// SPDX-License-Identifier: AGPL-3.0-only
import {
  bytes,
  small,
  div,
  requestError,
  query,
  endpoint,
  api,
  btn,
  badge,
  mono,
  field,
  modal,
  dialog,
  saved,
  validPath,
  filePager,
} from './app';
import { tr, uiLocale, localized } from './language';
import { el } from './fields';
import { formats } from './distribution';
import { select, who, editor, check } from './identity';

const uploadChunkSize = 8 * 1024 ** 2;

// Web Crypto's digest API needs a contiguous copy of the whole file. Stream
// SHA-256 (FIPS 180-4, section 6.2) in block-aligned slices to keep the
// browser's working set independent of file size. The server verifies it again.
const uploadDigest = (() => {
  const constants = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const rotate = (x, n) => (x >>> n) | (x << (32 - n));
  function compress(buffer, state, w) {
    const view = new DataView(buffer);
    for (let pos = 0; pos + 64 <= view.byteLength; pos += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getUint32(pos + 4 * i);
      for (let i = 16; i < 64; i++) {
        const x = w[i - 15],
          y = w[i - 2];
        const s0 = rotate(x, 7) ^ rotate(x, 18) ^ (x >>> 3);
        const s1 = rotate(y, 17) ^ rotate(y, 19) ^ (y >>> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
      }
      let a = state[0],
        b = state[1],
        c = state[2],
        d = state[3];
      let e = state[4],
        f = state[5],
        g = state[6],
        h = state[7];
      for (let i = 0; i < 64; i++) {
        const s1 = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25);
        const t1 = h + s1 + ((e & f) ^ (~e & g)) + constants[i] + w[i];
        const s0 = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22);
        const t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = (d + t1) | 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) | 0;
      }
      state[0] += a;
      state[1] += b;
      state[2] += c;
      state[3] += d;
      state[4] += e;
      state[5] += f;
      state[6] += g;
      state[7] += h;
    }
  }
  return async function (file, onProgress) {
    const state = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const words = new Uint32Array(64);
    const remainder = file.size % 64;
    const padding = new Uint8Array(remainder < 56 ? 64 : 128);
    const slice = 2 * 1024 ** 2;
    for (let offset = 0; offset < file.size; offset += slice) {
      const end = Math.min(offset + slice, file.size);
      const buffer = await file.slice(offset, end).arrayBuffer();
      compress(buffer, state, words);
      if (end === file.size && remainder)
        padding.set(new Uint8Array(buffer, buffer.byteLength - remainder));
      onProgress(end);
    }
    padding[remainder] = 0x80;
    new DataView(padding.buffer).setBigUint64(padding.byteLength - 8, BigInt(file.size) * 8n);
    compress(padding.buffer, state, words);
    return Array.from(state, (word) => word.toString(16).padStart(8, '0')).join('');
  };
})();

function uploadLimits(policy) {
  const unit = (n) =>
    n % 1024 ** 3 === 0
      ? n / 1024 ** 3 + ' GiB'
      : n % 1024 ** 2 === 0
        ? n / 1024 ** 2 + ' MiB'
        : bytes(n);
  return [
    small(
      tr('Maximum per file ') +
        unit(policy.file_bytes) +
        tr(' · Per chunk ') +
        unit(policy.chunk_bytes) +
        tr(' · Per publication ') +
        policy.changes.toLocaleString(uiLocale) +
        tr(' changes'),
    ),
    el(
      'details',
      { class: 'box' },
      el('summary', {}, tr('Request and format limits')),
      div(
        'stack',
        small(
          tr('Files transfer separately. A single file request allows ') +
            unit(policy.object_bytes) +
            tr(', a publication including paths and digests allows ') +
            unit(policy.publish_json_bytes) +
            localized('.', '까지 허용합니다.'),
        ),
        small(
          tr('Transfer timeout ') +
            policy.idle_seconds +
            tr(' s · Chunk retention ') +
            policy.checkpoint_seconds / 3600 +
            tr(' hours. Reverse proxies may impose smaller limits.'),
        ),
        small(
          tr('Package index inputs ') +
            unit(policy.registry_bytes) +
            tr(' · Up to ') +
            policy.registry_files.toLocaleString(uiLocale) +
            tr(' files · Generated indexes total ') +
            unit(policy.registry_bytes),
        ),
        small(policy.registry_formats.map((id) => formats[id] || id).join(' · ')),
        small(tr('APT and RPM metadata total ') + unit(policy.metadata_bytes)),
        small(
          tr('Direct OCI publishing · Per layer ') +
            unit(policy.oci_layer_bytes) +
            tr(' · Per manifest ') +
            unit(policy.oci_manifest_bytes),
        ),
      ),
    ),
  ];
}

// The browser reports bytes sent, not durable checkpoints. Pause only
// between requests, after the current response has been processed.
function sendFile(path, file, report) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', '/api/v1' + path);
    xhr.responseType = 'json';
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.upload.onprogress = (event) => report(tr('File transfer'), event.loaded, false, true);
    xhr.onerror = xhr.onabort = () => reject(new TypeError(tr('Transfer interrupted.')));
    xhr.onload = () => {
      if (xhr.status < 200 || xhr.status >= 300 || !xhr.response) {
        reject(requestError(path, xhr.status, xhr.response));
      } else if (xhr.response.size !== file.size) {
        reject(new Error(tr('Transferred size mismatch.')));
      } else resolve(xhr.response);
    };
    xhr.send(file);
  });
}

async function stageFile(repo, item, report) {
  const { file } = item;
  if (file.size < uploadChunkSize) {
    report(tr('File transfer'), 0);
    return sendFile('/blobs' + query({ repo }), file, report);
  }
  const root = endpoint(repo) + '/uploads';
  if (!item.sha256) {
    const hashing = (offset) => report(tr('Computing SHA-256'), offset);
    hashing(0);
    item.sha256 = await uploadDigest(file, hashing);
  }
  report(tr('Check previous transfer'), 0);
  const { sha256 } = item;
  // Ask for the committed offset again after every interruption, including
  // when a previous PUT may have succeeded without a response reaching us.
  const start = await api(root, { sha256, size: file.size });
  const path = root + '/' + encodeURIComponent(start.id);
  const phase = start.offset ? tr('Resume upload') : tr('File transfer');
  let offset = start.offset;
  if (
    start.sha256 !== sha256 ||
    start.size !== file.size ||
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    offset > file.size
  )
    throw new Error(tr('Server upload state differs from the selected file.'));
  report(phase, offset);
  while (offset < file.size) {
    const end = Math.min(offset + uploadChunkSize, file.size);
    const result = await api(path + query({ offset }), file.slice(offset, end));
    if (result.id !== start.id || result.offset !== end)
      throw new Error(tr('Cannot determine server offset.'));
    offset = end;
    report(phase, offset);
  }
  report(tr('Verify file on server'), offset, true);
  const blob = await api(path + '/finish', {});
  if (blob.size !== file.size || blob.sha256 !== sha256)
    throw new Error(tr('Transferred size or SHA-256 mismatch.'));
  return blob;
}

// The browser chooses a directory. The server alone interprets dates and
// assigns the version numbers. Confirmation reuses the exact preview body.
function foldDatesButton(repo, snapshot) {
  const choose = foldDates(repo, snapshot);
  return choose && btn(tr('Group dated files'), choose);
}
function foldDates(repo, { files, version }) {
  const directories = new Set();
  for (const { path } of files) {
    let split = path.lastIndexOf('/');
    if (!/\d{8}/.test(path.slice(split + 1))) continue;
    directories.add('');
    while (split > 0) {
      const directory = path.slice(0, split);
      if (directories.has(directory)) break;
      directories.add(directory);
      split = path.lastIndexOf('/', split - 1);
    }
  }
  if (!directories.size) return null;
  const endpointUrl = endpoint(repo) + '/fold-dates';
  const folderName = (path) => (path ? path + '/' : tr('Entire repository'));
  function choose(previous) {
    const directory = select(
      tr('Destination folder'),
      [...directories].sort().map((path) => [path, folderName(path)]),
    );
    directory.props.required = false; // The root directory has the empty value.
    if (previous != null) directory.value = previous;
    const context = div('row wrap', who(repo), badge(tr('Base v') + version));
    editor(
      'upload-choose',
      tr('Group dated files'),
      [
        context,
        small(
          tr('Remove YYYYMMDD from filenames and add each file to path history in chronological order.'),
        ),
        div('box', mono('hello-20261001.img → hello.img'), mono('hello-20261101.img → hello.img')),
        field(tr('Destination folder'), directory),
        small(
          tr(
            'Include subfolders regardless of filters. Skip existing destinations. Up to 1,000 files per operation.',
          ),
        ),
      ],
      tr('Preview'),
      async () => {
        const input = { base: version, request_id: crypto.randomUUID(), directory: directory.value };
        return { input, preview: await api(endpointUrl + '/preview', input) };
      },
      review,
    );
  }
  function review({ input, preview: { moves, skipped } }) {
    const change = btn(tr('Change folder'), () => choose(input.directory));
    const heading = div(
      'row wrap spread',
      div('flex', who(folderName(input.directory)), small(repo + tr(' · Base v') + version)),
      change,
    );
    const omitted =
      skipped.length > 0 &&
      div(
        'box',
        el('h3', {}, tr(' Skipped ') + skipped.length + tr(' · Existing paths kept')),
        skipped.map((path) => div('mono', path)),
      );
    if (!moves.length) {
      modal(
        'upload-review',
        tr('Preview grouping'),
        div(
          'stack',
          heading,
          small(tr('Nothing to group. Existing destination paths are skipped.')),
          omitted,
          div(
            'row end',
            btn(tr('Confirm'), () => dialog.close(), 'primary'),
          ),
        ),
      );
    } else {
      const rows = moves.map(({ source, target, version }) =>
        div(
          'change',
          badge('v' + version),
          div(
            'jobs',
            small(tr('Original path')),
            mono(source.path),
            small(tr('Destination path')),
            who(target),
          ),
        ),
      );
      const confirm = el('input', { type: 'checkbox', required: true });
      editor(
        'upload-review2',
        tr('Preview grouping'),
        [
          heading,
          div(
            'box',
            tr('Each source file creates a version. Old paths remain downloadable in earlier versions.'),
          ),
          el('h3', {}, tr('New version ') + moves.length + localized('', '개')),
          div('panel', rows),
          omitted,
          check(tr('I checked original paths, destinations and new versions.'), confirm),
        ],
        tr('Apply grouping'),
        () => api(endpointUrl, input),
        (result) => saved(repo, result),
      );
    }
    dialog.scrollTop = 0;
    change.focus({ preventScroll: true });
  }
  return () => choose();
}

// Compare the visible, pinned inventory locally. No file or path is sent to
// the server. Closing the dialog cancels work at the next digest block.
function compareFolderButton(repo, version, load) {
  const title = localized('Compare folder', '폴더 비교');
  if (!('webkitdirectory' in document.createElement('input'))) return null;
  return btn(
    title,
    () => {
      const input = el('input', { type: 'file', hidden: true, multiple: true, webkitdirectory: true });
      const scope = el('input', { type: 'text', placeholder: '/', autocomplete: 'off' });
      const pick = btn(
        localized('Choose local folder', '로컬 폴더 선택'),
        () => input.click(),
        'primary',
      );
      const status = el('div', { role: 'status' });
      const output = div('stack');
      const active = () => dialog.open && input.active;
      const description = localized(
        'Compares paths, sizes and SHA-256 with visible files in this version. Your files stay in the browser.',
        '이 버전에서 볼 수 있는 파일과 경로, 크기, SHA-256을 비교합니다. 로컬 파일은 전송하지 않습니다.',
      );
      scope.props.onInput = () => {
        status.text = '';
        output.set();
      };
      input.props.onChange = async () => {
        const files = Array.from(input.element.files);
        input.value = '';
        if (!files.length) return;
        pick.props.disabled = scope.props.disabled = true;
        output.set();
        try {
          const prefix = scope.value === '/' ? '' : scope.value.replace(/\/$/, '');
          if (prefix && !validPath(prefix)) {
            throw new Error(localized('Enter a relative folder path.', '상대 폴더 경로를 입력하세요.'));
          }
          const base = prefix ? prefix + '/' : '';
          // Keep local paths only. Fetch the selected prefix at a pinned version in bounded pages.
          const remaining = new Map(
            files.map((file) => [base + file.webkitRelativePath.split('/').slice(1).join('/'), null]),
          );
          const rows = [];
          let after,
            seen = 0;
          do {
            if (!active()) return;
            const page = await load({
              limit: 500,
              ...(base ? { q: base, mode: 'prefix' } : {}),
              ...(after ? { after } : {}),
            });
            for (const file of page.files) {
              if (!file.path.startsWith(base)) continue;
              if (remaining.has(file.path)) remaining.set(file.path, file);
              else rows.push([localized('Remote only', '저장소에만 있음'), file.path]);
            }
            seen += page.files.length;
            status.text = localized('Checked remote paths · ', '확인한 원격 경로 · ') + seen;
            after = page.files.length === 500 ? page.files.at(-1).path : null;
          } while (after);
          let equal = 0;
          for (const [index, file] of files.entries()) {
            if (!active()) return;
            const path = base + file.webkitRelativePath.split('/').slice(1).join('/');
            if (!validPath(path))
              throw new Error(
                localized('Unsupported file path', '지원하지 않는 파일 경로') + ' · ' + path,
              );
            const remote = remaining.get(path);
            remaining.delete(path);
            status.text = index + 1 + ' / ' + files.length + ' · ' + path;
            if (!remote) rows.push([localized('Local only', '로컬에만 있음'), path]);
            else if (
              file.size !== remote.size ||
              (await uploadDigest(file, () => {
                if (!active()) throw new DOMException('Cancelled', 'AbortError');
              })) !== remote.sha256
            )
              rows.push([localized('Changed', '내용 다름'), path]);
            else equal++;
          }

          status.text =
            localized('Matched', '일치') +
            ' ' +
            equal +
            ' · ' +
            localized('Differences', '차이') +
            ' ' +
            rows.length;
          if (rows.length) {
            const list = div('panel');
            const pager = filePager(render);
            function render() {
              list.set(
                ...pager.page(rows, '').map(([label, path]) => div('change', badge(label), mono(path))),
              );
            }
            render();
            output.set(pager.view, list);
          }
        } catch (err) {
          if (active()) status.text = err.message;
        } finally {
          pick.props.disabled = scope.props.disabled = false;
        }
      };
      modal(
        'upload-render',
        title,
        div(
          'stack',
          mono(repo + ' · v' + version),
          small(description),
          field(localized('Repository folder', '저장소 폴더'), scope),
          input,
          pick,
          status,
          output,
        ),
      );
    },
    '',
    'compare',
  );
}

export {
  uploadChunkSize,
  uploadDigest,
  uploadLimits,
  stageFile,
  foldDatesButton,
  foldDates,
  compareFolderButton,
};
