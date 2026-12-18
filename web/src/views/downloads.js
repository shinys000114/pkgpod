// SPDX-License-Identifier: AGPL-3.0-only
import {
  btn,
  div,
  mono,
  small,
  modal,
  badge,
  field,
  endpoint,
  api,
  bytes,
  download,
  copy,
  explain,
  busy,
} from './app';
import { tr, localized } from './language';
import { el } from './fields';
import { who, alertBox } from './identity';
import { uploadDigest } from './upload';

// Scope the cache to this view's repository, version and reader. Retain
// only listings. A changed digest or path (format) needs fresh inspection.
function inspectedPackages(repo, version) {
  const lists = new Map();
  const lookup = btn(tr('Find included paths'), openLookup);
  lookup.props.hidden = true;
  const key = (file) => file.sha256 + ':' + file.path;
  function remember(result) {
    const id = key(result.file);
    lists.delete(id);
    lists.set(id, result);
    if (lists.size > 8) lists.delete(lists.keys().next().value);
    lookup.text = tr('Find included paths · ') + lists.size + localized('', '개');
    lookup.props.hidden = false;
  }
  function openLookup() {
    const term = el('input', { type: 'search', placeholder: tr('e.g. bin/tool') });
    const matches = div('stack');
    function find() {
      const query = term.value.trim().toLowerCase();
      matches.set();
      if (!query) return;
      for (const result of lists.values()) {
        const paths = result.members.filter((member) => member.path.toLowerCase().includes(query));
        if (!paths.length) continue;
        const button = btn(
          result.file.path,
          () => previewFile(repo, result.file, version, index, query),
          'text mono',
        );
        matches.add(
          div(
            'box stack',
            button,
            mono(paths[0].path),
            small(
              tr(' Matches ') +
                paths.length +
                localized('', '개') +
                (result.truncated ? tr(' · Partial results') : ''),
            ),
          ),
        );
      }
      if (!matches.childElementCount) matches.add(small(tr('No matches in inspected paths.')));
    }
    term.props.onInput = find;
    modal(
      'downloads-find',
      tr('Find included paths'),
      div(
        'stack',
        who(repo),
        badge('v' + version),
        small(tr('Search inspected paths in up to eight packages recently opened here.')),
        field(tr('Search included paths'), term),
        matches,
      ),
    );
    term.focus();
  }
  const index = { lookup, remember, read: (file) => lists.get(key(file)) };
  return index;
}

function previewFile(repo, file, version, index, query = '') {
  const path = endpoint(repo) + '/file-preview';
  const fetchPreview = (version, member = '') => api(path, { version, path: file.path, member });
  const panel = div('stack', small(tr('Preparing preview.')));
  modal(
    'downloads-previewFile',
    tr('Preview file'),
    div(
      'stack',
      div(
        'row wrap spread',
        who(file.path),
        div('row', badge('v' + version), small(bytes(file.size)), download(repo, file.path, version)),
      ),
      panel,
    ),
  );
  function display(result) {
    if (result.kind === 'png') {
      return el('img', {
        class: 'preview-image',
        alt: tr('PNG preview'),
        src: 'data:image/png;base64,' + result.content,
      });
    }
    if (result.kind === 'text') {
      const lines = result.content.split('\n');
      return div(
        'stack',
        div(
          'row wrap spread',
          small(
            result.truncated
              ? tr('Showing the first 64 KiB at most')
              : tr('Source · ') + lines.length + tr(' lines'),
          ),
          copy(tr('Copy source'), result.content),
        ),
        el(
          'pre',
          { class: 'preview-text', tabindex: 0 },
          lines.map((text, index) =>
            el('span', {}, el('span', { 'aria-hidden': true }, String(index + 1)), text + '\n'),
          ),
        ),
      );
    }
    const reasons = {
      too_large: tr('Previews support files up to 16 MiB.'),
      not_cached: tr('Content unavailable locally. Download the original to fetch it from upstream.'),
      unsupported: tr('Preview unavailable for this format.'),
    };
    return div('box', reasons[result.kind] || tr('Cannot display content.'));
  }
  function archive(result) {
    index.remember(result);
    const search = el('input', {
      type: 'search',
      'aria-label': tr('Search inside package'),
      placeholder: tr('Search inside package'),
    });
    search.value = query;
    const list = div('stack');
    const summary = small('');
    const error = alertBox();
    const earlier = el('input', {
      type: 'number',
      min: 1,
      value: Math.max(1, version - 1),
      required: true,
    });
    const compare = el('button', {}, tr('Compare lists'));
    const form = el(
      'form',
      { class: 'row wrap end' },
      field(localized('Compare version', '비교할 버전'), earlier),
      compare,
    );
    const contents = div(
      'stack',
      small(
        result.kind === 'rpm'
          ? tr('RPM header paths and sizes only. Individual file contents are unavailable.')
          : tr(' Regular files only. Nested archives remain compressed.'),
      ),
      small(tr('Find paths in packages opened here from the Files tab.')),
      result.truncated && badge(tr('Show inspected items only'), 'subtle'),
      search,
      form,
      error,
      summary,
      list,
    );
    const original = result.members.map((file) => ({ file }));
    let rows = original;
    let revision = 0;
    function reset() {
      revision++;
      rows = original;
      error.set();
      render();
    }
    form.props.onInput = reset;
    form.props.onSubmit = async (event) => {
      event.preventDefault();
      reset();
      const seq = revision;
      compare.props.disabled = true;
      try {
        const prior = await fetchPreview(earlier.valueAsNumber);
        if (seq !== revision) return;
        if (!['archive', 'rpm'].includes(prior.kind))
          throw new Error(tr('Cannot list files in the selected version.'));
        const before = new Map(prior.members.map((item) => [item.path, item]));
        rows = result.members.map((file) => {
          const old = before.get(file.path);
          before.delete(file.path);
          const state = !old
            ? prior.truncated
              ? tr('Unverified')
              : tr('Added')
            : old.size !== file.size
              ? tr('Changed')
              : !old.sha256 || !file.sha256
                ? tr('Unverified')
                : old.sha256 === file.sha256
                  ? tr('Unchanged')
                  : tr('Changed');
          return { file, state };
        });
        for (const file of before.values())
          rows.push({ file, state: result.truncated ? tr('Unverified') : tr('Delete'), absent: true });
        render();
      } catch (err) {
        if (seq === revision) error.text = explain(err);
      } finally {
        compare.props.disabled = false;
      }
    };
    async function openMember(item) {
      const view = div('stack', small(tr('Loading…')));
      const back = btn(tr('Back to list'), () => {
        panel.set(contents);
        search.focus();
      });
      panel.set(back, who(item.path), view);
      back.focus();
      try {
        view.set(display(await fetchPreview(version, item.path)));
      } catch (err) {
        view.set(div('error', explain(err)));
      }
    }
    function render() {
      const term = search.value.toLowerCase();
      const matches = rows.filter(({ file }) => file.path.toLowerCase().includes(term));
      summary.text =
        (rows !== original ? 'v' + earlier.value + ' → v' + version + ' · ' : '') +
        tr('Internal path ') +
        matches.length +
        localized('', '개');
      list.set();
      const folders = new Map();
      let offset = 0;
      const more = btn(tr('More paths'), next);
      function next() {
        more.remove();
        for (const { file, state, absent } of matches.slice(offset, offset + 50)) {
          const parts = file.path.split('/');
          let parent = list;
          let prefix = '';
          for (let depth = 0; depth < 8 && parts.length > 1; depth++) {
            const name = parts.shift();
            if (!name) continue;
            prefix += name + '/';
            if (!folders.has(prefix)) {
              const children = div('stack');
              const dir = el(
                'details',
                { class: 'preview-directory', open: Boolean(term) || rows !== original },
                el('summary', {}, name + '/'),
                children,
              );
              folders.set(prefix, children);
              parent.add(dir);
            }
            parent = folders.get(prefix);
          }
          const title = parts.join('/');
          const item =
            result.kind === 'rpm' || absent
              ? mono(title)
              : btn(title, () => openMember(file), 'text mono');
          item.props['aria-label'] = file.path;
          parent.add(
            div(
              'row wrap spread',
              item,
              div('row', state && badge(state, 'subtle'), small(bytes(file.size))),
            ),
          );
        }
        offset += 50;
        if (offset < matches.length) list.add(more);
      }
      next();
    }
    search.props.onInput = render;
    render();
    panel.set(contents);
  }
  const cached = index.read(file);
  if (cached) return archive(cached);
  fetchPreview(version)
    .then((result) => {
      if (['archive', 'rpm'].includes(result.kind)) archive(result);
      else panel.set(display(result));
    })
    .catch((err) => panel.set(div('error', tr('Preview failed · ') + explain(err))));
}

function saveSelection(blob, name) {
  const url = URL.createObjectURL(blob);
  const anchor = el('a', { href: url, download: name });
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

async function downloadSelection(repo, version, paths) {
  const pick = { version, paths };
  const content = div('stack', small(tr('Checking version and paths.')));
  modal('downloads-downloadSelection', tr('Download selection'), content);
  try {
    const list = await api(endpoint(repo) + '/download-list', pick);
    if (!content.active) return;
    const name = repo + '-v' + version;
    const manifest = btn(tr('Save pinned list'), () =>
      saveSelection(
        new Blob([JSON.stringify(list, null, 2)], { type: 'application/json' }),
        name + '.json',
      ),
    );
    const state = el('div', { role: 'status', class: 'stack' });
    const archive = btn(
      tr('Download TAR'),
      async () => {
        busy(true);
        state.set(small(tr('Verifying and packing files.')));
        try {
          const res = await fetch('/api/v1' + endpoint(repo) + '/download-tar', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(pick),
          });
          if (!res.ok) {
            const problem = await res.json().catch(() => null);
            throw new Error(
              (problem?.code === 'not_cached'
                ? tr('Download missing originals first. ')
                : tr('Could not prepare archive. ')) + (problem?.message || res.status),
            );
          }
          const blob = await res.blob();
          const hash = await uploadDigest(blob, () => {});
          if (hash !== res.headers.get('X-Checksum-SHA256'))
            throw new Error(tr('Downloaded archive SHA-256 mismatch.'));
          saveSelection(blob, name + '.tar');
          state.set(small(tr('TAR SHA-256 verified')), mono(hash), copy(tr('Copy TAR digest'), hash));
        } catch (err) {
          state.set(div('error', explain(err)));
        } finally {
          busy(false);
        }
      },
      'primary',
      'download',
    );
    archive.props.disabled = !list.archive_available;
    const rows = div('stack');
    const more = btn(tr('More pinned URLs'), next);
    let offset = 0;
    function next() {
      for (const { file, url } of list.items.slice(offset, offset + 25)) {
        rows.add(
          div(
            'box stack',
            div('row spread wrap', who(file.path), small(bytes(file.size))),
            mono(file.sha256),
            div(
              'row end',
              copy(file.path + tr(' Copy URL'), new URL(url, location).href),
              download(repo, file.path, version),
            ),
          ),
        );
      }
      offset += 25;
      more.props.hidden = offset >= list.items.length;
    }
    next();
    content.set(
      div(
        'row wrap',
        who(repo),
        badge('v' + version),
        small(list.items.length + tr(' · ') + bytes(list.size)),
      ),
      div('row wrap', manifest, archive),
      state,
      small(tr('The pinned list contains paths, sizes, SHA-256 and individual download URLs.')),
      small(
        tr('TAR limit for local files ') +
          list.archive_limit_files +
          tr(' files, total ') +
          bytes(list.archive_limit_bytes) +
          tr('. Generated on demand without expiry or resume support.'),
      ),
      !list.archive_available &&
        div('box', tr('File count, size or path conflicts prevent bundling. Use individual URLs.')),
      rows,
      more,
    );
  } catch (err) {
    content.set(div('error', explain(err)));
  }
}

export { inspectedPackages, previewFile, downloadSelection };
