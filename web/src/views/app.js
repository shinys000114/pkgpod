// SPDX-License-Identifier: AGPL-3.0-only
import { el, toast, chromeState, overlay, screenView } from './fields';
import { uiLocale, tr, localized, uiLanguage } from './language';
import { podNavigation } from './navigation';
import {
  login,
  accountUrl,
  accountPages,
  select,
  option,
  who,
  grantNotice,
  grantSummary,
  accessView,
  selectDestination,
  showSession,
  accountView,
} from './identity';
import { nextTick } from 'vue';
import { authorize, leave, onLeave, viewState, invalidateReads, readOnce, forget } from './lifetime';
import PublishedFiles from '../PublishedFiles.vue';
import {
  setupChecklist,
  publicStatus,
  uploadDestination,
  packageView,
  overview,
  startHint,
  preferences,
} from './workflows';
import { rulesSummary, settingsView } from './standards';
import { sourceModes, forkRepo, syncView } from './sources';
import { formats, aptSuites, distributionView } from './distribution';
import { previewFile, inspectedPackages, downloadSelection } from './downloads';
import {
  provenancePanel,
  mayShare,
  shareFile,
  githubBuildInfo,
  requestsView,
  sharesView,
  githubView,
} from './releases';
import {
  uploadLimits,
  uploadChunkSize,
  stageFile,
  compareFolderButton,
  foldDates,
  foldDatesButton,
} from './upload';
import { savedBranch, referencesView } from './refs';
import { publicationPaths } from './publicationPaths';
import { ociComponent, ociRoute, ociView } from './oci';
import { mergeView } from './merge';
import { passkeysAvailable } from './passkeys';
import { groupView } from './groups';

const $ = (selector) => document.querySelector(selector);
import { current as instance } from '../brand';
export { instance };
const distributionLocation = new URL(
  $('meta[name="pkgpod-distribution"]')?.content || location.origin,
  location.origin,
);
let main, dialog;
import { paths, symbols } from './icons';
import NewRepository from '../NewRepository.vue';
function formatIcon(id) {
  return icon('box', id);
}
function icon(name, format) {
  return el(
    'svg',
    {
      class: format ? 'format-icon' : undefined,
      width: 17,
      height: 17,
      viewBox: '0 0 24 24',
      fill: 'none',
      stroke: 'currentColor',
      'stroke-width': 1.7,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round',
      'aria-hidden': true,
    },
    el('path', { d: format ? symbols[format] || paths.box : paths[name] }),
  );
}
const div = (cls, ...c) => el('div', { class: cls }, ...c);
const small = (text) => el('small', {}, text);
const mono = (text) => el('code', {}, text);
const badge = (text, cls = '') => el('span', { class: 'badge ' + cls }, text);
const btn = (text, click, cls = '', glyph) =>
  el('button', { type: 'button', class: cls, click }, glyph && icon(glyph), text);
const tool = (text, glyph, click) =>
  el('button', { type: 'button', class: 'icon', title: text, 'aria-label': text, click }, icon(glyph));
const link = (text, href, cls = 'text') => el('a', { class: cls, href }, text);
const title = (text, action, hint) =>
  div('heading title', div('', el('h1', {}, text), hint && div('muted', hint)), action);
const empty = (glyph, name, hint, action) =>
  div('panel empty', icon(glyph), el('h3', {}, name), small(hint), action);
const route = (repo, rest = '') => '#/' + repo + rest;
const endpoint = (repo) => '/repos/' + repo;
const query = (params) => '?' + new URLSearchParams(params);
const bytes = (n) => n.toLocaleString(uiLocale) + ' B';
const when = (seconds) =>
  new Date(seconds * 1000).toLocaleString(uiLocale, {
    timeZone: podNavigation.zone(),
    timeZoneName: 'short',
  });
const table = (name, columns, body) =>
  div(
    'panel',
    el(
      'table',
      { class: 'table', 'aria-label': name },
      el(
        'thead',
        {},
        el(
          'tr',
          {},
          columns.map(([col, width, cls]) => el('th', { scope: 'col', width, class: cls }, col)),
        ),
      ),
      body,
    ),
  );
const td = (content, cls = '') => el('td', { class: cls }, content);
const field = (label, input) =>
  el('label', { class: 'field' }, el('span', { class: 'label' }, label), input);

async function api(path, body, method = 'POST', signal) {
  const options =
    body instanceof Blob
      ? { method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' }, body }
      : body === null
        ? { method: 'POST' }
        : body
          ? { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
          : method === 'DELETE'
            ? { method }
            : {};
  const res = await fetch('/api/v1' + path, { cache: 'no-store', signal, ...options });
  const result = await res.json().catch(() => null);
  if (res.status === 401 || res.status === 403) forget();
  if (res.ok && options.method && path !== '/published-directory') invalidateReads();
  if (!res.ok || !result) throw requestError(path, res.status, result);
  return result;
}
export function snapshotRead(repo, version, params, signal) {
  const path = endpoint(repo) + '/files' + query({ version, ...params });
  return readOnce('snapshot', path, (abort) => api(path, undefined, undefined, abort), signal);
}
export function sharedRead(path, signal) {
  return readOnce('management', path, (abort) => api(path, undefined, undefined, abort), signal);
}
function requestError(path, status, result) {
  if (
    status === 401 &&
    path !== '/auth/login' &&
    path !== '/auth/me' &&
    !path.startsWith('/passkeys/')
  ) {
    if (dialog.open) dialog.close();
    login();
  }
  const msg =
    status === 413
      ? result?.code
        ? tr('Request exceeds the server limit.')
        : tr('Check the request size limit on the server and reverse proxy.')
      : status === 408
        ? tr('Transfer timed out. Check the connection and retry.')
        : result?.code === 'upload_interrupted'
          ? tr('Transfer interrupted. Check the connection and retry.')
          : result?.code === 'invalid_check_evidence'
            ? tr('Cannot parse the saved check result.')
            : result?.code === 'check_read_failed'
              ? tr('Cannot read the check result. Check the server log.')
              : status === 507
                ? tr('Insufficient server storage.')
                : result?.code === 'approval_required'
                  ? tr('Save the plan and ask a different user to approve it.')
                  : status === 403
                    ? tr('You do not have permission to perform this action.')
                    : status === 410
                      ? tr('Plan expired. Review it again.')
                      : status === 409
                        ? tr('State changed. Refresh and check again.')
                        : status === 404
                          ? tr('Item not found.')
                          : tr('Could not process the request.');
  const request = result?.request_id;
  const detail = result?.message && result.message !== msg ? ' ' + result.message : '';
  return Object.assign(
    new Error(
      msg + detail + (request ? ' · ' + localized('Request ID', '요청 ID') + ' ' + request : ''),
    ),
    { status, code: result?.code },
  );
}
const explain = (err) =>
  err instanceof TypeError ? tr('Check the server connection and retry.') : err.message;
let toastTimer;
function notice(...content) {
  clearTimeout(toastTimer);
  toast.set(...content);
  window.dispatchEvent(new CustomEvent('pkgpod:notice', { detail: toast.text }));
  toastTimer = setTimeout(() => toast.set(), 8000);
}
function copy(label, value) {
  const button = tool(label, 'copy', async () => {
    try {
      await navigator.clipboard.writeText(value);
      button.set('✓');
      setTimeout(() => button.set(icon('copy')), 1800);
    } catch {
      const input = el('input', { readonly: true, value, 'aria-label': label });
      button.after(input);
      input.focus();
      input.select();
      input.props.onBlur = () => input.remove();
    }
  });
  return button;
}
let dialogOrigin;
function modal(site, name, ...content) {
  if (!dialog.open) dialogOrigin = document.activeElement;
  const close = tool(tr('Close'), 'close', () => dialog.close());
  chromeState.site = site;
  overlay.set(div('title', el('h2', { id: 'dialog-title' }, name), close), ...content);
  nextTick(() => {
    if (!dialog.open) dialog.showModal();
    else (dialog.querySelector('[autofocus]') || close.element).focus({ preventScroll: true });
    dialog.scrollTop = 0;
  });
}
function bindDialog() {
  // Native dialogs isolate background content. Keep Tab within the current dialog even at its edges.
  dialog.onkeydown = (event) => {
    if (event.key !== 'Tab') return;
    const nodes = [
      ...dialog.querySelectorAll(
        'a[href],input:enabled,button:enabled,select:enabled,textarea:enabled,summary,[tabindex]',
      ),
    ].filter((n) => n.tabIndex >= 0 && n.getClientRects().length);
    if (!nodes.length) return event.preventDefault();
    const edge = event.shiftKey ? nodes[0] : nodes.at(-1);
    if (edge === document.activeElement || !nodes.includes(document.activeElement)) {
      event.preventDefault();
      (event.shiftKey ? nodes.at(-1) : nodes[0]).focus();
    }
  };
  dialog.addEventListener('close', () => {
    if (!dialog.open) {
      overlay.set();
      if (dialogOrigin?.isConnected && document.activeElement === document.body) dialogOrigin.focus();
      dialogOrigin = null;
    }
  });
  dialog.oncancel = (event) => {
    if (dialog.hasAttribute('aria-busy')) event.preventDefault();
  };
}
// Issuance results refresh their list on close, replacing the original
// button. Restore its counterpart only while the same view still owns focus.
function refreshAfterDialog() {
  const id = dialogOrigin?.id;
  const route = location.hash;
  dialog.addEventListener(
    'close',
    async () => {
      if (dialog.open || location.hash !== route) return;
      const expected = generation + 1;
      await navigate();
      if (id && generation === expected && document.activeElement === document.body && !dialog.open)
        document.getElementById(id)?.focus();
    },
    { once: true },
  );
}
function busy(flag) {
  if (flag) {
    dialog.setAttribute('aria-busy', 'true');
    dialog.querySelectorAll(':enabled').forEach((n) => {
      n.disabled = true;
      n.dataset.busy = 'true';
    });
  } else {
    dialog.removeAttribute('aria-busy');
    dialog.querySelectorAll('[data-busy]').forEach((n) => {
      n.disabled = false;
      delete n.dataset.busy;
    });
  }
}
function actions(...buttons) {
  return div(
    'dialog-actions',
    btn(tr('Cancel'), () => dialog.close()),
    ...buttons,
  );
}
function createRepo() {
  const form = el(NewRepository, {});
  form.viewProps = {
    close: () => dialog.close(),
    create: async ({ mode, format, name }) => {
      if (mode !== 'hosted') {
        dialog.close();
        location.hash =
          accountUrl(mode === 'group' ? 'groups' : 'sources') + '/new/' + [mode, format, name].join('/');
        return;
      }
      busy(true);
      try {
        const repo = await api('/repository-profiles', {
          name,
          format,
          browse: false,
          expected_revision: null,
        });
        dialog.close();
        location.hash = route(repo.name);
        notice(repo.name + tr(' Repository created.'));
      } catch (err) {
        throw Error(
          err.status === 409
            ? tr('Name taken. Try another name, such as ') + name.slice(0, 61) + '-v2'
            : explain(err),
          { cause: err },
        );
      } finally {
        busy(false);
      }
    },
  };
  modal('app-createRepo', tr('Create repository'), form);
}
function search(label, render) {
  const input = el('input', { type: 'search', id: 'filter', 'aria-label': label, placeholder: label });
  input.props.onInput = () => render(input.value.toLowerCase());
  return el('label', { class: 'search' }, icon('search'), input, el('kbd', {}, '/'));
}
function noMatches() {
  return empty(
    'search',
    tr('No results'),
    tr('Try a different search.'),
    btn(tr('Clear search'), () => {
      const input = $('#filter');
      input.value = '';
      input.dispatchEvent(new Event('input'));
      input.focus();
    }),
  );
}
function home(repos, session, sources) {
  const add = session.admin && btn(tr('Create repository'), createRepo, 'primary', 'plus');
  const heading = title(
    tr('All repositories'),
    div('row', link(tr('Search all'), accountUrl('search'), 'btn'), add),
  );
  heading.find('h1').add(' ', el('span', { class: 'counter' }, repos.length));
  if (!repos.length && !session.admin) {
    screenView.set(
      heading,
      empty(
        'box',
        tr('No accessible repositories'),
        tr('Ask your administrator for a repository role.'),
      ),
    );
    return;
  }
  if (!repos.length) {
    screenView.set(
      title(tr('All repositories')),
      !podNavigation.dismissed() ? setupChecklist(session, repos) : div(''),
      empty(
        'box',
        tr('Create your first repository'),
        localized(
          'Upload your own packages, mirror an upstream or combine repositories into a group.',
          '직접 패키지를 올리거나 외부 저장소를 동기화하고 여러 저장소를 그룹으로 묶으세요.',
        ),
        div('row wrap', add, link(accountPages.guide, accountUrl('guide'), 'btn')),
      ),
    );
    return;
  }
  const result = div('');
  const body = el('tbody', {});
  const listing = table(
    tr('All repositories'),
    [[tr('Repository name')], [tr('Type'), '20%', 'medium'], [tr('Version'), '19%'], ['', '145']],
    body,
  );
  const cardsView = div('cards');
  const rows = btn(tr('Table'), () => change('rows'), '', 'rows');
  const cards = btn(tr('Cards'), () => change('cards'), '', 'grid');
  const filter = search(tr('Search repositories'), render);
  const redraw = () => render(filter.find('input').value.toLowerCase());
  const preferences = podNavigation.tools(filter, redraw);
  screenView.set(
    heading,
    div('row spread toolbar', filter, div('row wrap', preferences, div('row toggle', rows, cards))),
    result,
  );
  change(podNavigation.layout());
  function change(layout) {
    if (layout !== podNavigation.layout()) podNavigation.setLayout(layout);
    rows.props['aria-pressed'] = layout !== 'cards';
    cards.props['aria-pressed'] = layout === 'cards';
    render(filter.find('input').value.toLowerCase());
  }
  function render(value) {
    const filtered = podNavigation.filterBy(repos, value);
    if (!filtered.length && !value) {
      const order = preferences.find('select');
      return result.set(
        empty(
          'box',
          tr('No favorites'),
          tr('Select the star next to a repository to add it.'),
          btn(tr('Show all'), () => {
            order.value = 'name';
            order.props.onChange();
          }),
        ),
      );
    }
    if (!filtered.length) return result.set(noMatches());
    const grid = podNavigation.layout() === 'cards';
    const entries = [];
    for (const { name, head, group, profile } of filtered) {
      const source = sources.get(name);
      const kind = group
        ? 'Group'
        : source
          ? sourceModes[source.mode]
          : profile?.mode === 'fork'
            ? tr('Fork')
            : session.admin
              ? 'Hosted'
              : tr('Repository');
      const url = route(name);
      const label = el(
        'a',
        { class: 'row', href: url, 'data-entry': '' },
        profile &&
          div(
            'type',
            formatIcon(profile.published || profile.format),
            formats[profile.published || profile.format],
          ),
        div(
          'flex',
          div('name', name),
          profile &&
            small(
              profile.published && profile.published !== profile.format
                ? localized('Default: ', '기본 형식 ') +
                    formats[profile.format] +
                    ' · ' +
                    publicStatus(profile)
                : publicStatus(profile),
            ),
        ),
      );
      const version = mono('v' + head);
      const controls = div(
        'row end',
        podNavigation.star(name, redraw),
        copy(name + tr(' Copy console URL'), new URL(url, location).href),
        link(tr('Open'), url, 'btn'),
      );
      const row = grid
        ? div('card', label, div('row spread', badge(kind, 'subtle'), version), controls)
        : el('tr', {}, td(label), td(kind, 'medium'), td(version), td(controls));
      entries.push(retain(row, 'home:' + name));
    }
    (grid ? cardsView : body).set(...entries);
    const layout = grid ? cardsView : listing;
    if (result.items[0] !== layout) result.set(layout);
  }
}

const snapshotUrl = (repo, version) => route(repo, '/files/' + version);
const jobUrl = (repo, id) => route(repo, '/jobs/' + id);
const diffUrl = (repo, from, to) => route(repo, '/diff/' + from + '/' + to);
const downloadUrl = (repo, path, version) =>
  '/api/v1' + endpoint(repo) + '/download' + query({ path, version });
function download(repo, path, version) {
  const label = path + ' v' + version + tr(' Download');
  return el(
    'a',
    {
      class: 'btn icon',
      href: downloadUrl(repo, path, version),
      download: path.split('/').at(-1),
      title: label,
      'aria-label': label,
    },
    icon('download'),
  );
}
function fileInfo(repo, file, version, access, inspected) {
  const { path, sha256, size } = file;
  const history = div('history');
  const more = btn(tr('More changes'), load);
  const url = downloadUrl(repo, path, version);
  modal(
    'app-fileInfo',
    tr('File details'),
    div(
      'stack file-detail',
      div('', mono(path), small('v' + version + ' · ' + bytes(size))),
      div(
        'box',
        small('SHA-256'),
        div('row', div('flex', mono(sha256)), copy(tr('Copy SHA-256'), sha256)),
      ),
      div(
        'row spread',
        small('v' + version + tr(' Pinned URL')),
        div(
          'row',
          copy(tr('Copy pinned download URL'), new URL(url, location).href),
          download(repo, path, version),
        ),
      ),
      btn(tr('Preview file'), () => previewFile(repo, file, version, inspected)),
      podNavigation.canInspect() && provenancePanel(repo, file, version),
      mayShare(access) && btn(tr('Create share link'), () => shareFile(repo, version, file)),
      div('', el('h3', {}, tr('File history')), history),
      more,
    ),
  );
  let before;
  async function load() {
    more.props.disabled = true;
    try {
      const params = before == null ? { path } : { path, before };
      const revisions = await api(endpoint(repo) + '/history' + query(params));
      for (const { version, entry } of revisions) {
        before = version;
        history.add(
          div(
            'row spread',
            link('v' + version, snapshotUrl(repo, version)),
            entry
              ? div(
                  'row',
                  small(bytes(entry.size)),
                  mono(entry.sha256.slice(0, 10)),
                  download(repo, path, version),
                )
              : badge(tr('Delete'), 'delete'),
          ),
        );
      }
      if (revisions.length < 50) more.remove();
    } catch (err) {
      more.text = explain(err) + tr(' Retry');
    } finally {
      more.props.disabled = false;
    }
  }
  load();
}

function saved(repo, version) {
  dialog.close();
  const href = route(repo);
  if (location.hash === href) navigate();
  else location.hash = href;
  notice(
    'v' + version.version + tr(' Published'),
    link(tr('Job result'), jobUrl(repo, version.request_id), ''),
  );
}
function validPath(path) {
  const encoder = new TextEncoder();
  return (
    encoder.encode(path).length <= 4096 &&
    !/[\p{Cc}\\]/u.test(path) &&
    path
      .split('/')
      .every((seg) => seg && seg !== '.' && seg !== '..' && encoder.encode(seg).length <= 255)
  );
}
function publish(repo, snapshot, rules, deletions = [], branch = null, format = null, apt = null) {
  const staged = [];
  const pending = div('');
  const existing = publicationPaths(snapshot, (params, signal) =>
    api(
      endpoint(repo) + '/files' + query({ version: snapshot.version, ...params }),
      undefined,
      undefined,
      signal,
    ),
  );
  const removed = new Set(deletions);
  const input = el('input', {
    type: 'file',
    hidden: true,
    multiple: true,
    'aria-label': tr('Select files'),
  });
  const folder = el('input', {
    type: 'file',
    hidden: true,
    multiple: true,
    webkitdirectory: true,
    'aria-label': tr('Choose folder'),
  });
  folder.props.onChange = () => {
    add(folder.element.files);
    folder.value = '';
  };
  const drop = div(
    'drop',
    input,
    folder,
    div(
      'row wrap',
      btn(tr('Select files'), () => input.click(), '', 'plus'),
      'webkitdirectory' in HTMLInputElement.prototype &&
        btn(tr('Choose folder'), () => folder.click(), '', 'plus'),
    ),
    small(tr('Drop files here.')),
  );
  const limits = div('stack', small(tr('Checking transfer limits.')));
  let policy;
  async function loadLimits() {
    try {
      policy = await api(endpoint(repo) + '/upload-limits');
      limits.set(...uploadLimits(policy));
    } catch (err) {
      limits.set(div('error', explain(err)), btn(tr('Recheck limits'), loadLimits));
    }
  }
  const loading = loadLimits();
  const summary = small('');
  const totalSize = () => staged.reduce((total, item) => total + item.file.size, 0);
  function countFiles() {
    summary.text = staged.length ? tr('Selected ') + staged.length + tr(' · ') + bytes(totalSize()) : '';
  }
  const status = el('div', { role: 'status', class: 'muted' });
  const error = el('div', { id: 'upload-error', role: 'alert', class: 'error' });
  const submit = btn(tr('Publish new version'), save, 'primary', 'upload');
  const base = snapshot.version;
  const progress = el('progress', { 'aria-label': tr('File transfer progress'), class: 'flex' });
  const pause = btn(tr(' Pause'), () => {
    paused = true;
    pause.props.disabled = true;
    status.text = tr('Transfer will pause after this step.');
  });
  pause.props.disabled = true;
  const meter = div('row', progress, pause);
  const hint = small(
    tr('Files of 8 MiB or more upload in chunks. To resume, select the same file in this repository.'),
  );
  hint.props.hidden = meter.props.hidden = true;
  let requestId;
  let paused = false;
  const invalidate = () => {
    requestId = null;
    for (const { target } of staged) {
      target.props['aria-invalid'] = null;
      target.props['aria-describedby'] = null;
    }
    error.text = status.text = '';
    meter.props.hidden = true;
    hint.props.hidden = !staged.some((item) => item.file.size >= uploadChunkSize);
    submit.set(icon('upload'), tr('Publish new version'));
  };
  let timer, check;
  function stopCheck() {
    clearTimeout(timer);
    check?.abort();
  }
  dialog.addEventListener('close', stopCheck, { once: true });
  function checkTargets(delay = 0) {
    stopCheck();
    for (const row of staged) row.update();
    submit.props.disabled = !staged.length && !deletions.length;
    if (!snapshot.partial || staged.length + removed.size > (policy?.changes ?? 1000)) return;
    const paths = staged
      .map((item) => item.target.value)
      .filter((path) => validPath(path) && existing.has(path) === undefined);
    if (!paths.length) return;
    submit.props.disabled = true;
    const controller = new AbortController();
    check = controller;
    timer = setTimeout(async () => {
      try {
        await existing.check(paths, controller.signal);
        if (controller.signal.aborted) return;
        for (const row of staged) row.update();
        submit.props.disabled = false;
      } catch (err) {
        if (controller.signal.aborted) return;
        controller.abort();
        error.set(
          explain(err),
          btn(tr('Retry'), () => {
            error.set();
            checkTargets();
          }),
        );
      }
    }, delay);
  }
  const suite =
    apt &&
    select(
      localized('Target suite', '게시할 배포판'),
      aptSuites(apt).map((s) => [s, s]),
    );
  const component = apt && select(localized('Target component', '게시할 구성 요소'), []);
  const prefix = () =>
    apt
      ? 'pool/' + component.value + '/' + (apt.additional_suites?.length ? suite.value + '/' : '')
      : 'pool/main/';
  const suggested = (file) => uploadDestination(file, format, prefix());
  const isApt = (path) => /\.(deb|dsc)$/.test(path);
  function refreshTargets() {
    invalidate();
    for (const row of staged) {
      if (!row.edited) row.target.value = suggested(row.file);
    }
    checkTargets();
  }
  if (apt) {
    suite.props.onChange = () => {
      const config = apt.apt_selections?.find((s) => s.suite === suite.value) || apt;
      component.set(...config.components.map((c) => option(c, c)));
      refreshTargets();
    };
    component.props.onChange = refreshTargets;
    suite.props.onChange();
  }
  function add(files) {
    if (dialog.hasAttribute('aria-busy')) return;
    invalidate();
    for (const file of files) {
      const target = el('input', {
        'aria-label': file.name + tr(' Destination path'),
        value: suggested(file),
        required: true,
      });
      const label = small('');
      const update = () => {
        const mismatch = apt && isApt(file.name) && !target.value.startsWith(prefix());
        target.props['aria-invalid'] = String(Boolean(mismatch));
        if (mismatch) {
          label.text = localized('Expected path under ', '권장 경로 ') + prefix();
          return;
        }
        const replace = existing.has(target.value);
        label.text =
          replace === undefined
            ? validPath(target.value)
              ? tr('Checking version and paths.')
              : ''
            : replace
              ? tr('Replace file')
              : tr('New file');
      };
      const item = { file, target, update, edited: false };
      target.props.onInput = () => {
        item.edited = true;
        invalidate();
        checkTargets(180);
      };
      const row = div(
        'pending',
        div('row spread', small(file.name + ' · ' + bytes(file.size)), label),
        div(
          'row',
          target,
          tool(file.name + tr(' Exclude'), 'close', () => {
            staged.splice(staged.indexOf(item), 1);
            row.remove();
            countFiles();
            invalidate();
            checkTargets();
          }),
        ),
      );
      pending.add(row);
      staged.push(item);
      if (file.size >= uploadChunkSize) hint.props.hidden = false;
    }
    countFiles();
    checkTargets();
  }
  input.props.onChange = () => {
    add(input.element.files);
    input.value = '';
  };
  drop.props.onDragover = (event) => {
    event.preventDefault();
    drop.props.class = 'drop over';
  };
  drop.props.onDragleave = () => (drop.props.class = 'drop');
  drop.props.onDrop = (event) => {
    event.preventDefault();
    drop.props.class = 'drop';
    add(event.dataTransfer.files);
  };
  async function save() {
    const put = [];
    const seen = new Set(removed);
    let invalid;
    let active;
    paused = false;
    busy(true);
    error.text = '';
    try {
      await loading;
      if (!policy) throw new Error(tr('Recheck the transfer limits before publishing.'));
      if (staged.length + removed.size > policy.changes) {
        throw new Error(
          tr('Change up to ') + policy.changes.toLocaleString(uiLocale) + tr(' items at a time.'),
        );
      }
      for (const { file, target } of staged) {
        if (file.size > policy.object_bytes)
          throw new Error(
            file.name + tr(' Size ') + bytes(policy.object_bytes) + tr(' exceeds the limit.'),
          );
        if (file.size > policy.file_bytes) {
          throw new Error(
            file.name + tr(' Size exceeds the repository limit (') + bytes(policy.file_bytes) + tr(').'),
          );
        }
        invalid = target;
        if (apt && isApt(file.name) && !target.value.startsWith(prefix())) {
          throw new Error(
            localized(
              'Choose a matching suite and component or use ',
              '배포판과 구성 요소를 확인하세요. 권장 경로는 ',
            ) +
              prefix() +
              file.name,
          );
        }
        if (!validPath(target.value)) {
          throw new Error(tr('Check the destination path. Try releases/') + file.name);
        }
        if (seen.has(target.value))
          throw new Error(
            tr('Duplicate destination. Choose a different path, such as releases/') + file.name,
          );
        invalid = null;
        seen.add(target.value);
      }
      const required = rules?.required_paths || [];
      if (snapshot.partial && required.length) {
        check = new AbortController();
        await existing.check(
          required.filter((path) => !seen.has(path)),
          check.signal,
        );
      }
      for (const path of required) {
        if (removed.has(path) || (!existing.has(path) && !seen.has(path))) {
          throw new Error(tr('Required file missing. ') + path);
        }
      }
      requestId ??= crypto.randomUUID();
      // Validate the entire JSON request before sending any file bytes.
      const estimate = {
        request_id: requestId,
        base,
        delete: deletions,
        put: staged.map(({ file, target }) => ({
          path: target.value,
          size: file.size,
          sha256: '0'.repeat(64),
        })),
      };
      if (
        new Blob([JSON.stringify(branch ? { branch, change: estimate } : estimate)]).size >
        policy.publish_json_bytes
      ) {
        throw new Error(
          tr('Publish request exceeds ') +
            bytes(policy.publish_json_bytes) +
            tr('. Shorten paths or split the publication.'),
        );
      }
      const total = totalSize();
      let complete = 0;
      for (const item of staged) {
        active = item;
        const size = item.file.size;
        const count = put.length + 1 + ' / ' + staged.length;
        const report = (phase, offset, finishing = false, inflight = false) => {
          // Hashing reads local bytes. Only transfer progress advances the batch.
          const uploaded = complete + (phase === tr('Computing SHA-256') ? 0 : offset);
          progress.props.max = total || 1;
          progress.value = uploaded;
          meter.props.hidden = false;
          pause.props.disabled = paused || finishing;
          if (!paused)
            status.text =
              item.file.name +
              ' (' +
              count +
              ') · ' +
              phase +
              ' ' +
              bytes(offset) +
              ' / ' +
              bytes(size) +
              tr(' · Total ') +
              bytes(uploaded) +
              ' / ' +
              bytes(total);
          if (paused && !inflight)
            throw Object.assign(new Error(tr('Transfer paused.')), { paused: true });
        };
        item.blob ??= await stageFile(repo, item, report);
        report(tr('Transfer complete'), size);
        complete += size;
        put.push({ path: item.target.value, ...item.blob });
      }
      active = null;
      meter.props.hidden = pause.props.disabled = true;
      status.text = tr('Publishing changes.');
      const change = { request_id: requestId, base, put, delete: deletions };
      if (branch)
        savedBranch(repo, branch, await api(endpoint(repo) + '/refs/publish', { branch, change }));
      else saved(repo, await api(endpoint(repo) + '/publish', change));
    } catch (err) {
      if (!meter.props.hidden) {
        pause.props.disabled = true;
        submit.set(icon('upload'), err.paused ? tr('Resume transfer') : tr('Retry transfer'));
        const retry =
          active?.file.size >= uploadChunkSize
            ? tr('Retry to resume from the saved offset.')
            : tr('Retry skips completed files.');
        status.text = err.paused ? err.message : active.file.name + ' · ' + retry;
      } else status.text = '';
      error.text = err.paused ? '' : explain(err);
      if (invalid) {
        invalid.props['aria-invalid'] = 'true';
        invalid.props['aria-describedby'] = error.props.id;
      }
    } finally {
      busy(false);
      if (dialog.open) (invalid || submit).focus();
    }
  }
  submit.props.disabled = !deletions.length;
  modal(
    'app-save',
    deletions.length ? tr('Delete selected files') : tr('Publish files'),
    div(
      'stack',
      div('row wrap', badge(tr('Base v') + base), mono(repo), branch && who(tr('Branch ') + branch)),
      apt &&
        div(
          'dist-fields',
          field(localized('Target suite', '게시할 배포판'), suite),
          field(localized('Target component', '게시할 구성 요소'), component),
        ),
      drop,
      pending,
      summary,
      hint,
      status,
      meter,
      error,
      limits,
      rules && (rules.immutable || rules.max_file_bytes || rules.required_paths.length)
        ? rulesSummary(rules)
        : null,
      deletions.length
        ? div(
            'box',
            el('h3', { class: 'danger' }, tr('Delete ') + deletions.length + localized('', '개')),
            deletions.map((path) => div('mono', path)),
            small(tr('Downloads remain available in earlier versions.')),
          )
        : null,
      actions(submit),
    ),
  );
}

async function restoreSelection(repo, base, { files, version }, access) {
  const panel = div('stack', small(tr('Loading changes.')));
  modal('app-restoreSelection', tr('Restore files or folders'), panel);
  let changes;
  try {
    changes = await api(endpoint(repo) + '/diff' + query({ from: base, to: version }));
  } catch (err) {
    panel.set(div('error', explain(err)));
    return;
  }
  const folders = new Set(['/']);
  for (const { path } of files) {
    for (let i = path.indexOf('/'); i >= 0; i = path.indexOf('/', i + 1))
      folders.add(path.slice(0, i + 1));
  }
  const path = el(
    'select',
    {},
    el(
      'optgroup',
      { label: tr('Folder') },
      [...folders].sort().map((value) => el('option', { value }, value)),
    ),
    el(
      'optgroup',
      { label: tr('File') },
      files.map((f) => el('option', { value: f.path }, f.path)),
    ),
  );
  const exact = el('input', { type: 'checkbox' });
  const match = el('label', { class: 'row' }, exact, tr('Delete newer files to match this version'));
  const preview = div('stack');
  const error = el('div', { role: 'alert', class: 'error' });
  let request;
  const submit = btn(
    tr('Publish selected restoration'),
    async () => {
      busy(true);
      try {
        saved(repo, await api(endpoint(repo) + '/restore', request));
      } catch (err) {
        error.text = explain(err);
      } finally {
        busy(false);
      }
    },
    'primary',
    'undo',
  );
  function render() {
    const scope = path.value;
    const folder = scope.endsWith('/');
    match.props.hidden = !folder || !access.maintain;
    const remove = !match.props.hidden && exact.checked;
    const selected = changes.filter(
      (c) => scope === '/' || (folder ? c.path.startsWith(scope) : c.path === scope),
    );
    const applied = selected.filter((c) => c.after || remove);
    const count = selected.length - applied.length;
    preview.set(
      small(tr('Changes ') + applied.length + tr(' · Keep newer files ') + count + localized('', '개')),
      changesPanel(applied),
    );
    request = { base, target: version, path: scope, delete: remove, request_id: crypto.randomUUID() };
    error.text = '';
    submit.props.disabled = !applied.length;
  }
  path.props.onChange = () => {
    exact.checked = false;
    render();
  };
  exact.props.onChange = render;
  panel.set(
    small(
      localized(
        `Restore selected paths from v${version} over v${base}. Use / for the entire folder.`,
        `v${version}에서 선택한 경로만 현재 v${base}에 반영합니다. /는 전체 폴더입니다.`,
      ),
    ),
    field(tr('Restore path'), path),
    match,
    preview,
    error,
    actions(submit),
  );
  render();
}

// Page an already materialized inventory for local operations.
function filePager(render) {
  const size = 100;
  let offset = 0;
  let filter = '';
  const previous = btn(tr('Previous files'), () => move(-size));
  const next = btn(tr('Next files'), () => move(size));
  const range = el('small', { role: 'status' });
  const view = div('row wrap end', previous, range, next);
  function move(by) {
    offset += by;
    render(filter);
    if (next.props.disabled) previous.focus();
    else if (previous.props.disabled) next.focus();
  }
  function page(items, value) {
    if (filter !== value) offset = 0;
    filter = value;
    const end = Math.min(offset + size, items.length);
    previous.props.disabled = offset === 0;
    next.props.disabled = end === items.length;
    view.props.hidden = items.length <= size;
    range.text = view.props.hidden ? '' : offset + 1 + '–' + end + ' / ' + items.length;
    return items.slice(offset, end);
  }
  return { view, page };
}

// The extra row determines whether there is another page. Keep only the
// current page and a stack of exclusive path cursors for backward navigation.
// History entries only retain navigation controls. The rows always come from
// the currently authorized snapshot, including after a back/forward traversal.
function snapshotPager(load, initial, render, results, options = {}) {
  const { version, key = 'snapshot', pathOnly = false, label = tr('Search paths or hashes') } = options;
  const entry = viewState();
  if (!entry[key] || entry[key].version !== version) {
    entry[key] = { version, term: '', prefix: '', cursors: [], sorting: [] };
  }
  const state = entry[key];
  const paged = initial.length > 100;
  let rows = initial;
  let timer, controller, scrollFrame;
  let disposed = false;
  const status = el('small', { role: 'status' });
  const previous = btn(tr('Previous files'), () =>
    show(state.term, state.prefix, state.cursors.slice(0, -1)),
  );
  const next = btn(tr('Next files'), () =>
    show(state.term, state.prefix, [...state.cursors, rows[99].path]),
  );
  const view = div('row wrap end', previous, status, next);
  const filter = search(label, () => show(input.value, '', [], paged ? 180 : 0));
  const input = filter.find('input');
  input.value = state.term;
  function cancel() {
    clearTimeout(timer);
    controller?.abort();
    window.cancelAnimationFrame(scrollFrame);
  }
  onLeave(() => {
    disposed = true;
    cancel();
    state.scroll = window.scrollY;
  });
  function display() {
    show(state.term, state.prefix, paged ? state.cursors : [], 0, true);
  }
  function folder(prefix) {
    input.value = '';
    show('', prefix, []);
  }
  function show(term, prefix, cursors, delay = 0, restore = false) {
    if (disposed) return;
    cancel();
    const active = document.activeElement;
    const focus = [previous, next].find((item) => item.element === active);
    const q = term.toLowerCase();
    function commit(data) {
      results.props['aria-busy'] = 'false';
      rows = data;
      Object.assign(state, { term, prefix, cursors });
      previous.props.disabled = !cursors.length;
      next.props.disabled = rows.length <= 100;
      const start = cursors.length * 100;
      status.text = rows.length ? start + 1 + '–' + (start + Math.min(100, rows.length)) : '0';
      view.props.hidden = previous.props.disabled && next.props.disabled;
      render(rows.slice(0, 100), prefix);
      if (focus && document.activeElement === document.body) {
        (focus.props.disabled ? (focus === next ? previous : next) : focus).focus();
      }
      if (restore && state.scroll) {
        scrollFrame = window.requestAnimationFrame(() => {
          if (view.active) window.scrollTo(0, state.scroll);
        });
      }
    }
    if (!prefix && !q && !cursors.length) return commit(initial);
    if (!paged) {
      return commit(
        initial.filter((file) =>
          prefix
            ? file.path.startsWith(prefix)
            : file.path.toLowerCase().includes(q) || (!pathOnly && file.sha256.includes(q)),
        ),
      );
    }
    controller = new AbortController();
    const { signal } = controller;
    next.props.disabled = previous.props.disabled = true;
    results.props['aria-busy'] = 'true';
    const fetchPage = async () => {
      if (signal.aborted) return;
      view.props.hidden = false;
      status.text = localized('Loading…', '불러오는 중…');
      try {
        const page = await load(
          {
            limit: 101,
            ...(prefix ? { q: prefix, mode: 'prefix' } : { q }),
            ...(cursors.length ? { after: cursors.at(-1) } : {}),
          },
          signal,
        );
        if (!signal.aborted) commit(page.files);
      } catch (err) {
        if (signal.aborted) return;
        results.props['aria-busy'] = 'false';
        // A retryable transport error can retain the previous page. Losing
        // access must also retire its selection, actions and local inventory.
        if (err.status === 401 || err.status === 403) {
          results.set();
          if (view.active) {
            frame = null;
            screenView.set(pageFailure(err));
          }
          return;
        }
        status.set(
          explain(err),
          ' ',
          btn(localized('Retry', '재시도'), () => show(term, prefix, cursors)),
        );
      }
    };
    if (delay) timer = setTimeout(fetchPage, delay);
    else fetchPage();
  }
  return { view, filter, display, folder, state };
}

function filesView(repo, head, rawVersion, container, access, settings, profile) {
  const rules = settings?.rules;
  const canDelete = rawVersion == null && access.maintain && !settings?.archived && !rules?.immutable;
  const pinned = rawVersion != null;
  const requested = pinned ? Number(rawVersion) : head;
  const load = (params, signal) =>
    api(
      endpoint(repo) + '/files' + query({ version: requested, ...params }),
      undefined,
      undefined,
      signal,
    );
  const read = (params, signal) => snapshotRead(repo, requested, params, signal);
  const controller = new AbortController();
  onLeave(() => controller.abort());
  return read({ limit: 101 }, controller.signal).then((snapshot) => {
    if (controller.signal.aborted) return;
    const { files, version } = snapshot;
    const paged = files.length > 100;
    let current = [];
    const inventory = { ...snapshot, partial: paged };
    // A partial page is never a safe input to a whole-directory operation.
    const withInventory = (action) => async (event) => {
      if (!paged) return action(snapshot);
      const origin = event.currentTarget;
      origin.disabled = true;
      try {
        const full = await load({});
        if (origin.isConnected && !dialog.open) {
          origin.disabled = false;
          origin.focus();
          action(full);
        }
      } catch (err) {
        notice(explain(err));
      } finally {
        origin.disabled = false;
      }
    };
    const selected = new Set();
    let selecting = canDelete;
    const pick = btn(tr('Select files'), () => {
      selecting = !selecting;
      selected.clear();
      pick.text = selecting ? tr('Clear selection') : tr('Select files');
      rows.clear();
      render(current);
    });
    const compare = compareFolderButton(repo, version, load);
    const inspected = inspectedPackages(repo, version);
    const archive = btn(
      tr('Download selection'),
      () => downloadSelection(repo, version, [...selected]),
      '',
      'download',
    );
    const add =
      access.publish &&
      btn(
        tr('Publish files'),
        async () => {
          const apt = profile?.published === 'deb';
          const view = generation;
          try {
            const config = apt && (await api(endpoint(repo) + '/install')).distribution.config;
            if (view === generation && !dialog.open)
              publish(repo, inventory, rules, [], null, apt ? 'deb' : profile?.format, config);
          } catch (err) {
            notice(explain(err));
          }
        },
        'primary',
        'upload',
      );
    const remove = btn(
      tr('Delete'),
      () => publish(repo, inventory, rules, [...selected]),
      'danger',
      'delete',
    );
    const all = el('input', {
      type: 'checkbox',
      'aria-label': paged
        ? localized('Select this page', '현재 페이지 전체 선택')
        : tr('Select all matching files'),
    });
    const body = el('tbody', {});
    const columns = [
      [all, 36],
      [tr('File path')],
      [tr('Size'), '22%', 'size'],
      ['SHA-256', 155, 'wide'],
      ['', '97', 'actions'],
    ];
    const grid = table(tr('File'), columns, body);
    const message = div('');
    const result = div('', grid, message);
    const rows = new Map();
    const totals = div('row spread totals');
    const crumb = div('row wrap directory-path');
    crumb.props.hidden = true;
    function breadcrumbs(prefix) {
      const parts = prefix.split('/').filter(Boolean);
      crumb.set(btn(localized('All paths', '전체 경로'), () => pager.folder(''), 'text'));
      parts.forEach((part, i) =>
        crumb.add(
          '/',
          btn(part, () => pager.folder(parts.slice(0, i + 1).join('/') + '/'), 'text'),
        ),
      );
      crumb.props.hidden = !prefix;
    }
    const pager = snapshotPager(
      read,
      files,
      (items, prefix) => {
        breadcrumbs(prefix);
        render(items);
      },
      result,
      { version },
    );
    const selection = div('row wrap');
    const instructions = pinned
      ? div(
          'row spread wrap callout',
          div('', tr('Pinned v') + version + tr(' · Read only')),
          div(
            'row wrap',
            link(tr('Current version'), route(repo), 'btn'),
            access.release &&
              access.publish &&
              !access.approval_required &&
              !settings?.archived &&
              version < head &&
              files.length > 0 &&
              btn(
                tr('Restore selection'),
                withInventory((full) => restoreSelection(repo, head, full, access)),
              ),
            access.release &&
              version !== head &&
              link(tr('Review rollback'), diffUrl(repo, head, version), 'btn'),
          ),
        )
      : null;
    if (!files.length) {
      const prompt = pinned ? link(tr('Current version'), route(repo), 'btn') : add;
      container.set(
        ...[
          instructions,
          empty(
            'file',
            tr('No files'),
            pinned || !access.publish
              ? tr('This version has no files.')
              : tr('Publish multiple files as one version.'),
            prompt,
          ),
          compare,
        ].filter(Boolean),
      );
      return;
    }
    const fold =
      canDelete &&
      !access.approval_required &&
      (paged
        ? btn(
            tr('Group dated files'),
            withInventory((full) => {
              const choose = foldDates(repo, full);
              if (choose) choose();
              else
                notice(
                  localized('No dated files in this version.', '이 버전에 날짜가 붙은 파일이 없습니다.'),
                );
            }),
          )
        : foldDatesButton(repo, snapshot));
    const toolbar = div(
      'row wrap spread toolbar',
      pager.filter,
      div('row wrap', inspected.lookup, compare, !canDelete && pick, selection, fold, !pinned && add),
    );
    container.set(instructions, toolbar, crumb, pager.view, result, totals);
    function updateSelection() {
      const count = current.filter((file) => selected.has(file.path)).length;
      all.checked = count > 0 && count === current.length;
      all.props.indeterminate = count > 0 && count < current.length;
      remove.text = selected.size + tr(' selected for deletion');
      if (fold) fold.props.hidden = selected.size > 0;
      const buttons = canDelete ? [archive, remove] : [archive];
      selection.set(...(selected.size ? buttons : []));
    }
    all.props.onChange = () => {
      for (const [path, item] of rows) {
        if (all.checked) selected.add(path);
        else selected.delete(path);
        item.checkbox.checked = all.checked;
      }
      updateSelection();
    };
    function row(file) {
      const { path, sha256, size } = file;
      const checkbox = el('input', {
        type: 'checkbox',
        'aria-label': path + tr(' Selected'),
        checked: selected.has(path),
      });
      checkbox.props.onChange = () => {
        if (checkbox.checked) selected.add(path);
        else selected.delete(path);
        updateSelection();
      };
      const dir = path.slice(0, path.lastIndexOf('/') + 1);
      const details = btn(
        path.slice(dir.length),
        () => fileInfo(repo, file, version, access, inspected),
        'text path mono',
      );
      const parent = dir && btn(dir, () => pager.folder(dir), 'text path-parent mono');
      if (parent) parent.props['aria-label'] = localized('Filter by folder ', '폴더로 필터 ') + dir;
      details.props['aria-label'] = path;
      details.props['data-entry'] = '';
      const controls = div(
        'row end',
        copy(path + tr(' Copy pinned URL'), new URL(downloadUrl(repo, path, version), location).href),
        download(repo, path, version),
      );
      const node = el(
        'tr',
        {},
        selecting && td(checkbox),
        td(div('', parent || null, details)),
        td(mono(bytes(size)), 'size'),
        td(mono(sha256.slice(0, 12)), 'wide'),
        td(controls, 'actions'),
      );
      return { checkbox, node };
    }
    function render(filtered) {
      current = filtered;
      grid.find('th').props.hidden = !selecting;
      const visible = new Set(filtered.map(({ path }) => path));
      for (const path of rows.keys()) {
        if (!visible.has(path)) rows.delete(path);
      }
      body.set(
        filtered.map((file) => {
          if (!rows.has(file.path)) rows.set(file.path, row(file));
          return rows.get(file.path).node;
        }),
      );
      grid.props.hidden = !filtered.length;
      message.set(!filtered.length && noMatches());
      updateSelection();
      totals.set(
        (paged ? localized('On this page ', '현재 페이지 ') : tr('Files ')) +
          filtered.length +
          tr(' · ') +
          bytes(filtered.reduce((sum, f) => sum + f.size, 0)),
        mono('v' + version),
      );
    }
    pager.display();
  });
}

function versionsView(repo, head, container, access, profile) {
  const body = el('tbody', {});
  const more = btn(tr('More versions'), load);
  const grid = table(
    tr('Version history'),
    [[tr('Version'), '20%'], [tr('Jobs')], [tr('Published at'), '30%', 'wide'], ['', '112']],
    body,
  );
  const layout = div('stack', grid, more);
  let before;
  async function load() {
    more.props.disabled = true;
    try {
      const limit = 50;
      const versions = await api(
        endpoint(repo) + '/versions' + query(before == null ? { limit } : { before, limit }),
      );
      more.text = tr('More versions');
      for (const { version, request_id, created_at, rollback_from } of versions) {
        const label = link('v' + version, snapshotUrl(repo, version));
        label.props['data-entry'] = '';
        const action = rollback_from == null ? tr('Publish') : 'v' + rollback_from + tr(' restored');
        const controls = div(
          'row end',
          link(tr('Compare'), diffUrl(repo, Math.max(version - 1, 0), version), 'btn'),
          access.release && version < head && link(tr('Restore'), diffUrl(repo, head, version), 'btn'),
        );
        body.add(
          el(
            'tr',
            {},
            td(
              div(
                'row wrap',
                label,
                version === head && badge(tr('Current')),
                profile?.published && profile.version === version && badge(publicStatus(profile)),
              ),
            ),
            td(
              div(
                'jobs',
                link(action, jobUrl(repo, request_id)),
                el(
                  'details',
                  {},
                  el('summary', {}, localized('Request ID', '요청 ID')),
                  mono(request_id),
                ),
              ),
            ),
            td(when(created_at), 'wide'),
            td(controls),
          ),
        );
        before = version;
      }
      if (!body.items.length)
        container.set(
          empty(
            'rows',
            tr('No publications'),
            tr('Publishing files creates a version.'),
            link(tr('View files'), route(repo), 'btn'),
          ),
        );
      if (versions.length < limit || before === 1) more.remove();
    } catch (err) {
      more.text = explain(err) + tr(' Try again');
    } finally {
      more.props.disabled = false;
    }
  }
  container.set(layout);
  return load();
}
function changesPanel(changes) {
  if (!changes.length)
    return empty('compare', tr(' No differences'), tr('Both versions contain the same files.'));
  return div(
    'panel',
    changes.map(({ path, before, after }) => {
      const state =
        before && after
          ? badge(tr('Modified'), 'edit')
          : after
            ? badge(tr('Added'))
            : badge(tr('Delete'), 'delete');
      const info = (file) => (file ? bytes(file.size) + ' · ' + file.sha256.slice(0, 12) : tr('None'));
      return div('change', state, div('', mono(path), small(info(before) + ' → ' + info(after))));
    }),
  );
}
const planUrl = (repo, id) => route(repo, '/plans/' + encodeURIComponent(id));
const planEndpoint = (id) => '/plans/' + encodeURIComponent(id);
const applyPlan = (id) => api(planEndpoint(id) + '/apply', null);

function planSummary({ repo, base, target, changes }) {
  if (uiLanguage === 'en')
    return el(
      'p',
      {},
      mono(repo),
      ` · ${changes.length} paths differ from v${base}. Publish v${target} as a new version and retain existing history.`,
    );
  return el(
    'p',
    {},
    mono(repo),
    tr(' base v') +
      base +
      tr(' from ') +
      changes.length +
      tr(' paths will change. Publish v') +
      target +
      tr(' as a new version and retain existing history.'),
  );
}

async function rollback(repo, base, target, protectedRepo) {
  const request = { repo, base, target, request_id: crypto.randomUUID() };
  const review = div('stack', small(tr('Checking changes on the server.')));
  modal('app-rollback', tr('Roll back entire repository'), review);
  let preview;
  try {
    preview = await api('/previews', request);
  } catch (err) {
    review.set(div('error', explain(err)), btn(tr('Refresh comparison'), navigate));
    return;
  }
  if (!review.active || !dialog.open) return;
  let plan;
  const error = el('div', { role: 'alert', class: 'error' });
  async function submit(apply) {
    busy(true);
    error.set();
    try {
      // Reuse the saved plan after a transport error. Do not generate a new request ID.
      plan ??= await api('/plans', request);
      if (apply) {
        saved(repo, plan.result || (await applyPlan(plan.plan_id)));
      } else {
        dialog.close();
        location.hash = planUrl(repo, plan.plan_id);
        notice(tr('Rollback plan saved.'));
      }
    } catch (err) {
      error.add(explain(err));
      if (plan) error.add(link(tr('View saved plan'), planUrl(repo, plan.plan_id)));
      else if (err.status === 409) error.add(btn(tr('Refresh comparison'), navigate));
    } finally {
      busy(false);
    }
  }
  review.set(
    planSummary(preview),
    changesPanel(preview.changes),
    error,
    small(
      protectedRepo
        ? tr('One other reviewer must approve the saved plan.')
        : tr('Saving a plan leaves the current version unchanged.'),
    ),
    actions(
      btn(tr('Save plan'), () => submit(false), protectedRepo ? 'primary' : ''),
      !protectedRepo && btn(tr('Publish rollback'), () => submit(true), 'primary', 'undo'),
    ),
  );
}

let expiryTimer;
async function plansView(repo, head, id, container, access, session) {
  const input = el('input', {
    placeholder: tr('Saved plan ID'),
    required: true,
    value: id,
    autocomplete: 'off',
  });
  const lookup = el(
    'form',
    { class: 'row controls' },
    div('flex', field(tr('Plan ID'), input)),
    el('button', {}, tr('Look up')),
  );
  lookup.props.onSubmit = (event) => {
    event.preventDefault();
    const href = planUrl(repo, input.value.trim());
    if (location.hash === href) navigate();
    else location.hash = href;
  };
  const result = div('stack');
  input.props.onInput = () => {
    result.props.hidden = input.value.trim() !== id;
  };
  container.set(div('stack', lookup, result));
  if (!id) {
    result.add(
      small(
        access.release
          ? tr('Select a version to restore, review changes and save the plan.')
          : tr('Enter the plan ID to review changes.'),
      ),
      div('row', link(tr('View version history'), route(repo, '/versions'), 'btn')),
    );
    return;
  }
  if (!/^[a-f0-9]+$/.test(id)) {
    result.add(div('error', tr('Check the plan ID format.')));
    return;
  }
  let plan, review;
  try {
    [plan, review] = await Promise.all([api(planEndpoint(id)), api(planEndpoint(id) + '/review')]);
  } catch (err) {
    result.add(div('error', explain(err)));
    return;
  }
  if (!container.active) return;
  const { preview, expires_at, plan_id } = plan;
  if (preview.repo !== repo || plan_id !== id) {
    result.add(div('error', tr('Plan belongs to a different repository.')));
    return;
  }
  const state = div('stack');
  const currentLink = new URL(planUrl(repo, id), location).href;
  result.add(
    div(
      'card',
      div('row spread', el('h3', {}, tr('Rollback plan')), copy(tr('Copy plan URL'), currentLink)),
      div('', small(tr('Plan ID')), mono(plan_id)),
      div('', small(tr('Request ID')), mono(preview.request_id)),
      small(tr('Apply by · ') + when(expires_at)),
      planSummary(preview),
      div(
        'box',
        div('row wrap', small(tr('Requested by')), who(review.requester || tr(' Development mode'))),
        small(
          review.required
            ? tr('Reviewer · ') + (review.approvers.join(', ') || tr('Awaiting approval'))
            : tr('No approval required'),
        ),
      ),
      state,
    ),
    changesPanel(preview.changes),
  );
  function render() {
    if (!state.active) return;
    if (plan.result) {
      state.set(
        div(
          'row wrap',
          badge(tr('Applied')),
          link(tr('Published v') + plan.result.version, snapshotUrl(repo, plan.result.version)),
          link(tr('Job result'), jobUrl(repo, plan.result.request_id)),
        ),
      );
      return;
    }
    const remaining = expires_at * 1000 - Date.now();
    if (remaining <= 0 || head !== preview.base) {
      state.set(
        div(
          'error',
          remaining <= 0
            ? tr('Plan expired.')
            : tr('Base version changed. Review again at v') + head + tr('.'),
        ),
        link(tr('Compare with current version'), diffUrl(repo, head, preview.target)),
      );
      return;
    }
    const error = el('div', { role: 'alert', class: 'error' });
    const apply = btn(
      tr('Apply plan'),
      async () => {
        apply.props.disabled = true;
        error.set();
        clearTimeout(expiryTimer);
        try {
          plan.result = await applyPlan(plan_id);
          if (result.active) navigate();
          notice(
            'v' + plan.result.version + tr(' Published'),
            link(tr('Job result'), jobUrl(repo, plan.result.request_id), ''),
          );
        } catch (err) {
          error.add(explain(err), btn(tr('Refresh plan'), navigate));
          if (err.status !== 409 && err.status !== 410) apply.props.disabled = false;
        }
      },
      'primary',
      'undo',
    );
    const pending = review.required && !review.approved;
    const self = session.dev ? !review.requester : review.requester === session.name;
    const approve = btn(
      tr('Approve plan'),
      async () => {
        approve.props.disabled = true;
        try {
          await api(planEndpoint(id) + '/approve', {});
          if (result.active) navigate();
          notice(tr('Rollback plan approved.'));
        } catch (err) {
          error.set(explain(err), btn(tr('Refresh plan'), navigate));
          approve.props.disabled = false;
        }
      },
      'primary',
    );
    const action = pending ? access.approve && !self && approve : self && access.release && apply;
    const status = pending
      ? tr('Pending approval')
      : review.required
        ? tr('Approved')
        : tr('Ready to apply');
    state.set(div('row spread wrap', badge(status, 'edit'), action), error);
    if (self && pending) state.add(small(tr('Share the plan URL with a different reviewer.')));
    if (!pending && (!self || !access.release))
      state.add(small(tr('Only the requester with rollback permission can apply it.')));
    expiryTimer = setTimeout(render, Math.min(remaining, 2147483647));
  }
  render();
}

async function diffView(repo, head, from, to, container, access) {
  // A non-default branch can be newer than the default head.
  const number = (n) => el('input', { type: 'number', min: 0, required: true, value: n });
  const source = number(from);
  const target = number(to);
  const form = el(
    'form',
    { class: 'row controls wrap' },
    field(tr('Base version'), source),
    field(tr('Compare version'), target),
    el('button', {}, icon('compare'), tr('Compare')),
  );
  form.props.onSubmit = (event) => {
    event.preventDefault();
    location.hash = diffUrl(repo, source.valueAsNumber, target.valueAsNumber);
  };
  container.set(retain(form, repo + ':comparison'));
  const changes = await api(
    endpoint(repo) + '/diff' + query({ from, to }),
    undefined,
    undefined,
    navigationReads.signal,
  );
  const action =
    access.release && from === head && to < head && changes.length
      ? btn(
          'v' + to + tr(' Review rollback'),
          () => rollback(repo, head, to, access.approval_required),
          '',
          'undo',
        )
      : null;
  const review = div(
    'stack',
    div(
      'row spread wrap',
      el('h3', {}, 'v' + from + ' → v' + to + tr(' · Changes ') + changes.length + localized('', '개')),
      action,
    ),
    changesPanel(changes),
  );
  form.props.onInput = () => {
    review.props.hidden = source.valueAsNumber !== from || target.valueAsNumber !== to;
  };
  form.props.onInput();
  container.add(review);
}
async function checkResult(sequence) {
  const body = div('stack', small(tr('Reading results.')));
  modal('app-checkResult', tr('Check result #') + sequence, body);
  try {
    const e = await api('/gates/results/' + sequence);
    body.set(
      div('row', badge(e.outcome), mono(e.tool + ' v' + e.revision)),
      small(e.channel + tr(' · Policy v') + e.policy + ' · ' + e.bundle),
      mono(e.digest),
      el('p', {}, e.detail || tr('No details provided.')),
      small(tr('Request ID ') + e.request_id),
    );
  } catch (err) {
    body.set(div('error', explain(err)));
  }
}

function jobList(repo, container) {
  const labels = {
    publish: tr('Publish'),
    rollback: tr('Restore'),
    sync: tr('Sync'),
    scan: tr('Checks'),
  };
  const states = {
    submitted: tr('Submitted'),
    committed: tr('Published'),
    waiting: tr('Pending approval'),
    queued: tr('Waiting'),
    running: tr('Running'),
    succeeded: tr('Completed'),
    failed: tr('Failed'),
    cancelled: tr('Cancel'),
    rejected: tr('Rejected'),
    skipped: tr(' Skipped'),
  };
  const menu = el('select', { change: () => load(true) });
  const rows = div('stack');
  const more = btn(tr('More jobs'), () => load(false));
  const error = div('error');
  const limit = 50;
  let before;
  async function load(reset) {
    if (reset) {
      before = null;
      rows.set();
    }
    more.props.disabled = menu.props.disabled = true;
    error.props.hidden = true;
    const args = { limit };
    if (before != null) args.before = before;
    if (menu.value) args.kind = menu.value;
    try {
      const page = await api(endpoint(repo) + '/jobs' + query(args));
      menu.set(...page.kinds.map((k) => option(k, labels[k] ? labels[k] + ' · ' + k : k)));
      menu.value = page.kind;
      for (const job of page.jobs) {
        const info = [job.channel, job.bundle, job.tool, job.request_id].filter(Boolean).join(' · ');
        const action =
          page.kind === 'scan'
            ? btn(tr('View check results'), () => checkResult(job.sequence))
            : page.kind === 'sync'
              ? link(tr('Sync'), route(repo, '/sync'))
              : link(tr('Publications'), jobUrl(repo, job.request_id));
        rows.add(
          div(
            'card',
            div(
              'row wrap',
              mono('#' + job.sequence),
              badge(states[job.state] || job.state),
              small('v' + job.version + ' · ' + when(job.created_at)),
              action,
            ),
            small(info),
          ),
        );
        before = job.sequence;
      }
      if (!rows.items.length) rows.add(small(tr('No jobs of this type.')));
      more.props.hidden = page.jobs.length < limit || before === 1;
      more.text = tr('More jobs');
    } catch (err) {
      error.text = explain(err);
      error.props.hidden = more.props.hidden = false;
      more.text = tr('Retry');
    } finally {
      more.props.disabled = menu.props.disabled = false;
    }
  }
  container.add(field(tr('Job type'), menu), rows, error, more);
  return load(true);
}

async function jobsView(repo, id, container, admin) {
  const input = el('input', {
    value: id,
    placeholder: tr('Enter job ID'),
    required: true,
    pattern: '[A-Za-z0-9_\\-]{1,80}',
  });
  const form = el(
    'form',
    { class: 'row' },
    div('flex', field(tr('Job ID'), input)),
    el('button', {}, tr('Look up')),
  );
  form.props.onSubmit = (event) => {
    event.preventDefault();
    location.hash = jobUrl(repo, input.value);
  };
  const result = div('stack');
  const layout = div('stack', retain(form, repo + ':job-lookup'), result);
  layout.key = repo + ':job-layout';
  container.set(layout);
  if (!id) {
    result.add(small(tr('Choose a publication in version history or enter a job ID.')));
    if (admin) await jobList(repo, result);
    return;
  }
  const controller = new AbortController();
  const { signal } = controller;
  onLeave(() => controller.abort());
  try {
    const job = await api(
      endpoint(repo) + '/jobs/' + encodeURIComponent(id),
      undefined,
      undefined,
      signal,
    );
    if (signal.aborted) return;
    result.add(
      div(
        'card',
        div(
          'row',
          badge(tr('Completed')),
          el(
            'h3',
            {},
            job.rollback_from == null ? tr('Publish files') : 'v' + job.rollback_from + tr(' restored'),
          ),
        ),
        mono(job.request_id),
        small(when(job.created_at)),
        div(
          'row',
          link(tr('Published v') + job.version, snapshotUrl(repo, job.version), 'btn'),
          copy(tr('Copy job URL'), location.href),
        ),
      ),
    );
    if (/^ghb-[a-f0-9]{64}$/.test(job.request_id)) {
      const build = div('stack');
      result.add(build);
      githubBuildInfo(repo, job, build).catch(() =>
        build.add(small(tr('Build provenance unavailable.'))),
      );
    }
    const title = el('h3', {});
    const list = div('panel');
    const more = btn(tr('More files'), next);
    const error = el('div', { role: 'alert', class: 'error' });
    const files = div('stack', error);
    result.add(files);
    let cursor = {};
    let count = 0;
    async function next() {
      more.props.disabled = true;
      error.set();
      try {
        const page = await snapshotRead(repo, job.version, { limit: 26, ...cursor }, signal);
        if (signal.aborted) return;
        const chunk = page.files.slice(0, 25);
        if (!count && !chunk.length) return files.remove();
        if (!count) files.set(title, list, more, error);
        for (const item of chunk) {
          list.add(div('row wrap spread account-row', mono(item.path), small(bytes(item.size))));
        }
        count += chunk.length;
        more.props.hidden = page.files.length <= 25;
        title.text =
          tr('Published files ') + count + (more.props.hidden ? '' : '+') + localized('', '개');
        if (chunk.length) cursor = { after: chunk.at(-1).path };
      } catch (err) {
        if (signal.aborted) return;
        if (err.status === 401 || err.status === 403) {
          result.set(div('error', explain(err)), btn(tr('Retry'), navigate));
          return;
        }
        error.set(explain(err), !count && btn(tr('Retry'), next));
      } finally {
        more.props.disabled = false;
      }
    }
    await next();
  } catch (err) {
    if (!signal.aborted) result.add(div('error', explain(err)));
  }
}

function repository(repo, [page = 'files', a, b], rights, session, origin, candidates, settings) {
  const source = origin?.input;
  const archived = Boolean(settings?.archived);
  const access = archived ? { ...rights, publish: false, release: false, approve: false } : rights;
  const { name, head } = repo;
  const section = div('');
  if (page === 'diff' || page === 'jobs') section.key = name + ':' + page;
  const tabs = div('tabs');
  const pinned = (page === 'files' || page === 'oci') && a != null;
  const version = pinned ? Number(a) : head;
  const pages = { files: localized('Files', '파일') };
  const profile = repo.profile;
  if (!source && ociComponent(name)) pages.oci = 'OCI';
  if (profile && !rights.paths) {
    pages.overview = localized('Overview', '개요');
    if (!['files', 'oci'].includes(profile.format)) pages.packages = localized('Packages', '패키지');
    if (session.admin && profile.published && profile.published !== 'oci')
      pages.published = localized('Published files', '배포 파일');
  }
  pages.versions = tr('Version history');
  pages.diff = tr('Compare');
  if (settings && !source && !repo.group && head > 0) pages.refs = tr('Branches and labels');
  if (!archived && access.maintain && !access.approval_required && head > 0)
    pages.merge = tr('Merge fork');
  if (rights.release || rights.approve) pages.plans = tr('Plans');
  if (source) pages.sync = tr('Sync');
  if (!source || session.admin) pages.jobs = tr('Jobs');
  if (access.manage && access.publish && !source && !repo.group) pages.requests = tr('File requests');
  if (access.maintain) pages.shares = tr('Share links');
  if (session.admin || profile?.published)
    pages.distribution = source || !session.admin ? tr('Installation') : tr('Public distribution');
  pages.access = tr('Permissions');
  if (!source && access.publish) pages.github = tr('CI/CD integration');
  if (settings) pages.settings = tr('Settings');
  if (rights.paths)
    for (const key of Object.keys(pages)) {
      if (!['files', 'diff'].includes(key)) delete pages[key];
    }
  const extra = el(
    'details',
    { class: 'more-tabs' },
    el('summary', {}, localized('More actions', '추가 작업')),
    div('row wrap'),
  );
  const primary = [
    'overview',
    'packages',
    'files',
    'published',
    'versions',
    'distribution',
    'sync',
    'jobs',
    'settings',
  ];
  if (profile?.format === 'oci' || page === 'oci') primary.splice(2, 0, 'oci');
  for (const key of [...primary, ...Object.keys(pages).filter((k) => !primary.includes(k))]) {
    if (!Object.hasOwn(pages, key)) continue;
    const label = pages[key];
    const href =
      key === 'files'
        ? pinned
          ? snapshotUrl(name, version)
          : route(name)
        : key === 'oci'
          ? ociRoute(name, pinned ? version : null)
          : route(name, '/' + key);
    const dest = el('a', { href, 'aria-current': key === page ? 'page' : null }, label);
    if (primary.includes(key)) tabs.add(dest);
    else {
      extra.items.at(-1).add(dest);
      if (key === page) extra.props.open = true;
    }
  }
  if (extra.items.at(-1).items.length) {
    extra.find('summary').add(
      small(
        [...extra.items.at(-1).items]
          .slice(0, 4)
          .map((a) => a.text)
          .join(' · '),
      ),
    );
  }
  const fork =
    session.admin &&
    !access.approval_required &&
    version > 0 &&
    btn(tr('Fork'), () =>
      forkRepo(repo, version, source?.mode === 'proxy' && (source.files_mode || source.config.format)),
    );
  const format = profile ? formats[profile.format] : page === 'oci' ? 'OCI' : tr('Repository');
  const kind = source
    ? formats[source.config.format] + ' · ' + sourceModes[source.mode] + tr(' · Read only')
    : session.admin
      ? format + (profile?.mode === 'fork' ? ' · Fork' : ' · Hosted')
      : format;
  showFrame(
    name,
    title(
      profile ? [formatIcon(profile.format), ' ', name] : name,
      div(
        'row wrap',
        archived && badge(tr('Archived · Read only'), 'subtle'),
        badge(tr('Current v') + head),
        fork,
      ),
      profile
        ? (profile.published && profile.published !== profile.format
            ? localized('Default: ', '기본 형식 ')
            : '') +
            kind +
            '   /   ' +
            publicStatus(profile)
        : kind,
    ),
    tabs,
    extra.items.at(-1).items.length > 0 ? extra : null,
    section,
  );
  if (page === 'packages' && pages.packages) return packageView(repo, section, access);
  if (page === 'overview' && pages.overview) return overview(repo, section, source, session.admin);
  if (page === 'published' && pages.published) return publishedView(repo, section);
  if (rights.paths)
    tabs.before(
      el(
        'details',
        { class: 'box', open: rights.paths.length <= 3 },
        el('summary', {}, tr('Files path permissions · ') + rights.paths.length + localized('', '건')),
        small(grantNotice()),
        rights.paths.map((g) => grantSummary(name, g)),
      ),
    );
  if (page === 'oci' && pages.oci) return ociView(repo, a, section, access, session);
  if (page === 'refs' && pages.refs) return referencesView(name, access, settings, section);
  if (page === 'merge' && pages.merge) return mergeView(repo, candidates, section);
  if (page === 'sync' && source) return syncView(name, section, origin);
  if (page === 'files') {
    if (!head && profile && !source) section.before(startHint(repo));
    return filesView(name, head, a, section, access, settings, profile);
  }
  if (page === 'versions') return versionsView(name, head, section, access, profile);
  if (page === 'diff')
    return diffView(name, head, Number(a ?? Math.max(head - 1, 0)), Number(b ?? head), section, access);
  if (page === 'plans' && pages.plans)
    return plansView(name, head, decodeURIComponent(a || ''), section, access, session);
  if (page === 'requests' && pages.requests) return requestsView(name, section, a);
  if (page === 'shares' && pages.shares) return sharesView(name, section, access);
  if (page === 'distribution' && pages.distribution)
    return distributionView(name, head, access, section, source, archived, profile, !session.admin);
  if (page === 'github' && pages.github) return githubView(repo, section, session);
  if (page === 'settings' && settings) {
    settingsView(
      name,
      settings,
      rights.manage,
      section,
      session.admin && !source && !repo.group,
      head,
      rights.unprotect,
    );
    if (profile && session.admin) section.items[0].prepend(preferences(profile, source));
    return;
  }
  if (page === 'access') return accessView(name, rights, session, section, source);
  if (page === 'jobs') return jobsView(name, a || '', section, session.admin);
  throw new Error(tr('Check the URL.'));
}

// Superseded navigation reads can stop. Mutations and transfers keep their own lifetimes.
// Give Vue stable identities only for the shared frame and the controls of a
// parameterized route. Mutable editors and tables from other tabs get new keys.
function retain(field, id) {
  field.key = id;
  field.items.forEach((child, index) => {
    if (child?.tag) retain(child, id + '/' + index + '-' + child.tag);
  });
  return field;
}
let frame;
export function showFrame(id, ...children) {
  for (const field of children) {
    if (!field) continue;
    const classes = field.props.class?.split(' ') || [];
    if (classes.includes('heading')) retain(field, id + ':heading');
    if (classes.includes('tabs')) {
      field.key = id + ':tabs';
      for (const link of field.items) if (link.tag === 'a') link.key = id + ':tab:' + link.text;
    }
    if (classes.includes('more-tabs')) {
      if (frame?.id === id && frame.extra?.props.open) field.props.open = true;
      retain(field, id + ':extra');
    }
  }
  frame = { id, extra: children.find((f) => f?.props.class === 'more-tabs') };
  screenView.set(...children);
}
let generation = 0,
  navigationReads;
let currentRoute = location.hash;
let publishedExplorer;
function publishedView(repo, section) {
  const explorer = el(PublishedFiles, {});
  explorer.viewProps = { repo };
  section.set(explorer);
  publishedExplorer = { name: repo.name, explorer };
}

function hashChanged({ detail }) {
  if (
    publishedExplorer?.explorer.active &&
    detail.name === 'repository' &&
    detail.params.repo === publishedExplorer.name &&
    detail.params.tab === 'published' &&
    !dialog.open
  ) {
    currentRoute = location.hash;
    return;
  }
  return navigate(true);
}

function pageFailure(err) {
  return empty(
    'help',
    tr('Could not load this page'),
    explain(err),
    div('row', btn(tr('Retry'), navigate), link(tr('All repositories'), '#/', 'btn')),
  );
}
async function navigate(transition = false) {
  if (
    main.querySelector('[data-dirty=true]') &&
    !confirm(localized('Discard your unsaved changes?', '저장하지 않은 변경 사항을 버릴까요?'))
  ) {
    history.replaceState(history.state, '', currentRoute || '#/');
    window.dispatchEvent(new CustomEvent('pkgpod:cancel-route'));
    return;
  }
  if (dialog.hasAttribute('aria-busy')) {
    dialog.addEventListener('close', navigate, { once: true });
    return;
  }
  const [name, ...parts] = location.hash.slice(2).split('/');
  const area = name === '@' && Object.hasOwn(accountPages, parts[0]) ? parts[0] : null;
  const id = name === '@' ? '@/' + area : name;
  const same = frame?.id === id;
  currentRoute = location.hash;
  publishedExplorer = null;
  clearTimeout(expiryTimer);
  const current = ++generation;
  navigationReads?.abort();
  leave();
  if (transition !== true) invalidateReads();
  navigationReads = new AbortController();
  const { signal } = navigationReads;
  const read = (path) => api(path, undefined, undefined, signal);
  if (dialog.open) dialog.close();
  chromeState.busy = true;
  if (!same) {
    frame = null;
    screenView.set(el('small', { class: 'loading' }, tr('Loading…')));
  }
  document.title = (name || tr('Repository')) + ' · ' + instance.name;
  chromeState.page = area ? accountPages[area] : name || tr('All');
  selectDestination(name, area);
  let authorized = false;
  try {
    if (name && name !== '@' && !/^[a-z0-9][a-z0-9._-]{0,63}$/i.test(name))
      throw Error(tr('Repository not found.'));
    const context = name && name !== '@' ? await read(endpoint(name) + '/context') : null;
    const session = context?.session ?? (await read('/auth/me'));
    session.passkeys = !session.dev && (await passkeysAvailable);
    if (current !== generation) return;
    authorize(session, context);
    podNavigation.begin(session);
    showSession(session);
    selectDestination(name, area);
    const catalog = () => (session.admin ? sharedRead('/repos', signal) : read('/repos'));
    if (context) {
      const { repo, profile, settings, paths } = context;
      repo.profile = profile;
      const access = context.access ?? {
        read: true,
        paths,
        publish: paths.some((g) => g.role !== 'reader'),
      };
      const merged = parts[0] === 'merge';
      const managed = session.admin && ['mirror', 'proxy'].includes(profile?.mode);
      // Selectors for write operations must see new repositories and heads,
      // including forks published by another client since the last visit.
      const selecting = merged || (repo.group && parts[0] === 'edit');
      const [repos, sources, origin] = await Promise.all([
        selecting ? read('/repos') : !same ? catalog() : null,
        merged && session.admin ? read('/sources') : [],
        managed ? read('/sources/' + name) : null,
      ]);
      if (current !== generation) return;
      if (repos) {
        podNavigation.refresh(repos, name);
        chromeState.count = repos.length;
      }
      if (repo.group && session.admin) {
        const operation = groupView(repo, parts, repos);
        authorized = true;
        await operation;
      } else {
        const upstream = new Set(sources.map((item) => item.input.name));
        const candidates = merged ? repos.filter((r) => !upstream.has(r.name)) : [];
        const operation = repository(repo, parts, access, session, origin, candidates, settings);
        authorized = true;
        await operation;
      }
      return;
    }
    if (name === '@') {
      const selecting =
        ['tokens', 'search', 'github', 'releases', 'workspace', 'guide'].includes(area) ||
        parts[1] === 'new';
      const repoList = selecting ? read('/repos') : catalog();
      const [repos, account] = await Promise.all([
        repoList,
        accountView(parts[0], session, repoList, parts[1]),
      ]);
      if (current !== generation) return;
      if (!account) throw Error(tr('Repository not found.'));
      podNavigation.refresh(repos, name);
      chromeState.count = repos.length;
      showFrame(id, ...account);
      return;
    }
    const [repos, profiles] = await Promise.all([
      read('/repos'),
      read('/repository-profiles' + (session.admin ? '' : '?readable=true')),
    ]);
    if (current !== generation || podNavigation.refresh(repos, name)) return;
    chromeState.count = repos.length;
    const byName = new Map(profiles.map((p) => [p.name, p]));
    const rows = repos.map((r) => ({ ...r, profile: byName.get(r.name) }));
    const sources = new Map(
      profiles.filter((p) => ['mirror', 'proxy'].includes(p.mode)).map((p) => [p.name, p]),
    );
    home(rows, session, sources);
  } catch (err) {
    if (current !== generation) return;
    if (err.status === 401) return login();
    if (!chromeState.session && main.querySelector('[autocomplete=username]')) return;
    const failure = pageFailure(err);
    if (authorized && frame?.id === id && ![403, 404].includes(err.status)) {
      screenView.items.at(-1).set(failure);
    } else {
      frame = null;
      screenView.set(failure);
    }
  } finally {
    if (current === generation) chromeState.busy = false;
  }
}
function help() {
  const shortcuts = [
    ['Ctrl / ⌘ K', tr('Quick switcher')],
    ['/', tr('Search list')],
    ['↑ ↓', tr('Navigate list')],
    ['Enter', tr('Open selection')],
    ['Esc', tr('Close dialog or clear search')],
    ['?', tr('Show shortcuts')],
  ];
  modal(
    'app-help',
    tr('Keyboard shortcuts'),
    div(
      'stack',
      shortcuts.map(([key, hint]) => div('row spread', hint, el('kbd', {}, key))),
    ),
  );
}
document.addEventListener('keydown', (event) => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing || dialog.open) return;
  const filter = $('#filter');
  if (event.key === 'Escape' && filter && document.activeElement === filter) {
    filter.value = '';
    filter.dispatchEvent(new Event('input', { bubbles: true }));
    filter.blur();
    return;
  }
  const typing = event.target.matches('input,select,textarea,[contenteditable]');
  if (typing && event.target !== filter) return;
  if (event.key === '/' && filter && !typing) {
    event.preventDefault();
    filter.focus();
    filter.select();
  } else if (event.key === '?' && !typing) help();
  else if (['ArrowDown', 'ArrowUp'].includes(event.key)) {
    const entries = [...main.querySelectorAll('[data-entry]')];
    if (!entries.length) return;
    const index = entries.indexOf(document.activeElement);
    const direction = event.key === 'ArrowDown' ? 1 : -1;
    const next = index < 0 ? (direction > 0 ? 0 : entries.length - 1) : index + direction;
    event.preventDefault();
    entries[Math.max(0, Math.min(next, entries.length - 1))].focus();
  }
});

function start(content, modalElement) {
  main = content;
  dialog = modalElement;
  bindDialog();
  window.addEventListener('pkgpod:route', hashChanged);
  navigate();
}
function siteLogo() {
  const logo = (data, cls) => el('img', { src: 'data:image/png;base64,' + data, alt: '', class: cls });
  const normal = instance.logo ? logo(instance.logo, '') : icon('box');
  if (!instance.dark_logo) return normal;
  normal.props.class = 'day-logo';
  return [logo(instance.dark_logo, 'night-logo'), normal];
}

export {
  $,
  distributionLocation,
  main,
  dialog,
  formatIcon,
  icon,
  div,
  small,
  mono,
  badge,
  btn,
  link,
  title,
  empty,
  route,
  endpoint,
  query,
  bytes,
  when,
  table,
  td,
  field,
  api,
  requestError,
  explain,
  notice,
  copy,
  modal,
  refreshAfterDialog,
  busy,
  actions,
  createRepo,
  search,
  noMatches,
  snapshotUrl,
  diffUrl,
  downloadUrl,
  download,
  fileInfo,
  saved,
  validPath,
  publish,
  filePager,
  snapshotPager,
  changesPanel,
  checkResult,
  publishedView,
  navigate,
  help,
  start,
  siteLogo,
};
