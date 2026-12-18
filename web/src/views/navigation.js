// SPDX-License-Identifier: AGPL-3.0-only
import { nextTick } from 'vue';
import { notice, dialog, div, route, small, modal, btn, field, actions, main } from './app';
import { tr, localized } from './language';
import { visiblePages, accountUrl, accountPages, select, check } from './identity';
import { el, chromeState } from './fields';
import { opsTabs, opsUrl } from './operations';
import { formats } from './distribution';

// Recent destinations stay in this tab. The user explicitly saves other
// preferences. Recheck each destination against the current server response.
const podNavigation = (() => {
  let owner = '',
    items = [],
    recent = [],
    pages = [],
    options = {};
  let queryText = '';

  function save(key, value) {
    options[key] = value;
    try {
      localStorage.setItem(owner, JSON.stringify(options));
    } catch {
      notice(tr('Browser storage unavailable. Changes apply to this tab only.'));
    }
  }
  function reset() {
    owner = '';
    recent = [];
    queryText = '';
    pages = [];
    items = [];
    options = {};

    document.body.classList.remove('compact');
  }
  function begin(session) {
    const key = 'pkgpod.navigation.v1.' + (session.dev ? 'development' : 'user.' + session.name);
    if (owner !== key) {
      reset();
      owner = key;
      try {
        const stored = JSON.parse(localStorage.getItem(key));
        if (stored && typeof stored === 'object' && !Array.isArray(stored)) options = stored;
      } catch {
        /* Use defaults when storage is unavailable. */
      }
    }
    pages = visiblePages(session);
  }
  function refresh(repos, current) {
    items = repos;
    const allowed = new Set(repos.map((r) => r.name));
    recent = recent.filter((name) => allowed.has(name));
    if (allowed.has(current)) recent = [current, ...recent.filter((n) => n !== current)].slice(0, 10);
    options.stars = Array.isArray(options.stars) ? options.stars.filter((n) => allowed.has(n)) : [];
    options.searches = Array.isArray(options.searches)
      ? options.searches.filter((s) => s && typeof s.q === 'string' && (!s.repo || allowed.has(s.repo)))
      : [];

    document.body.classList.toggle('compact', Boolean(options.compact));
    if (!location.hash && pages.includes(options.start)) {
      location.replace(accountUrl(options.start));
      return true;
    }
    return false;
  }
  function open() {
    if (!owner || dialog.open) return;
    const input = el('input', {
      type: 'search',
      placeholder: tr('Enter a repository or page name'),
      'aria-label': tr('Quick switcher search'),
      autofocus: true,
    });
    const results = div('palette-list');
    const state = el('small', { role: 'status' });
    const destinations = [
      [tr('All repositories'), '#/', tr('Page')],
      ...pages.map((p) => [accountPages[p], accountUrl(p), tr('Page')]),
    ];
    const aliases = {
      tokens: 'mcp agent api keys 토큰 에이전트',
      server: 'settings config backup 백업 복원 설정',
      teams: 'team grants 팀 권한',
      github: 'actions ci cd automation 자동화',
      keys: 'gpg pgp 공개키 서명키',
      sources: 'proxy mirror upstream 프록시 미러 동기화',
      passkeys: 'webauthn 로그인 패스키',
    };
    if (pages.includes('server'))
      destinations.push([
        localized('Branding & appearance', '브랜드 및 화면'),
        accountUrl('server') + '/branding',
        accountPages.server,
        'branding name theme accent favicon logo 테마 서버 이름 로고 색상',
      ]);
    if (pages.includes('server'))
      destinations.push([
        localized('AI & MCP', 'AI 및 MCP'),
        accountUrl('server') + '/mcp',
        accountPages.server,
        'agent approval token 에이전트 승인 토큰',
      ]);
    if (pages.includes('operations')) {
      for (const [id, terms] of Object.entries({
        storage: 'volumes disks cache ssd 저장장치 볼륨 캐시',
        permissions: 'permissions grants access 권한 실효',
        deliveries: 'webhook 웹훅 전송',
        queue: 'queue jobs 작업 대기열',
        doctor: 'doctor diagnostics 진단 장애',
        alerts: 'alerts notification 경보 알림',
        audit: 'audit logs 감사 기록',
      }))
        destinations.push([opsTabs[id], opsUrl(id), accountPages.operations, terms]);
    }
    for (const [key, terms] of Object.entries(aliases)) {
      const dest = destinations.find(([, url]) => url === accountUrl(key));
      if (dest) dest[3] = terms;
    }
    const names = new Set([...options.stars, ...recent, ...items.map((r) => r.name)]);
    for (const name of names) {
      destinations.push([
        name,
        route(name),
        options.stars.includes(name)
          ? tr('Favorites')
          : recent.includes(name)
            ? tr('Recent')
            : tr('Repository'),
      ]);
    }
    function draw() {
      const value = input.value.trim().toLowerCase();
      const matches = destinations.filter(([name, , , terms = '']) =>
        (name + ' ' + terms).toLowerCase().includes(value),
      );
      results.set(
        ...matches
          .slice(0, 50)
          .map(([label, url, kind]) =>
            el(
              'a',
              { class: 'row spread', href: url, click: () => dialog.close() },
              div('flex', label),
              small(kind),
            ),
          ),
      );
      state.text = !matches.length
        ? tr(' No matches.')
        : matches.length > 50
          ? tr('Showing the first 50 results. Refine your search.')
          : matches.length + tr(' · ↑ ↓ Select · Enter Open');
    }
    input.props.onInput = draw;
    const panel = div('stack', input, state, results);
    panel.props.onKeydown = (event) => {
      if (event.isComposing || !results.items.length) return;
      if (event.key === 'Enter' && event.target === input.element) {
        event.preventDefault();
        results.items[0].click();
      } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        const list = [input, ...results.items];
        const idx = list.findIndex((entry) => entry.element === document.activeElement);
        list[(idx + (event.key === 'ArrowDown' ? 1 : -1) + list.length) % list.length].focus();
      }
    };
    draw();
    modal('navigation-draw', tr('Quick switcher'), panel);
    input.focus();
  }

  document.addEventListener('keydown', (event) => {
    if (
      !dialog.open &&
      chromeState.session &&
      !event.isComposing &&
      !event.altKey &&
      (event.ctrlKey || event.metaKey) &&
      event.key.toLowerCase() === 'k'
    ) {
      event.preventDefault();
      open();
    }
  });
  function settings(redraw) {
    const start = select(tr('Start page'), [
      ['home', tr('All repositories')],
      ...pages.map((p) => [p, accountPages[p]]),
    ]);
    start.value = pages.includes(options.start) ? options.start : 'home';
    const zone = select(localized('Time zone', '시간대'), [
      ['local', localized('Browser time', '브라우저 시간')],
      ['UTC', 'UTC'],
      ['Asia/Seoul', 'Asia/Seoul'],
    ]);
    zone.value = options.zone || 'local';
    const compact = el('input', { type: 'checkbox', checked: options.compact });
    const clear = btn(tr('Clear recent visits'), () => {
      recent = [];
      clear.props.disabled = true;
    });
    clear.props.disabled = !recent.length;
    modal(
      'navigation-settings',
      tr('List preferences'),
      div(
        'stack',
        field(tr('Start page'), start),
        field(localized('Time zone', '시간대'), zone),
        check(tr('Compact table rows'), compact),
        clear,
        small(tr('Applies to this account in this browser. Recent visits stay in this tab.')),
        actions(
          btn(
            tr('Save'),
            () => {
              save('start', start.value);
              save('zone', zone.value);
              save('compact', compact.checked);
              document.body.classList.toggle('compact', compact.checked);
              dialog.close();
              redraw();
            },
            'primary',
          ),
        ),
      ),
    );
  }
  function star(name, redraw) {
    const active = options.stars.includes(name);
    const label = name + (active ? tr(' Remove favorite') : tr(' Add favorite'));
    return el(
      'button',
      {
        type: 'button',
        class: 'icon favorite',
        'aria-pressed': String(active),
        title: label,
        'aria-label': label,
        click: () => {
          save('stars', active ? options.stars.filter((n) => n !== name) : [name, ...options.stars]);
          redraw();
          [...main.querySelectorAll('.favorite')].find((n) => n.title.startsWith(name + ' '))?.focus();
        },
      },
      active ? '★' : '☆',
    );
  }
  function tools(filter, redraw) {
    const order = select(tr('Sort repositories'), [
      ['name', tr('Name')],
      ['version', tr('Highest version')],
      ['recent', tr('Recently visited')],
      ['star', tr('Favorites only')],
    ]);
    order.value = options.order || 'name';
    order.props.onChange = () => {
      save('order', order.value);
      redraw();
    };
    filter.find('input').value = queryText;
    return div(
      'row wrap',
      order,
      btn(tr('List preferences'), () => settings(redraw)),
    );
  }
  function filterBy(repos, text) {
    queryText = text;
    const found = repos.filter((r) =>
      [
        r.name,
        r.profile?.mode,
        r.profile?.format,
        formats[r.profile?.format],
        formats[r.profile?.published],
      ]
        .filter(Boolean)
        .some((word) => word.toLowerCase().includes(text)),
    );
    if (options.order === 'star') return found.filter((r) => options.stars.includes(r.name));
    if (options.order === 'recent') {
      const rank = (name) => (recent.includes(name) ? recent.indexOf(name) : recent.length);
      return found.sort((a, b) => rank(a.name) - rank(b.name));
    }
    if (options.order === 'version') return found.sort((a, b) => b.head - a.head);
    return found.sort((a, b) => a.name.localeCompare(b.name));
  }
  function searches(form, term, repo, version, limit) {
    const list = div('stack');
    function render() {
      list.set(
        ...options.searches.map((item) => {
          const label =
            item.q +
            ' · ' +
            (item.repo || tr('All')) +
            ' · ' +
            (item.version ? 'v' + item.version : tr('Current version'));
          const load = btn(
            label,
            () => {
              repo.value = item.repo;
              repo.props.onChange();
              version.value = item.version;
              limit.value = item.limit;
              term.value = item.q;
              form.element.dispatchEvent(new Event('input'));
              nextTick(() => form.element?.requestSubmit());
            },
            'text',
          );
          const remove = btn(tr('Delete'), () => {
            save(
              'searches',
              options.searches.filter((s) => s !== item),
            );
            render();
          });
          remove.props['aria-label'] = label + tr(' Remove search');
          return div('row spread', div('flex', load), remove);
        }),
      );
    }
    render();
    return div(
      'stack',
      div(
        'row wrap',
        btn(tr('Save search'), () => {
          if (!term.value.trim() || !form.element.reportValidity()) {
            term.focus();
            return;
          }
          const item = {
            q: term.value.trim(),
            repo: repo.value,
            version: version.value,
            limit: limit.value,
          };
          const rest = options.searches.filter((s) => JSON.stringify(s) !== JSON.stringify(item));
          save('searches', [item, ...rest].slice(0, 20));
          render();
        }),
        small(tr('Keep the last 20 saved searches in this browser.')),
      ),
      list,
    );
  }
  return {
    open,
    visits: () => ({ stars: options.stars || [], recent }),
    begin,
    refresh,
    reset,
    star,
    settings,
    tools,
    filterBy,
    searches,
    canInspect: () => pages.includes('operations'),
    zone: () => (['Asia/Seoul', 'UTC'].includes(options.zone) ? options.zone : undefined),
    layout: () => (options.layout === 'cards' ? 'cards' : 'rows'),
    setLayout: (value) => save('layout', value),
    dismissed: () => options.dismissed === true,
    dismiss: (value) => save('dismissed', value),
  };
})();

export { podNavigation };
