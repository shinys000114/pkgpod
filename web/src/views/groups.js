// SPDX-License-Identifier: AGPL-3.0-only
import { nextTick } from 'vue';
import { accountUrl, who, select, check, editor, repositoryStatus } from './identity';
import {
  div,
  badge,
  small,
  link,
  publishedView,
  showFrame,
  snapshotUrl,
  api,
  route,
  mono,
  title,
  empty,
  btn,
  bytes,
  field,
  dialog,
  notice,
  query,
  endpoint,
  when,
} from './app';
import { tr, localized } from './language';
import {
  formats,
  publicBase,
  distributionRoute,
  registryInfo,
  keyAddresses,
  distributionForm,
  distributionGuide,
  addressRow,
} from './distribution';
import { el } from './fields';
import { forkRepo } from './sources';
import { preferences } from './workflows';

const groupsUrl = accountUrl('groups');
const liveProxyNote = (proxy) =>
  proxy &&
  div(
    'box',
    badge(tr('Live Maven proxy · ') + proxy, 'edit'),
    small(
      tr(
        'Missing paths use the proxy. These responses may change upstream and are excluded from group versions and forks.',
      ),
    ),
  );
const groupPathHint = () => tr('Preferences apply to exact input paths only.');
const groupApi = (name) => '/groups/' + encodeURIComponent(name);
const memberLinks = (members) =>
  div(
    'row wrap',
    members.map((m) => link(m.repo + ' · v' + m.version, snapshotUrl(m.repo, m.version), 'btn')),
  );

async function groupsView() {
  const groups = await api('/groups');
  const cards = groups.map(({ preview, distribution }) => {
    const { repo, config } = distribution;
    return div(
      'row wrap spread account-row',
      div(
        'flex',
        div(
          'row wrap',
          link(repo, route(repo)),
          badge(formats[config.format]),
          mono('v' + config.version),
        ),
        small(
          tr('Pinned members ') +
            preview.input.members.length +
            tr(' · Combined entries ') +
            preview.choices.length +
            localized('', '개'),
        ),
        preview.input.live_proxy && badge(tr('Live Maven proxy · ') + preview.input.live_proxy),
        badge(
          preview.input.write_target
            ? tr('Write target · ') + preview.input.write_target
            : tr('Read only'),
          'subtle',
        ),
        mono(publicBase(config)),
      ),
      link(tr('Installation'), distributionRoute(repo), 'btn'),
    );
  });
  return [
    title(
      tr('Repository groups'),
      link(tr('Create group'), groupsUrl + '/new', 'btn primary'),
      tr('Serve pinned member versions at one URL. Group uploads go to the configured write target.'),
    ),
    groups.length
      ? div('panel', cards)
      : empty(
          'box',
          tr('No groups yet'),
          tr('Select at least two pinned members of the same format or one live Maven proxy.'),
        ),
  ];
}

function choiceRows(choices, changePreference) {
  const rows = div('panel');
  const more = btn(tr('More entries'), next);
  let index = 0;
  // Unresolved choices must remain discoverable even for large package sets.
  const ordered = [...choices].sort((a, b) => Boolean(a.selected) - Boolean(b.selected));
  function next() {
    const end = Math.min(index + 30, ordered.length);
    for (; index < end; index++) {
      const item = ordered[index];
      const conflict = new Set(item.candidates.map((c) => c.file.sha256)).size > 1;
      const origins = item.candidates.map((origin) =>
        div(
          'row spread wrap origin',
          div(
            'flex',
            link(origin.repo + ' · v' + origin.version, snapshotUrl(origin.repo, origin.version)),
            div('mono', origin.file.path),
            small(bytes(origin.file.size)),
            mono(origin.file.sha256),
          ),
        ),
      );
      const note = !item.selected
        ? badge(tr('Select source'), 'delete')
        : conflict
          ? badge(tr('Preferred source · ') + item.selected.repo, 'edit')
          : item.candidates.length > 1
            ? badge(tr('Identical content combined'))
            : badge(item.selected.repo, 'subtle');
      const identity = [item.package, item.version, item.architecture].filter(Boolean).join(' · ');
      const row = div(
        'stack account-row',
        div('row wrap spread', who(identity), note),
        item.path && item.path !== item.package && mono(item.path),
      );
      if (changePreference && conflict) {
        const repos = [...new Set(item.candidates.map((c) => c.repo))];
        const pick = select(tr('Preferred source ') + identity, [
          ['', tr('Choose source')],
          ...repos.map((name) => [name, name]),
        ]);
        pick.value = item.preferred || '';
        pick.props.onChange = () => changePreference(item.package, pick.value);
        row.add(field(tr('Preferred source ') + identity, pick));
      }
      row.add(
        el(
          'details',
          { open: !item.selected },
          el('summary', {}, tr('Source ') + origins.length + tr(' · Paths and SHA-256')),
          origins,
        ),
      );
      rows.add(row);
    }
    if (index === ordered.length) more.remove();
  }
  const result = div('stack', rows, more);
  next();
  return result;
}

function publishGroup(preview) {
  const { name, config, members, preferred } = preview.input;
  const agree = el('input', { type: 'checkbox', required: true });
  const fields = [
    div('row wrap', who(name), badge(formats[config.format]), mono('v' + (config.version + 1))),
    div('box', small(tr('Public URL')), mono(publicBase(config))),
    small(
      tr('Combined entries ') +
        preview.choices.length +
        tr(' · Preferred sources ') +
        preferred.length +
        localized('', '건'),
    ),
    liveProxyNote(preview.input.live_proxy),
    preview.input.write_target && badge(tr('Write target · ') + preview.input.write_target),
    div(
      'row wrap',
      members.map((m) => badge(m.repo + ' · v' + m.version, 'subtle')),
    ),
    registryInfo[config.format] &&
      small(tr('Make selected originals and the new index public. ') + groupPathHint()),
    registryInfo[config.format] &&
      preferred.length > 0 &&
      div(
        'box',
        el('h3', {}, tr('Preferred source')),
        preferred.map((rule) => div('mono', rule.package + ' → ' + rule.repo)),
      ),
    config.key && div('', small(tr('Signing keys')), mono(config.key)),
    ...keyAddresses(config).map(([label, value]) => div('', small(label), mono(value))),
    check(tr('Allow public reads without signing in.'), agree),
  ];
  editor(
    'groups-publishGroup',
    tr('Publish group publicly'),
    fields,
    tr('Publish group'),
    () => api('/groups', preview.input),
    (group) => {
      dialog.close();
      location.hash = route(group.distribution.repo);
      notice(tr('Group v') + group.distribution.config.version + tr(' Published'));
    },
  );
}

function pinControls(available, pins = [], onChange = () => {}) {
  return available.map((r) => {
    const pinned = pins.find((m) => m.repo === r.name);
    const use = el('input', { type: 'checkbox', checked: Boolean(pinned) });
    const version = el('input', {
      type: 'number',
      min: 1,
      max: r.head,
      value: pinned?.version ?? r.head,
      required: true,
      disabled: !pinned,
      'aria-label': r.name + tr(' Member versions'),
    });
    use.props.onChange = () => {
      version.props.disabled = !use.checked;
      onChange();
    };
    const row = div(
      'row spread account-row',
      div('flex', check(r.name, use), small(tr('Current v') + r.head)),
      version,
    );
    return { repo: r.name, use, version, row };
  });
}
const selectedPins = (members) =>
  members.filter((m) => m.use.checked).map((m) => ({ repo: m.repo, version: m.version.valueAsNumber }));

async function groupEditor(repos, current, start) {
  const prior = current?.preview.input;
  const base = current?.distribution.config.version || 0;
  const heading = title(
    prior ? prior.name + tr(' · New version') : tr('Create group'),
    link(tr('Group list'), groupsUrl, 'btn'),
    tr('Use pinned member versions. Maven can also use a live proxy.'),
  );
  const available = repos.filter((r) => !r.group && r.head > 0);
  const origins = await api('/sources');
  const hosted = available.filter((r) => !origins.some(({ input }) => input.name === r.name));
  const writer = select(tr('Write target'), [
    ['', tr('Read only')],
    ...hosted.map((r) => [r.name, r.name]),
  ]);
  writer.props.required = false;
  writer.value = prior?.write_target || '';
  const proxies = origins.filter(
    ({ input }) => input.mode === 'proxy' && input.config.format === 'maven',
  );
  const proxy = select(tr('Live Maven proxy'), [
    ['', tr('Disabled')],
    ...proxies.map(({ input }) => [input.name, input.name]),
  ]);
  proxy.props.required = false;
  proxy.value = prior?.live_proxy || '';
  const live = div(
    'stack',
    field(tr('Live Maven proxy'), proxy),
    small(tr('Use one proxy alone or with up to 31 pinned members. Pinned files take precedence.')),
  );
  if (available.length < 2 && !proxies.length)
    return [
      heading,
      empty(
        'box',
        tr('Too few repositories'),
        tr('Two pinned members or one live Maven proxy required.'),
        link(tr('All repositories'), '#/', 'btn'),
      ),
    ];
  const name = el('input', {
    value: prior?.name || start?.name || '',
    readonly: Boolean(prior),
    required: true,
    placeholder: 'release-all',
    maxlength: 64,
  });
  const members = pinControls(available, prior?.members, updatePreferred);
  const preferred = new Map((prior?.preferred || []).map((p) => [p.package, p.repo]));
  const policies = div('stack');
  const controls = div(
    'stack',
    field(tr('Group name'), name),
    el('h3', {}, tr('Member repositories and versions')),
    small(tr('Select 2–32 pinned members. Groups and repositories requiring approval are excluded.')),
    div(
      'panel members',
      members.map((m) => m.row),
    ),
    field(tr('Write target'), writer),
    small(tr('Route group uploads to the selected pinned member. APT and RPM are read only.')),
    policies,
  );
  const output = div('stack');
  let epoch = 0;
  let form;
  function invalidate() {
    epoch++;
    output.set();
  }
  function updatePreferred() {
    const items = [...preferred].map(([pkg, repo]) =>
      div(
        'row wrap spread',
        mono(pkg + ' → ' + repo),
        btn(tr('Clear preference'), () => {
          preferred.delete(pkg);
          updatePreferred();
          invalidate();
        }),
      ),
    );
    policies.set(...(items.length ? [el('h3', {}, tr('Preferred source')), ...items] : []));
  }
  function bind(prefix, node) {
    form = node;
    let custom = Boolean(prior);
    prefix.props.onInput = () => {
      custom = true;
    };
    name.props.onInput = () => {
      if (!custom) prefix.value = name.value;
    };
  }
  function changePreference(pkg, repo) {
    if (repo) preferred.set(pkg, repo);
    else preferred.delete(pkg);
    invalidate();
    updatePreferred();
    nextTick(() => form.element?.requestSubmit());
  }
  async function review(config) {
    invalidate();
    const request = epoch;
    const selected = selectedPins(members);
    const fallback = config.format === 'maven' && proxy.value;
    if (fallback && (selected.length > 31 || selected.some((m) => m.repo === fallback))) {
      throw new Error(tr('Select a live proxy and up to 31 other pinned members.'));
    }
    if (!fallback && (selected.length < 2 || selected.length > 32))
      throw new Error(tr('Select 2–32 members.'));
    if (!prior && repos.some((r) => r.name === name.value))
      throw new Error(tr('Repository name already in use.'));
    const rules = Array.from(preferred, ([pkg, repo]) => ({ package: pkg, repo }));
    if (rules.some((rule) => !selected.some((m) => m.repo === rule.repo))) {
      throw new Error(tr('Clear preferences for excluded members.'));
    }
    const input = { name: name.value, members: selected, preferred: rules, config };
    if (writer.value) {
      if (['deb', 'rpm'].includes(config.format))
        throw new Error(tr('Select read only for APT and RPM.'));
      if (!selected.some((m) => m.repo === writer.value))
        throw new Error(tr('Select a pinned member as the write target.'));
      input.write_target = writer.value;
    }
    if (fallback) input.live_proxy = fallback;
    const preview = await api('/groups/preview', input);
    if (!form.active || epoch !== request) return;
    const missingKey =
      config.format === 'terraform' &&
      !config.key &&
      preview.choices.some((choice) => choice.package.startsWith('providers/'));
    const message = preview.conflicts
      ? tr('Conflicts ') +
        preview.conflicts +
        tr(' · Choose a source for each conflict to compare again.')
      : tr('No conflicts · ') + preview.choices.length + tr(' entries');
    const summary = el('h3', { tabindex: '-1', role: 'status' }, message);
    output.set(
      div(
        'row spread wrap',
        summary,
        !preview.conflicts &&
          !missingKey &&
          btn(tr('Review public group'), () => publishGroup(preview), 'primary'),
      ),
      ...(input.write_target ? [badge(tr('Write target · ') + input.write_target)] : []),
      ...(input.live_proxy ? [liveProxyNote(input.live_proxy)] : []),
      ...(missingKey
        ? [div('error', tr('Terraform provider files found. Choose a signing key and preview again.'))]
        : []),
      small(
        registryInfo[config.format]
          ? groupPathHint()
          : tr('Source preferences apply to the entire package name or path.'),
      ),
      choiceRows(preview.choices, changePreference),
    );
    summary.focus();
  }
  updatePreferred();
  const keys = await api('/keys');
  const config = distributionForm(prior?.name || start?.name || '', base, prior?.config, keys, {
    initial: start?.format,
    controls,
    bind,
    invalidate,
    review,
    live: proxies.length ? live : null,
  });
  return [heading, div('stack', config, output)];
}

async function groupView({ name, head, profile }, [page = 'files', number], repos) {
  const version = page === 'published' || number == null ? head : Number(number);
  const body = div('stack');
  const tabs = div('tabs');
  const pages = {
    files: tr('Configuration history'),
    distribution: tr('Installation'),
    edit: tr('Publish new version'),
  };
  if (profile?.published && profile.published !== 'oci') {
    pages.published = localized('Published files', '배포 파일');
    pages.settings = tr('Settings');
  }
  for (const [key, label] of Object.entries(pages)) {
    tabs.add(
      el('a', { href: route(name, '/' + key), 'aria-current': page === key ? 'page' : null }, label),
    );
  }
  const fork = btn(tr('Fork'), () => forkRepo({ name, head }, version, false));
  showFrame(
    name,
    title(name, div('row', badge(tr('Public v') + head), fork), tr('Group · Public distribution')),
    tabs,
    body,
  );
  if (page === 'settings' && pages.settings) return body.add(preferences(profile));
  if (page === 'published' && pages.published) return publishedView({ name, profile }, body);
  if (!Number.isSafeInteger(version) || version < 1 || version > head)
    throw new Error(tr('Check the group version.'));
  const current = await api(groupApi(name) + query({ version }));
  if (page === 'edit' && version === head) {
    body.add(...(await groupEditor(repos, current)));
    return;
  }
  const { preview, distribution } = current;
  const target = preview.input.write_target;
  if (version < head) {
    body.add(
      small(
        tr('Cannot upload to an earlier version.') +
          (target ? tr(' Previous write target · ') + target : ''),
      ),
    );
  } else if (target) {
    const { repositories } = await api('/people');
    const item = repositories.find((r) => r.repo === name && r.write_target === target);
    if (!item) throw new Error(tr('Group changed. Refresh the page.'));
    body.add(
      div(
        'box stack',
        small(repositoryStatus(item)),
        item.group_upload === 'ready' &&
          mono(
            'pkgpod group upload ' +
              name +
              ' --expected-version ' +
              head +
              ' --request-id CHANGE_ID --put PATH=LOCAL --public',
          ),
      ),
    );
  } else {
    body.add(
      small(
        tr(
          'Publish to a member first and combine pinned versions. Direct group uploads are unavailable.',
        ),
      ),
    );
  }
  if (page === 'distribution' && version === head) {
    const guide = await api(endpoint(name) + '/install');
    if (guide.distribution.generation !== distribution.generation)
      throw new Error(tr('Group changed. Refresh the page.'));
    const entries = preview.choices.map((item) => ({ ...item.selected.file, path: item.path }));
    body.add(
      div(
        'card distribution',
        await distributionGuide(guide, head, entries, false, preview.input.live_proxy),
      ),
    );
    return;
  }
  const input = el('input', { type: 'number', min: 1, max: head, value: version, required: true });
  const history = el(
    'form',
    { class: 'row wrap controls' },
    field(tr('Group version'), input),
    el('button', {}, tr('Look up')),
    version > 1 && link(tr('Previous version'), snapshotUrl(name, version - 1), 'btn'),
    version < head && link(tr('Current version'), route(name), 'btn'),
  );
  history.props.onSubmit = (event) => {
    event.preventDefault();
    location.hash = snapshotUrl(name, input.valueAsNumber);
  };
  body.add(
    history,
    div(
      'card',
      div(
        'row wrap spread',
        el('h3', {}, formats[distribution.config.format] + tr(' · Group v') + version),
        small(when(distribution.created_at)),
      ),
      version === head
        ? addressRow(tr('Public URL'), publicBase(distribution.config))
        : small(tr('Historical configuration. The public URL serves the current version.')),
      registryInfo[distribution.config.format] &&
        small(tr('Combined by input path · ') + groupPathHint()),
      liveProxyNote(preview.input.live_proxy),
      memberLinks(preview.input.members),
    ),
    el('h3', {}, tr('Combined result ') + preview.choices.length + localized('', '개')),
    choiceRows(preview.choices),
  );
}

export { liveProxyNote, memberLinks, groupsView, pinControls, selectedPins, groupEditor, groupView };
