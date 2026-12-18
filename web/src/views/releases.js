// SPDX-License-Identifier: AGPL-3.0-only
import { accountUrl, editor, who, check, select, alertBox, accountPages } from './identity';
import { tr, localized } from './language';
import {
  endpoint,
  div,
  badge,
  small,
  bytes,
  mono,
  field,
  api,
  modal,
  when,
  copy,
  link,
  route,
  btn,
  dialog,
  snapshotUrl,
  empty,
  icon,
  query,
  fileInfo,
  download,
  explain,
  title,
  notice,
  refreshAfterDialog,
  navigate,
} from './app';
import { el } from './fields';
import { podNavigation } from './navigation';
import { memberLinks, pinControls, selectedPins } from './groups';
import { ociComponent } from './oci';

const releasesUrl = accountUrl('releases');
const channelsUrl = releasesUrl + '/channels';
const channelHint = () =>
  tr('A channel points to a bundle. Moving it preserves public distributions and download URLs.');
const mayShare = (access) => access?.maintain && !access.approval_required;
const sharesApi = (repo) => endpoint(repo) + '/shares';

function shareFile(repo, version, file) {
  const minutes = el('input', { type: 'number', required: true, min: 1, max: 10080, value: 60 });
  const agree = el('input', { type: 'checkbox', required: true });
  editor(
    'releases-shareFile',
    tr('Create share link'),
    [
      div('row wrap', who(repo), badge('v' + version), small(bytes(file.size))),
      mono(file.path),
      field(tr('Lifetime (minutes)'), minutes),
      small(tr('Share a single file in this version for one minute to seven days.')),
      check(tr('Anyone with the link can download without signing in.'), agree),
    ],
    tr('Issue link'),
    () => api(sharesApi(repo), { version, path: file.path, ttl: minutes.valueAsNumber * 60 }),
    (result) => {
      // The server returns the public URL only on issuance. Keep it out of navigation history.
      const url = new URL(result.path, location.origin).href;
      const address = el('input', { value: url, readonly: true, 'aria-label': tr('Share URL') });
      address.props.onFocus = () => address.select();
      modal(
        'releases-shareFile2',
        tr('Link created'),
        div(
          'stack',
          mono(file.path),
          small(tr('Expires · ') + when(result.share.expires_at)),
          div('row', address, copy(tr('Copy share URL'), url)),
          small(tr('URL shown once. Revoke it at any time in Share links.')),
          div(
            'row wrap end',
            link(localized('Share links', '공유 링크 목록'), route(repo, '/shares'), 'btn'),
            btn(tr('Completed'), () => dialog.close(), 'primary'),
          ),
        ),
      );
      address.focus();
    },
  );
}

async function sharesView(repo, section, access) {
  const shares = await api(sharesApi(repo));
  function revoke(share) {
    editor(
      'releases-revoke',
      tr('Revoke share link'),
      [
        div('row wrap', who(repo), badge('v' + share.version)),
        mono(share.file.path),
        small(tr('Link ID · ') + share.id),
        small(tr('Downloads from this URL will stop.')),
      ],
      tr('Revoke link'),
      () => api(sharesApi(repo) + '/' + share.id, undefined, 'DELETE'),
    );
  }
  const rows = shares.map((share) =>
    div(
      'row wrap spread account-row',
      div(
        'flex',
        div(
          'row wrap',
          link('v' + share.version, snapshotUrl(repo, share.version)),
          who(share.file.path),
        ),
        small(share.owner + tr(' · Expires ') + when(share.expires_at)),
        small(tr('Link ID · ') + share.id),
      ),
      btn(tr('Revoke'), () => revoke(share), 'danger'),
    ),
  );
  section.set(
    div(
      'stack',
      div(
        'row spread wrap',
        el('h3', {}, tr('Share links ') + rows.length + localized('', '개')),
        mayShare(access) && link(tr('Select files'), route(repo), 'btn'),
      ),
      small(
        mayShare(access)
          ? tr('Open file details to create a link. Copy the URL when issued.')
          : tr(
              'Approval requirements suspend link creation and use. You can still revoke existing links.',
            ),
      ),
      rows.length
        ? div('panel', rows)
        : empty('file', tr('No share links'), tr('Expired and revoked links are hidden.')),
    ),
  );
}

function globalSearch(repos) {
  const term = el('input', {
    type: 'search',
    id: 'filter',
    required: true,
    placeholder: tr('File path or SHA-256 prefix'),
  });
  const mode = select(tr('Search mode'), [
    ['contains', tr('Substring or SHA-256 prefix')],
    ['exact', tr('Exact path · Case sensitive')],
    ['prefix', tr('Path prefix · Case sensitive')],
  ]);
  mode.props.onChange = () => {
    term.props.placeholder =
      mode.value === 'contains' ? tr('File path or SHA-256 prefix') : tr('Repository-relative path');
  };
  const repo = select(tr('Repository to search'), [
    ['', tr('All repositories')],
    ...repos.map((r) => [r.name, r.name]),
  ]);
  repo.props.required = false;
  const version = el('input', {
    type: 'number',
    min: 1,
    placeholder: tr('Current version'),
    disabled: true,
  });
  const limit = el('input', { type: 'number', min: 1, max: 500, value: 100, required: true });
  const submit = el('button', { class: 'primary' }, icon('search'), tr('Search'));
  const error = alertBox();
  const output = div('stack');
  const form = el(
    'form',
    { class: 'card distribution' },
    div('row', term, submit),
    div(
      'dist-fields',
      field(tr('Search mode'), mode),
      field(tr('Repository to search'), repo),
      field(tr('Version to search'), version),
      field(tr('Result limit'), limit),
    ),
    error,
  );
  term.props['aria-label'] = tr('Query');
  repo.props.onChange = () => {
    const selected = repos.find((r) => r.name === repo.value);
    version.value = '';
    version.props.disabled = !selected?.head;
    version.props.max = selected?.head ?? 0;
    version.props.placeholder = selected
      ? tr('Current v') + selected.head
      : tr('Choose a repository first');
  };
  let request = 0;
  form.props.onInput = () => {
    request++;
    error.text = '';
    output.set();
  };
  form.props.onSubmit = async (event) => {
    event.preventDefault();
    const seq = ++request;
    const params = {
      q: mode.value === 'contains' ? term.value.trim() : term.value,
      mode: mode.value,
      limit: limit.valueAsNumber,
    };
    if (!params.q) {
      error.text = tr('Enter a query.');
      return;
    }
    if (repo.value) params.repo = repo.value;
    if (params.repo && version.value) params.version = version.valueAsNumber;
    output.set(small(tr('Searching…')));
    error.text = '';
    submit.props.disabled = true;
    try {
      const hits = await api('/search' + query(params));
      if (seq !== request || !form.active) return;
      const rows = hits.map((hit) => {
        const { repo, version, file } = hit;
        const details = btn(file.path, () => fileInfo(repo, file, version), 'text mono');
        details.props['data-entry'] = '';
        return div(
          'row account-row',
          div(
            'flex',
            div(
              'row wrap',
              link(repo + ' · v' + version, snapshotUrl(repo, version)),
              small(bytes(file.size)),
            ),
            details,
            mono(file.sha256),
          ),
          download(repo, file.path, version),
        );
      });
      const count =
        tr('Search results ') +
        hits.length +
        localized('', '건') +
        (hits.length === params.limit ? tr(' · Display limit reached') : '');
      output.set(
        el('h3', { role: 'status' }, count),
        hits.length
          ? div('panel', rows)
          : empty('search', tr(' No matching files'), tr('Try another query, repository or version.')),
      );
    } catch (err) {
      if (seq === request) {
        error.text = explain(err);
        output.set();
      }
    } finally {
      submit.props.disabled = false;
    }
  };
  return [
    title(tr('Search all'), null, tr('Search readable repositories by path or SHA-256 prefix.')),
    div('stack', form, podNavigation.searches(form, term, repo, version, limit), output),
  ];
}

function bundleInfo(bundle) {
  return div(
    'stack',
    div(
      'row wrap',
      who(bundle.name),
      badge(tr('Repository ') + bundle.pins.length + localized('', '개')),
      small(bundle.author + ' · ' + when(bundle.created_at)),
    ),
    memberLinks(bundle.pins),
    div(
      'row',
      div('flex', small(tr('Bundle SHA-256')), mono(bundle.digest)),
      copy(tr('Copy bundle hash'), bundle.digest),
    ),
  );
}

function bundleForm(repos) {
  const available = repos.filter((r) => r.head > 0);
  if (!available.length)
    return empty(
      'box',
      tr('No versions to pin'),
      localized('Publish files first.', '먼저 저장소에 파일을 게시하세요.'),
      link(tr('All repositories'), '#/', 'btn'),
    );
  const name = el('input', { required: true, maxlength: 64, placeholder: 'release-1.0' });
  const members = pinControls(available);
  const error = alertBox();
  const form = el(
    'form',
    { class: 'card distribution' },
    field(tr('Bundle name'), name),
    el('h3', {}, tr('Repositories and pinned versions')),
    small(
      tr(
        'Choose 1–32 repositories, including groups or upstreams. Exclude repositories requiring approval.',
      ),
    ),
    div(
      'panel members',
      members.map((m) => m.row),
    ),
    error,
    div('row end', el('button', { class: 'primary' }, tr('Review bundle'))),
  );
  form.props.onSubmit = (event) => {
    event.preventDefault();
    const pins = selectedPins(members);
    if (!pins.length || pins.length > 32) {
      error.text = tr('Select 1–32 repositories.');
      return;
    }
    error.text = '';
    const data = { name: name.value, pins };
    const state = el('div', { role: 'status', class: 'muted' });
    editor(
      'releases-bundleForm',
      tr('Create bundle'),
      [
        who(data.name),
        memberLinks(pins),
        small(
          tr('Bundle names and contents are immutable. Including proxy files fetches their originals.'),
        ),
        state,
      ],
      localized('Create bundle', '번들 생성'),
      async () => {
        state.text = tr('Checking files and computing the bundle hash.');
        try {
          return await api('/bundles', data);
        } finally {
          state.text = '';
        }
      },
      (created) => {
        dialog.close();
        location.hash = releasesUrl;
        notice(created.name + tr(' Bundle created.'));
      },
    );
  };
  return form;
}

function assignChannel(bundle, channels) {
  const target = select(tr('Channel to change'), [
    ['', tr('New channel')],
    ...channels.map((c) => [c.name, c.name]),
  ]);
  target.props.required = false;
  const name = el('input', { required: true, maxlength: 64, placeholder: 'stable' });
  const fieldName = field(tr('New channel name'), name);
  const summary = div('box');
  const evidence = div('stack');
  const outcomes = {
    pass: tr('Passed'),
    warn: tr('Warning'),
    hold: tr('On hold'),
    reject: tr('Rejected'),
    missing: tr('Missing'),
    error: tr('Check error'),
    expired: tr('Expired'),
  };
  let revision = 0;
  async function review() {
    const channel = target.value || name.value;
    const current = ++revision;
    evidence.set();
    if (!channel) return;
    try {
      const result = await api('/gates/evaluate', { channel, bundle: bundle.name });
      if (revision !== current) return;
      evidence.set(
        result.policy
          ? badge(tr('Check policy v') + result.policy + ' · ' + outcomes[result.decision])
          : small(tr('No required checks for this channel.')),
        ...result.checks.map(({ tool, outcome, detail }) =>
          div(
            'box',
            mono(tool.name + ' v' + tool.revision + ' · ' + outcomes[outcome]),
            detail && small(detail),
          ),
        ),
      );
    } catch (error) {
      if (revision === current)
        evidence.set(small(tr('Could not retrieve check results. ') + error.message));
    }
  }
  name.props.onInput = () => {
    revision++;
    evidence.set();
  };
  name.props.onChange = review;
  function update() {
    review();
    const current = channels.find((c) => c.name === target.value);
    fieldName.props.hidden = Boolean(current);
    name.props.disabled = Boolean(current);
    summary.set(
      current
        ? tr('Generation ') +
            current.generation +
            ' → ' +
            (current.generation + 1) +
            ' · ' +
            current.bundle.name +
            ' → ' +
            bundle.name
        : tr('First generation · ') + bundle.name,
    );
  }
  target.props.onChange = update;
  update();
  editor(
    'releases-update',
    tr('Set channel'),
    [
      field(tr('Channel to change'), target),
      fieldName,
      summary,
      evidence,
      memberLinks(bundle.pins),
      small(channelHint()),
    ],
    tr('Save channel'),
    () => {
      const current = channels.find((c) => c.name === target.value);
      const next = current?.name || name.value;
      if (!current && channels.some((c) => c.name === next))
        throw new Error(tr('Select an existing channel.'));
      return api(
        '/channels/' + encodeURIComponent(next),
        { base: current?.generation ?? 0, bundle: bundle.name },
        'PUT',
      );
    },
    (result) => {
      dialog.close();
      location.hash = channelsUrl;
      notice(
        result.name +
          tr(' · Generation ') +
          result.generation +
          tr(' Saved. Public distribution unchanged.'),
      );
    },
  );
}

function channelCard(channel) {
  const { name, generation } = channel;
  const number = el('input', {
    type: 'number',
    min: 1,
    max: generation,
    value: generation,
    required: true,
    'aria-label': name + tr(' Generation'),
  });
  const error = alertBox();
  const info = div('stack');
  const button = el('button', {}, tr('Look up'));
  const form = el(
    'form',
    { class: 'row wrap controls' },
    field(tr('Generation'), number),
    button,
    link(tr('Change from bundle'), releasesUrl, 'btn'),
  );
  function show(value) {
    info.set(
      div(
        'row wrap',
        badge(
          value.generation === generation
            ? tr('Current generation ') + generation
            : tr('Previous generations ') + value.generation,
          'edit',
        ),
        small(value.author + ' · ' + when(value.created_at)),
      ),
      bundleInfo(value.bundle),
    );
  }
  form.props.onSubmit = async (event) => {
    event.preventDefault();
    button.props.disabled = true;
    error.text = '';
    try {
      show(
        await api('/channels/' + encodeURIComponent(name) + query({ generation: number.valueAsNumber })),
      );
    } catch (err) {
      error.text = explain(err);
    } finally {
      button.props.disabled = false;
    }
  };
  show(channel);
  return div('card distribution', el('h3', {}, name), form, error, info);
}

async function releasesView(repos, action) {
  const tabs = div(
    'tabs',
    el('a', { href: releasesUrl, 'aria-current': !action ? 'page' : null }, tr('Bundles')),
    el(
      'a',
      { href: channelsUrl, 'aria-current': action === 'channels' ? 'page' : null },
      tr('Channels'),
    ),
  );
  const heading = title(
    tr('Releases'),
    action !== 'new' && link(tr('Create bundle'), releasesUrl + '/new', 'btn primary'),
    channelHint(),
  );
  if (action === 'new') return [heading, tabs, bundleForm(repos)];
  const channels = await api('/channels');
  if (action === 'channels')
    return [
      heading,
      tabs,
      channels.length
        ? div('stack', channels.map(channelCard))
        : empty(
            'box',
            tr('No channels yet'),
            tr('Set a channel from a bundle.'),
            link(tr('View bundles'), releasesUrl, 'btn'),
          ),
    ];
  const bundles = await api('/bundles');
  const cards = bundles.map((bundle) =>
    div(
      'card distribution',
      bundleInfo(bundle),
      div(
        'row wrap spread',
        div(
          'row wrap',
          channels.filter((c) => c.bundle.name === bundle.name).map((c) => badge(c.name)),
        ),
        btn(tr('Set channel'), () => assignChannel(bundle, channels)),
      ),
    ),
  );
  return [
    heading,
    tabs,
    bundles.length
      ? div('stack', cards)
      : empty(
          'box',
          tr('No bundles yet'),
          tr('Collect pinned versions from multiple repositories into one bundle.'),
        ),
  ];
}

// Generate copyable YAML locally. The console never sends data to GitHub.
function githubView({ name, head }, section, session) {
  const choices = [
    ['release', tr('Back up a GitHub Release')],
    ['deb', tr('Publish release DEBs')],
    ['rpm', tr('Publish release RPMs')],
    ['files', tr('Publish workspace files')],
    ['parallel', tr('Publish two jobs as one version')],
  ];
  if (ociComponent(name)) choices.push(['ghcr', tr('Back up GHCR image')]);
  const mode = select(tr('Job type'), choices);
  const commit = el('input', {
    required: true,
    pattern: '[a-f0-9]{40}',
    maxlength: 40,
    placeholder: tr('Reviewed pkgpod Action commit SHA (40 characters)'),
  });
  const required = el('textarea', { rows: 3, placeholder: 'dist/*.deb' });
  const optional = el('textarea', { rows: 2, placeholder: 'dist/*.debug' });
  const paths = ['amd64', 'arm64'].map((arch) => el('input', { placeholder: 'dist/app-' + arch }));
  const parallel = div(
    'stack',
    field(tr('Required amd64 file'), paths[0]),
    field(tr('Required arm64 file'), paths[1]),
  );
  const patterns = div(
    'stack',
    field(tr('Required patterns'), required),
    field(tr('Optional patterns'), optional),
    small(tr(' One pattern per line. Each required pattern must match at least one file.')),
  );
  const hint = small('');
  const error = alertBox();
  const result = div('stack');
  const form = el(
    'form',
    { class: 'card stack' },
    field(tr('Job type'), mode),
    hint,
    field(tr('Action commit SHA'), commit),
    patterns,
    parallel,
    error,
    div('row', el('button', { class: 'primary' }, tr('Preview YAML'))),
  );
  function refresh() {
    parallel.props.hidden = mode.value !== 'parallel';
    for (const path of paths) path.props.required = !parallel.props.hidden;
    patterns.props.hidden = mode.value !== 'files';
    required.props.required = !patterns.props.hidden;
    hint.text = {
      parallel: tr(
        'Enter two exact paths. The example checks out files. Add any build steps before publication in each job. Provenance JSON is published too.',
      ),
      files: tr('Append this step to the existing job after the build.'),
      release: tr(
        'Run manually with a release tag. Verify assets and GitHub SHA-256 values before saving one version.',
      ),
      deb: tr('Add DEBs to pool/main/. Sign and distribute separately.'),
      rpm: tr('Add RPMs to Packages/. Sign and distribute separately.'),
      ghcr: tr(
        'Requires ORAS with GHCR read access. Supply source image, reviewed digest and target path. Tags stay unchanged.',
      ),
    }[mode.value];
    result.set();
    error.text = '';
  }
  form.props.onInput = refresh;
  mode.props.onChange = refresh;
  refresh();
  function previewYaml(yaml, workflow) {
    const preview = el('textarea', {
      readonly: true,
      rows: Math.min(24, yaml.split('\n').length),
      class: 'mono',
      'aria-label': tr('Generated YAML'),
    });
    preview.value = yaml;
    result.set(
      div(
        'card stack',
        div(
          'row spread',
          el('h3', {}, workflow ? tr('Workflow file') : tr('Publish step')),
          copy(tr('Copy YAML'), yaml),
        ),
        preview,
        small(tr('Review and apply in GitHub.')),
      ),
    );
  }
  form.props.onSubmit = (event) => {
    event.preventDefault();
    const image = mode.value === 'ghcr';
    const combined = mode.value === 'parallel';
    if (
      combined &&
      (paths[0].value === paths[1].value ||
        paths.some(
          (p) =>
            !p.value.trim() ||
            p.value.startsWith('.pkgpod/') ||
            /[\\*?[\]]|\$\{\{/.test(p.value) ||
            p.value.split('/').some((v) => !v || v === '.' || v === '..'),
        ))
    ) {
      error.text = tr('Enter two distinct relative file paths.');
      return;
    }
    const release = !image && mode.value !== 'files';
    // A reviewed SHA is required even if the selected project tracks a branch.
    if (!/^[a-f0-9]{40}$/.test(commit.value)) return;
    if (combined)
      return previewYaml(
        buildWorkflow(
          name,
          head,
          commit.value,
          paths.map((p) => p.value),
        ),
        true,
      );
    const lines = [];
    if (release || image) {
      const inputs = image
        ? [
            ['source', 'Source image (ghcr.io/owner/image)'],
            ['digest', 'Reviewed SHA-256 root digest'],
            ['target', 'Destination image path within the repository'],
          ]
        : [
            ['tag', 'Published GitHub release tag'],
            ['base', 'Reviewed pkgpod repository version'],
          ];
      lines.push(
        image ? 'name: Back up GHCR image' : 'name: Back up GitHub Release',
        'on:',
        '  workflow_dispatch:',
        '    inputs:',
      );
      for (const [id, label] of inputs) {
        lines.push(
          '      ' + id + ':',
          '        description: ' + label,
          '        required: true',
          '        type: string',
        );
        if (id === 'base') lines.push("        default: '" + head + "'");
      }
      lines.push(
        'permissions:',
        '  contents: read',
        'jobs:',
        '  backup:',
        '    runs-on: self-hosted',
        '    steps:',
      );
    }
    const prefix = lines.length ? '      ' : '';
    const step = [
      '- uses: shinys000114/pkgpod@' + commit.value,
      '  env:',
      '    PKGPOD_TOKEN: ${{ secrets.PKGPOD_TOKEN }}',
    ];
    if (release) step.push('    GH_TOKEN: ${{ github.token }}');
    step.push('  with:', '    url: ${{ vars.PKGPOD_SERVER }}', "    repository: '" + name + "'");
    if (!image)
      step.push('    expected-version: ' + (release ? '${{ inputs.base }}' : "'" + head + "'"));
    if (image)
      step.push(
        '    mode: ghcr',
        '    ghcr-image: ${{ inputs.source }}',
        '    image-digest: ${{ inputs.digest }}',
        '    target-image: ${{ inputs.target }}',
      );
    else if (release)
      step.push(
        '    mode: release',
        '    release-tag: ${{ inputs.tag }}',
        '    release-format: ' + (mode.value === 'release' ? 'files' : mode.value),
      );
    else {
      if (
        !required.value.trim() ||
        [required, optional].some((node) => /\$\{\{|[\t\r]/.test(node.value))
      ) {
        error.text = tr('Enter a required pattern without GitHub expressions or tabs.');
        return;
      }
      if ([required, optional].some((node) => node.value.split('\n').some((v) => v && v.trim() !== v))) {
        error.text = tr('Remove surrounding spaces from each pattern.');
        return;
      }
      for (const [key, node] of [
        ['required', required],
        ['optional', optional],
      ]) {
        if (node.value)
          step.push(
            '    ' + key + '-files: |',
            ...node.value
              .split('\n')
              .filter(Boolean)
              .map((v) => '      ' + v),
          );
      }
    }
    previewYaml([...lines, ...step.map((line) => prefix + line)].join('\n') + '\n', lines.length > 0);
  };
  section.set(
    div(
      'stack',
      el('h2', {}, tr('Connect GitHub Actions')),
      div(
        'card stack',
        el('strong', {}, name + tr(' · Base v') + head),
        mono('PKGPOD_SERVER = ' + location.origin),
        small(
          tr(
            'Set the admin URL in a GitHub variable and a repository publish token in the PKGPOD_TOKEN secret. Public URLs stay unchanged.',
          ),
        ),
        small(
          tr(
            'Use a Linux runner with server access, pkgpod CLI and Python 3.9+. Release backup also needs gh.',
          ),
        ),
      ),
      githubPreflight(name, head, session),
      form,
      result,
    ),
  );
}

// Provenance is a CI declaration, checked against the pinned Files version.
// Never treat an arbitrary file in this namespace as a GitHub attestation.
async function githubBuildInfo(repo, job, container, selected) {
  const path = '.pkgpod/builds/' + job.request_id + '.json';
  const version = job.version;
  const exact = async (q) =>
    (await api(endpoint(repo) + '/files' + query({ version, q, mode: 'exact', limit: 1 }))).files.find(
      (f) => f.path === q,
    );
  const record = await exact(path);
  if (!record || record.size > 96 * 1024) return;
  const doc = await api(endpoint(repo) + '/download' + query({ path, version }));
  const { source, base, parts, repository } = doc.plan;
  if (
    doc.format !== 'pkgpod-github-build-v1' ||
    repository !== repo ||
    base + 1 !== version ||
    !/^[A-Za-z0-9_-]+\/[A-Za-z0-9_.-]+$/.test(source.repository) ||
    !/^\d+$/.test(source.run_id) ||
    !/^[a-f0-9]{40}$/.test(source.sha)
  )
    return;
  const declared = new Set(doc.receipts.flatMap((r) => r.files.map((f) => f.path)));
  if (selected && !declared.has(selected)) return;
  const files = new Map();
  if (declared.size <= 32) {
    for (const q of declared) files.set(q, await exact(q));
  } else {
    let after;
    while (files.size < declared.size) {
      const page = await api(
        endpoint(repo) + '/files' + query({ version, limit: 500, ...(after ? { after } : {}) }),
      );
      for (const f of page.files) if (declared.has(f.path)) files.set(f.path, f);
      if (page.files.length < 500) break;
      after = page.files.at(-1).path;
    }
  }
  const pending = new Set(Object.keys(parts));
  const rows = [];
  for (const receipt of doc.receipts) {
    if (!pending.delete(receipt.part)) return;
    const seen = new Set();
    for (const item of receipt.files) {
      const file = files.get(item.path);
      if (!file || item.sha256 !== file.sha256 || item.size !== file.size) return;
      seen.add(item.path);
    }
    if (parts[receipt.part].required.some((name) => !seen.has(name))) return;
    rows.push(
      div(
        'panel stack',
        div(
          'row wrap',
          who(receipt.part),
          badge(receipt.files.length + localized('', '개')),
          small(receipt.job + tr(' · Attempts ') + receipt.attempt),
        ),
        small([receipt.os, receipt.arch].filter(Boolean).join(' · ')),
        ...receipt.files.map((item) =>
          div(
            'row',
            div('flex', mono(item.path), small(item.sha256)),
            download(repo, item.path, version),
          ),
        ),
        receipt.skipped.length > 0 &&
          small(tr('Missing optional files · ') + receipt.skipped.join(', ')),
      ),
    );
  }
  if (pending.size) return;
  const run = 'https://github.com/' + source.repository + '/actions/runs/' + source.run_id;
  container.add(
    div(
      'card stack',
      el('h3', {}, tr('GitHub build provenance')),
      small(
        tr(
          'CI reported sizes and digests match the published files. Verify GitHub attestations separately.',
        ),
      ),
      div(
        'row wrap',
        who(source.repository),
        link(tr('Run #') + source.run_id, run),
        download(repo, path, version),
      ),
      small(source.workflow + ' · ' + source.event_name + ' · ' + source.ref),
      mono(source.sha),
      ...rows,
    ),
  );
}

function buildWorkflow(name, head, commit, paths) {
  const action = 'shinys000114/pkgpod@' + commit;
  const lines = [
    'name: Publish a coordinated build',
    'on: workflow_dispatch',
    'permissions:',
    '  contents: read',
    'jobs:',
  ];
  function job(id, needs, output, mode, inputs) {
    lines.push('  ' + id + ':', '    runs-on: self-hosted');
    if (needs.length) lines.push('    needs: [' + needs.join(', ') + ']');
    lines.push(
      '    outputs:',
      '      ' + output + ': ${{ steps.pub.outputs.' + output + ' }}',
      '    steps:',
    );
    if (mode === 'stage')
      lines.push(
        '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
        '        with:',
        '          persist-credentials: false',
        '      # Build the selected file here if needed.',
      );
    lines.push(
      '      - uses: ' + action,
      '        id: pub',
      '        env:',
      '          PKGPOD_TOKEN: ${{ secrets.PKGPOD_TOKEN }}',
      '        with:',
      '          mode: ' + mode,
      '          url: ${{ vars.PKGPOD_SERVER }}',
      "          repository: '" + name + "'",
      ...inputs.map((line) => '          ' + line),
    );
  }
  const parts = { amd64: { required: [paths[0]] }, arm64: { required: [paths[1]] } };
  job('prepare', [], 'plan', 'prepare', [
    "expected-version: '" + head + "'",
    'build-parts: |',
    '  ' + JSON.stringify(parts),
  ]);
  const plan = 'build-plan: ${{ needs.prepare.outputs.plan }}';
  for (const id of Object.keys(parts))
    job(id, ['prepare'], 'receipt', 'stage', [plan, 'build-part: ' + id]);
  job('publish', ['prepare', 'amd64', 'arm64'], 'version', 'finalize', [
    plan,
    'build-receipts: |',
    '  ${{ needs.amd64.outputs.receipt }}',
    '  ${{ needs.arm64.outputs.receipt }}',
  ]);
  return lines.join('\n') + '\n';
}

function issueFileRequest(repo) {
  const title = el('input', { required: true, maxlength: 128, autofocus: true });
  const description = el('textarea', { maxlength: 2048 });
  const directory = el('input', { required: true, value: 'incoming' });
  const recipient = el('input', { placeholder: tr('Blank allows anyone with the link') });
  const number = (max, value) => el('input', { type: 'number', required: true, min: 1, max, value });
  const ttl = number(43200, 1440);
  const retain = number(30, 7);
  const count = number(1000, 10);
  const each = number(256, 25);
  const total = number(256000, 100);
  editor(
    'releases-issueFileRequest',
    tr('Create file request'),
    [
      field(tr('Request name'), title),
      field(tr('Submission instructions'), description),
      field(tr('Destination directory'), directory),
      field(tr('Submitter account'), recipient),
      div(
        'row wrap',
        field(tr('Deadline (minutes)'), ttl),
        field(tr('Retention after closure (days)'), retain),
      ),
      div(
        'row wrap',
        field(tr('Maximum files'), count),
        field(tr('MiB per file'), each),
        field(tr('Total MiB'), total),
      ),
      small(
        tr(
          'Incomplete and rejected files count toward limits. Set total capacity at least as high as the per-file limit.',
        ),
      ),
    ],
    tr('Issue link'),
    () =>
      api(endpoint(repo) + '/requests', {
        title: title.value,
        description: description.value,
        directory: directory.value,
        recipient: recipient.value.trim() || null,
        ttl: ttl.valueAsNumber * 60,
        retain_seconds: retain.valueAsNumber * 86400,
        max_files: count.valueAsNumber,
        max_file_bytes: each.valueAsNumber * 1048576,
        max_total_bytes: total.valueAsNumber * 1048576,
      }),
    (result) => {
      const url = new URL(result.path, location.origin).href;
      const address = el('input', { value: url, readonly: true, 'aria-label': tr('Submission URL') });
      address.props.onFocus = () => address.select();
      modal(
        'releases-issueFileRequest2',
        tr('File request created'),
        div(
          'stack',
          small(tr('Copy this one-time URL and send it directly to the submitter.')),
          div('row', address, copy(tr('Copy submission URL'), url)),
          small(tr('Closes · ') + when(result.request.expires_at)),
          btn(
            tr('View submissions'),
            () => {
              dialog.close();
              location.hash = route(repo, '/requests/' + result.request.id);
            },
            'primary',
          ),
        ),
      );
      address.focus();
      refreshAfterDialog();
    },
  );
}

async function requestsView(repo, section, id) {
  const url = endpoint(repo) + '/requests';
  const path = route(repo, '/requests');
  const summary = (r) => [
    div(
      'row wrap',
      badge(
        r.accepting
          ? localized('Open', '접수 중')
          : r.closed_at
            ? tr('Closed')
            : localized('Expired', '기한 만료'),
      ),
      badge(tr('Pending review ') + r.pending + localized(' · ', '건 · ') + bytes(r.pending_bytes)),
    ),
    small(
      tr('Reserved ') +
        r.reserved +
        ' / ' +
        r.input.max_files +
        localized(' · ', '건 · ') +
        bytes(r.reserved_bytes) +
        ' / ' +
        bytes(r.input.max_total_bytes),
    ),
    small(
      tr('Close ') +
        when(r.closed_at || r.expires_at) +
        ' · ' +
        (r.input.recipient || tr('Link holder')),
    ),
  ];
  if (!id) {
    const requests = await api(url);
    const create = btn(tr('Create file request'), () => issueFileRequest(repo), 'primary');
    create.props.id = 'issue-request';
    section.set(
      div(
        'stack',
        div(
          'row wrap spread',
          el('h3', {}, tr('File request ') + requests.length + localized('', '개')),
          create,
        ),
        small(tr('Submissions require approval before publication.')),
        ...requests.map((r) => div('card stack', link(r.input.title, path + '/' + r.id), ...summary(r))),
      ),
    );
    return;
  }
  const root = url + '/' + encodeURIComponent(id);
  const { request, head, submissions } = await api(root);
  const selected = new Set();
  const message = alertBox();
  const policy = {
    ok: tr('Passed'),
    path_conflict: tr('Path conflict'),
    file_too_large: tr('Repository capacity exceeded'),
  };
  const state = {
    pending: tr('Pending review'),
    approved: tr('Published'),
    rejected: tr('Reject'),
    expired: tr('Retention expired'),
    uploading: tr('Incomplete'),
  };
  function decide(approve) {
    const items = submissions.filter((item) => selected.has(item.id));
    if (!items.length) {
      message.text = tr('Select pending files.');
      return;
    }
    if (approve && items.some((item) => item.policy !== 'ok')) {
      message.text = tr('Check paths and policy results.');
      return;
    }
    const op = { request_id: crypto.randomUUID(), approve, base: head, ids: [...selected] };
    editor(
      'releases-decide',
      approve ? tr('Approve selected files') : tr('Reject selected files'),
      [
        small(
          approve
            ? 'v' + head + tr(' is the base for one publication at the paths below.')
            : tr('Rejected files cannot be published.'),
        ),
        ...items.map((item) => mono(item.file.path)),
      ],
      approve ? tr('Approve and publish') : tr('Reject'),
      () => api(root + '/review', op),
    );
  }
  const close = () =>
    editor(
      'releases-decide2',
      tr('Close file request'),
      [
        small(
          tr('New and resumed uploads will stop. Pending files will be kept for ') +
            request.input.retain_seconds / 86400 +
            tr(' days after closure.'),
        ),
      ],
      tr('Stop submissions'),
      () => api(root + '/close', null),
    );
  section.set(
    div(
      'stack',
      div(
        'row wrap spread',
        link(localized('File requests', '파일 요청 목록'), path),
        btn(tr('Refresh'), () => navigate()),
      ),
      el('h3', {}, request.input.title),
      ...summary(request),
      small(request.input.description),
      div(
        'row wrap',
        request.accepting && btn(tr('Close file request'), close, 'danger'),
        request.pending > 0 && btn(tr('Reject selection'), () => decide(false)),
        request.pending > 0 && btn(tr('Approve selection'), () => decide(true), 'primary'),
      ),
      message,
      ...submissions.map((item) => {
        const pending = item.state === 'pending';
        const box = el('input', {
          type: 'checkbox',
          change: (event) => {
            if (event.target.checked) selected.add(item.id);
            else selected.delete(item.id);
          },
        });
        return div(
          'card stack',
          div(
            'row wrap',
            pending && check(tr('Select'), box),
            badge(state[item.state]),
            item.received_at && small(when(item.received_at)),
            small(bytes(item.file.size)),
            pending && badge(policy[item.policy]),
            pending && link(tr('Download for review'), '/api/v1' + root + '/files/' + item.id),
            item.version && link('v' + item.version, snapshotUrl(repo, item.version)),
          ),
          mono(item.file.path),
          small('SHA-256 · ' + item.file.sha256),
        );
      }),
    ),
  );
}

// Only inspect local metadata. No runner secrets or GitHub tokens enter this page.
function githubPreflight(name, head, session) {
  const t = localized,
    result = div('stack');
  const inspect = btn(t('Check Actions prerequisites', 'Actions 사전 점검'), async () => {
    inspect.props.disabled = true;
    result.set();
    try {
      const [rights, repo, items, apps] = await Promise.all([
        api(endpoint(name) + '/access'),
        api('/repos').then((rows) => rows.find((r) => r.name === name)),
        session.dev ? [] : api('/delegations'),
        session.admin ? api('/github/installations') : [],
      ]);
      result.add(
        badge(
          !rights.publish
            ? t('Publishing denied', '게시 권한 없음')
            : rights.approval_required
              ? t('Approval required', '승인 필요')
              : t('Current account can publish', '현재 계정 게시 가능'),
        ),
        small(
          repo.head === head
            ? 'Base v' + head
            : t(
                'HEAD changed. Refresh the page before generating YAML.',
                '현재 버전이 바뀌었습니다. 새로 고친 뒤 YAML을 생성하세요.',
              ),
        ),
      );
      for (const app of apps)
        for (const target of app.targets.filter((x) => x.pkgpod === name)) {
          const source = app.inventory.repositories.find((r) => r.id === target.repository_id);
          result.add(
            small(
              [
                'GitHub App',
                source?.full_name,
                app.inventory.state,
                app.enabled && !app.unavailable.includes(name)
                  ? t('Enabled', '사용 중')
                  : t('Unavailable', '사용 불가'),
                'Workflow ' + target.workflow_id,
              ].join(' · '),
            ),
          );
        }
      const tokens = items.filter((x) => x.policy.audience === 'api' && x.policy.repos.includes(name));
      if (!tokens.length)
        result.add(
          div(
            'row wrap',
            small(
              t(
                'No delegated API tokens found for this target.',
                '대상 저장소에 발급된 API 위임 토큰이 없습니다.',
              ),
            ),
            !session.dev && link(accountPages.tokens, accountUrl('tokens'), 'btn'),
          ),
        );
      else {
        const token = select(
          t('Token ID', '토큰 ID'),
          tokens.map((x) => [x.id, x.policy.name + ' · ' + x.id]),
        );
        const details = div('stack');
        const checkToken = async () => {
          const item = tokens.find((x) => x.id === token.value);
          details.set();
          try {
            const rules = await api('/delegations/' + encodeURIComponent(item.id) + '/permissions');
            if (token.value !== item.id) return;
            details.add(
              small(t('Expires ', '만료 ') + when(item.expires_at)),
              item.expires_at * 1000 <= Date.now()
                ? badge(t('Expired', '만료됨'), 'delete')
                : small(item.policy.networks.join(', ')),
            );
            if (item.policy.publish_packages.length)
              details.add(
                small(
                  t('Publication limited to ', '게시 가능한 패키지 · ') +
                    item.policy.publish_packages.join(', '),
                ),
              );
            for (const r of rules.filter(
              (x) =>
                x.repo === name &&
                ['artifact.create', 'artifact.overwrite', 'apt.refresh'].includes(x.action),
            )) {
              details.add(mono([r.path || '/', r.action, r.allowed ? '✓' : '✗', r.reason].join(' · ')));
            }
            if (item.policy.upload_bytes)
              details.add(small(item.published_bytes + ' / ' + item.policy.upload_bytes + ' B'));
            if (item.policy.publish_packages.length)
              details.add(mono(item.policy.publish_packages.join(', ')));
          } catch (err) {
            if (token.value === item.id) details.text = explain(err);
          }
        };
        token.props.onChange = checkToken;
        result.add(field(t('Review delegated access', '위임 권한 확인'), token), details);
        await checkToken();
      }
      result.add(
        small(
          t(
            'Local checks only. Verify runner connectivity, secret selection, paths and the Action commit in GitHub.',
            '서버에 저장된 정보만 확인합니다. 실행기 연결과 시크릿 선택, 경로, Action 커밋은 GitHub에서 확인하세요.',
          ),
        ),
      );
    } catch (err) {
      result.add(small(explain(err)));
    } finally {
      inspect.props.disabled = false;
    }
  });
  return div('card stack', inspect, result);
}

function provenancePanel(repo, file, version) {
  const t = localized,
    result = div('stack');
  const load = btn(t('Inspect origin and integrity', '출처와 무결성 확인'), async () => {
    load.props.disabled = true;
    result.set();
    try {
      const info = await api(
        '/inspection' + query({ view: 'provenance', repo, path: file.path, version }),
      );
      if (info.sha256 !== file.sha256 || info.size !== file.size)
        throw new Error(
          t('Catalog mismatch. Refresh the snapshot.', '카탈로그가 다릅니다. 버전을 다시 조회하세요.'),
        );
      result.add(
        div(
          'row wrap',
          badge(info.mode),
          link('v' + info.introduced, snapshotUrl(repo, info.introduced)),
          small(when(info.at)),
          small(info.requester || '–'),
        ),
        mono(info.request_id),
      );
      if (info.fork_parent)
        result.add(
          small(t('Fork base', '포크 기준') + ' · ' + info.fork_parent + ' v' + info.fork_base),
        );
      if (info.rollback_from !== null)
        result.add(small(t('Rollback source', '롤백 원본') + ' · v' + info.rollback_from));
      if (info.snapshot_key_fingerprint)
        result.add(
          small(t('Distribution key for this snapshot', '이 배포 버전의 서명 키')),
          mono(info.snapshot_key_fingerprint),
        );
      result.add(
        small(
          t(
            'Verify your local file against this catalog entry. A repository signature does not authenticate the original builder.',
            '로컬 파일을 이 기록과 대조하세요. 저장소 서명만으로 최초 빌드 주체를 검증할 수 없습니다.',
          ),
        ),
        mono(
          'pkgpod package provenance ' +
            repo +
            " '" +
            file.path.replaceAll("'", "'\\''") +
            "' --version " +
            version +
            ' --local ./artifact',
        ),
      );
      if (info.build_record)
        await githubBuildInfo(
          repo,
          { request_id: info.request_id, version: info.introduced },
          result,
          file.path,
        );
    } catch (err) {
      result.add(small(explain(err)));
    } finally {
      load.props.disabled = false;
    }
  });
  return div('stack', load, result);
}

export {
  mayShare,
  shareFile,
  sharesView,
  globalSearch,
  releasesView,
  githubView,
  githubBuildInfo,
  requestsView,
  provenancePanel,
};
