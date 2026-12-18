// SPDX-License-Identifier: AGPL-3.0-only
import { accountUrl, check, select, option, who, editor, alertBox } from './identity';
import {
  route,
  div,
  badge,
  small,
  api,
  formatIcon,
  link,
  mono,
  when,
  search,
  title,
  empty,
  field,
  dialog,
  notice,
  btn,
  navigate,
  explain,
  bytes,
  endpoint,
} from './app';
import { labelMap, tr, localized, uiLocale } from './language';
import {
  formats,
  aptSummary,
  distributionRoute,
  needsKey,
  publicBase,
  keyAddresses,
  distributionForm,
  addressRow,
} from './distribution';
import { el } from './fields';

const sourcesUrl = accountUrl('sources');
const syncRoute = (repo) => route(repo, '/sync');
const cranWarning = () =>
  tr('MD5sum cannot verify publisher identity. Use a trusted source. SHA256 is checked when present.');
const ipkWarning = () => tr('Packages.sig is forwarded unchanged if present. Verify it with opkg.');
const condaTargets = (platforms) =>
  tr('Platforms · ') +
  [...new Set([...(platforms.length ? platforms : ['linux-64']), 'noarch'])].join(', ');
const apkWarning = () =>
  tr('Unsigned APK v2 index. Use only trusted sources because publisher signatures are unavailable.');
const pacmanWarning = () =>
  tr(
    'Two unsigned indexes publish unsigned. If one signature is missing or invalid, the previous version remains public.',
  );
const fileModes = labelMap(() => ({
  manifest: tr('Manifest (manifest.json)'),
  directory: tr('HTTP directory listing'),
  'on-demand': tr('HTTP paths on demand'),
}));
const fileModeHints = labelMap(() => ({
  manifest: tr('Read paths, SHA-256 and sizes from the upstream manifest.json.'),
  directory: tr(
    'Follow links under the HTML listing. Up to 4,096 directories, 100,000 files and 10 GiB per file.',
  ),
  'on-demand': tr(
    'Fetch matching upstream paths on demand without an index. Limits are 10 GiB per file, 10,000 cached files and 16 GiB total.',
  ),
}));
function fileModeSummary(input) {
  if (input.url.startsWith('rsync://'))
    return div(
      '',
      badge('rsync'),
      small(
        localized(
          'Selected regular files from the approved module.',
          '허용한 모듈에서 선택한 일반 파일을 수집합니다.',
        ),
      ),
    );
  const mode = input.files_mode || 'manifest';
  return div('', badge(fileModes[mode]), small(fileModeHints[mode]));
}
const sourceModes = labelMap(() => ({ mirror: tr('Mirror'), proxy: tr('Proxy') }));
const sourceInterval = (seconds) =>
  seconds ? seconds.toLocaleString(uiLocale) + tr(' s interval') : tr('Manual');
const sourceState = (source) =>
  source.last_error ? badge(tr('Sync failed'), 'delete') : badge(tr('Sync complete'), 'edit');

async function sourcesView() {
  const sources = await api('/sources');
  const cards = sources.map((source) => {
    const { input, version, checked_at } = source;
    return div(
      'row wrap spread account-row',
      formatIcon(input.config.format),
      div(
        'flex',
        div(
          'row wrap',
          link(input.name, syncRoute(input.name)),
          badge(sourceModes[input.mode]),
          mono(formats[input.config.format] + ' · v' + version),
          sourceState(source),
        ),
        mono(input.url),
        input.config.format === 'files' && small(fileModes[input.files_mode || 'manifest']),
        input.config.format === 'deb' && aptSummary(input.config),
        small(tr('Last checked ') + when(checked_at) + ' · ' + sourceInterval(input.interval)),
      ),
      link(tr('Installation'), distributionRoute(input.name), 'btn'),
    );
  });
  const failed = sources.filter((s) => s.last_error).length;
  const errors = el('input', { type: 'checkbox' });
  const total = el('small', { role: 'status' });
  function applyFilter(term) {
    cards.forEach((card, i) => {
      const s = sources[i];
      card.props.hidden =
        Boolean(errors.checked && !s.last_error) ||
        ![s.input.name, s.input.url, s.input.mode, s.input.config.format, formats[s.input.config.format]]
          .join(' ')
          .toLowerCase()
          .includes(term);
    });
    total.text = cards.filter((card) => !card.props.hidden).length + ' / ' + cards.length;
  }
  const filter = search(
    localized('Find an upstream, name or format', '원본 주소, 이름 또는 형식 검색'),
    applyFilter,
  );
  errors.props.onChange = () => applyFilter(filter.find('input').value.toLowerCase());
  applyFilter('');
  return [
    title(
      tr('Mirrors and proxies'),
      link(tr('Upstream connection'), sourcesUrl + '/new', 'btn primary'),
      tr('Verify files from another server and publish a read-only repository.'),
    ),
    cards.length
      ? div(
          'stack',
          div(
            'row wrap spread',
            filter,
            check(localized('Failed only', '실패만 보기') + ' · ' + failed, errors),
            total,
          ),
          div('panel', cards),
        )
      : empty(
          'server',
          tr('No upstreams yet'),
          tr('Mirrors store all selected files. Proxies store requested files.'),
        ),
  ];
}

function sourceEditor(repos, { presets }, start) {
  const name = el('input', { required: true, maxlength: 64, placeholder: 'upstream-stable' });
  const url = el('input', { type: 'url', required: true, placeholder: 'https://example.org/archive/' });
  const mode = select(tr('Sync mode'), Object.entries(sourceModes));
  if (start) {
    name.value = start.name;
    mode.value = start.mode;
  }
  const files = select(tr('Import files'), []);
  const filesField = field(tr('Import files'), files);
  function updateFiles(format) {
    filesField.props.hidden = files.props.disabled = format !== 'files';
    if (files.props['data-mode'] !== mode.value) {
      const method = mode.value === 'mirror' ? 'directory' : 'on-demand';
      files.set(option('manifest', fileModes.manifest), option(method, fileModes[method]));
      files.props['data-mode'] = mode.value;
    }
    return fileModeHints[files.value];
  }
  const interval = el('input', { type: 'number', min: 0, max: 604800, required: true, value: 0 });
  const hint = small('');
  mode.props.onChange = () => {
    hint.text =
      mode.value === 'mirror'
        ? tr('Download all files on sync.')
        : files.props.disabled
          ? tr('Store requested files. CRAN fetches indexes during sync.')
          : files.value === 'on-demand'
            ? tr('Each sync pins files already fetched.')
            : tr('Sync the list first and store requested files only.');
  };
  mode.props.onChange();
  const preset = select(tr('Built-in presets'), [
    ['manual', tr('Custom')],
    ...presets.map((p) => [p.id, p.id + ' · ' + p.operator]),
  ]);
  const presetDetails = div('stack');
  const controls = div(
    'stack',
    field(tr('Built-in presets'), preset),
    presetDetails,
    field(tr('New repository name'), name),
    field(tr('Upstream URL'), url),
    small(
      localized(
        'Use an approved HTTP(S) base or rsync mirror URL ending in /.',
        '서버가 허용한 HTTP(S) 또는 rsync 미러 주소를 입력하세요. 끝에 /가 필요합니다.',
      ),
    ),
    div('dist-fields', field(tr('Sync mode'), mode), field(tr('Sync interval (seconds)'), interval)),
    hint,
    small(tr('Use 0 for manual or 60–604,800 seconds for automatic sync.')),
  );
  const label = el('input', { required: true, maxlength: 64, placeholder: 'upstream-archive' });
  const armor = el('textarea', {
    required: true,
    rows: 6,
    spellcheck: 'false',
    class: 'mono',
    placeholder: '-----BEGIN PGP PUBLIC KEY BLOCK-----',
  });
  const fields = div(
    'stack',
    field(tr('Public key ID'), label),
    field(tr('Upstream public key (ASCII armor)'), armor),
    small(tr('Paste the public key for verifying upstream metadata. Never enter a private key.')),
  );
  const images = el('textarea', {
    required: true,
    rows: 3,
    spellcheck: 'false',
    class: 'mono',
    placeholder: 'demo/app:latest',
  });
  const pullThrough = el('input', { type: 'checkbox' });
  pullThrough.props.onChange = () => {
    images.props.required = !pullThrough.checked;
    images.props.readOnly = pullThrough.checked;
  };
  const ociFields = div(
    'stack',
    field(tr('OCI images'), images),
    el(
      'label',
      {},
      pullThrough,
      localized(
        'Pull any image in this public proxy namespace on demand',
        '이 공개 프록시 범위의 모든 이미지를 요청 시 가져오기',
      ),
    ),
    small(tr('One image per line with tag or SHA-256 digest. Up to 64 images.')),
  );
  const packages = el('textarea', { required: true, rows: 3, placeholder: 'demo@1.2.0' });
  const packageFields = div(
    'stack',
    field(tr('Packages to sync'), packages),
    small(tr('Enter 1–64 names or name@version pairs. A name alone selects all indexed versions.')),
  );
  const condaArch = el('input', {
    required: true,
    value: 'linux-64',
    placeholder: 'linux-64, osx-arm64',
  });
  const condaFields = div(
    'stack',
    field(tr('Conda platforms'), condaArch),
    small(tr('Enter up to 16 separated by commas or spaces. Includes noarch automatically.')),
  );
  const apkArch = el('input', { required: true, value: 'x86_64', placeholder: 'x86_64, aarch64' });
  const apkFields = div(
    'stack',
    field(tr('APK architectures'), apkArch),
    small(tr('Enter 1–16 separated by commas or spaces, e.g. x86_64, aarch64.')),
    small(tr('Mirror package total must fit in 128 MiB.')),
    div('box', apkWarning()),
  );
  const pacmanDB = el('input', { required: true, value: 'pkgpod', maxlength: 64, placeholder: 'core' });
  const pacmanKey = el('textarea', {
    rows: 5,
    spellcheck: 'false',
    class: 'mono',
    placeholder: '-----BEGIN PGP PUBLIC KEY BLOCK-----',
  });
  const pacmanFields = div(
    'stack',
    field(tr('pacman database name'), pacmanDB),
    small(tr('Enter core to sync core.db and core.files.')),
    field(tr('Arch index public key (ASCII armor)'), pacmanKey),
    small(tr('Signed indexes require a public key. pacman verifies package signatures.')),
    div('box', pacmanWarning()),
  );
  function bind(prefix, form, { format, suite, components, arch, suites }) {
    preset.props.onChange = () => {
      const p = presets.find((item) => item.id === preset.value);
      presetDetails.set();
      if (!p) return;
      if (!p.modes.includes(mode.value)) {
        presetDetails.add(
          div(
            'error',
            localized(
              'This preset does not support the selected sync mode. Choose a different preset or change mode first.',
              '선택한 동기화 방식을 지원하지 않는 프리셋입니다. 다른 프리셋을 선택하거나 먼저 방식을 변경하세요.',
            ),
          ),
        );
        preset.value = 'manual';
        return;
      }
      url.value = p.url;
      mode.props.onChange();
      format.value = p.format;
      suites.reset();
      files.value = 'manifest';
      if (p.format === 'deb') {
        suite.value = p.suites[0];
        components.value = p.components[0];
        arch.value = p.architectures[0];
      }
      const notes = [p.suites.join(', '), p.components.join(', '), p.architectures.join(', ')].filter(
        Boolean,
      );
      presetDetails.add(
        small(tr('Built-in · Revision ') + p.revision + tr(' · Source operator ') + p.operator),
        small(tr('Unverified example. Check the URL and scope before use.')),
      );
      if (notes.length) presetDetails.add(small(notes.join(' · ')));
      if (p.moving.length) presetDetails.add(small(tr('Moving alias · ') + p.moving.join(', ')));
      if (p.format === 'apk' || p.format === 'rpm')
        presetDetails.add(small(tr('Include the subdirectory serving the index.')));
      form.element.dispatchEvent(new Event('input'));
    };
    let custom = false;
    prefix.props.onInput = () => {
      custom = true;
    };
    name.props.onInput = () => {
      if (!custom) prefix.value = name.value;
    };
  }
  function review(config) {
    const base = new URL(url.value);
    if (
      !['http:', 'https:', 'rsync:'].includes(base.protocol) ||
      base.username ||
      base.password ||
      /[?#]/.test(url.value) ||
      !url.value.endsWith('/')
    ) {
      throw new Error(tr('End the URL with / and omit credentials, queries and fragments.'));
    }
    if (base.protocol === 'rsync:') {
      if (mode.value !== 'mirror' || !['files', 'deb'].includes(config.format))
        throw new Error(
          localized(
            'Choose an APT or Files mirror for rsync.',
            'rsync는 APT 또는 파일 미러에서 사용하세요.',
          ),
        );
      if (config.format === 'files') files.value = 'directory';
    }
    if (repos.some((r) => r.name === name.value)) throw new Error(tr('Repository name already in use.'));
    const seconds = interval.valueAsNumber;
    if (seconds && seconds < 60) throw new Error(tr('Automatic sync requires at least 60 seconds.'));
    if (
      ['helm', 'cran'].includes(config.format) &&
      (!config.components.length ||
        config.components.length > 64 ||
        new Set(config.components).size !== config.components.length)
    ) {
      throw new Error(tr('Enter 1–64 distinct packages.'));
    }
    if (config.format === 'conan' && !config.prefix)
      throw new Error(tr('Enter a dedicated Conan 2 path.'));
    if (config.format === 'apk') {
      const arches = config.architectures;
      if (arches.length < 1 || arches.length > 16 || new Set(arches).size !== arches.length) {
        throw new Error(tr('Enter 1–16 distinct APK architectures.'));
      }
      if (arches.some((arch) => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(arch))) {
        throw new Error(tr('Check APK architecture names, e.g. x86_64, aarch64.'));
      }
    }
    if (config.format === 'arch' && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(config.suite)) {
      throw new Error(tr('Check the Arch database name.'));
    }
    const key =
      config.format === 'arch'
        ? pacmanKey.value.trim()
        : needsKey(config.format)
          ? armor.value.trim()
          : '';
    if (
      (needsKey(config.format) || key) &&
      (!key.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----') ||
        !key.endsWith('-----END PGP PUBLIC KEY BLOCK-----') ||
        key.includes('-----BEGIN PGP PRIVATE KEY BLOCK-----'))
    ) {
      throw new Error(tr('Enter an ASCII-armored OpenPGP public key.'));
    }
    const input = {
      name: name.value,
      mode: mode.value,
      url: url.value,
      interval: seconds,
      key_armor: key,
      config,
    };
    if (config.format === 'files' && files.value !== 'manifest') input.files_mode = files.value;
    if (config.format === 'oci') {
      if (pullThrough.checked && (mode.value !== 'proxy' || seconds !== 0))
        throw new Error(
          localized('Use proxy mode and a zero interval.', '프록시와 동기화 간격 0을 선택하세요.'),
        );
      input.images = pullThrough.checked ? ['*'] : images.value.trim().split(/\s+/).filter(Boolean);
      if (
        (!pullThrough.checked && input.images.includes('*')) ||
        !input.images.length ||
        input.images.length > 64 ||
        new Set(input.images).size !== input.images.length
      ) {
        throw new Error(tr('Select 1–64 distinct OCI images.'));
      }
    }
    const agree = el('input', { type: 'checkbox', required: true });
    const progress = el('div', { role: 'status', class: 'muted' });
    const summary = [
      div(
        'row wrap',
        who(input.name),
        badge(formats[config.format]),
        badge(sourceModes[input.mode]),
        small(sourceInterval(seconds)),
      ),
      div('', small(tr('Upstream URL')), mono(input.url)),
      div('box', small(tr('Public URL')), mono(publicBase(config))),
      config.format === 'files' && fileModeSummary(input),
      input.files_mode === 'on-demand' &&
        small(tr('Requested paths become public. Check the upstream scope.')),
      config.format === 'deb' && aptSummary(config),
      ['helm', 'cran'].includes(config.format) &&
        small(tr('Selected packages · ') + config.components.join(', ')),
      config.format === 'conda' && small(condaTargets(config.architectures)),
      config.format === 'ipk' && small(ipkWarning()),
      config.format === 'cran' && small(cranWarning()),
      config.format === 'cran' &&
        input.mode === 'proxy' &&
        small(tr('Download required sources and sync again before forking.')),
      config.format === 'apk' && div('box', who(config.architectures.join(', ')), div('', apkWarning())),
      config.format === 'arch' && div('box', who(config.suite || 'pkgpod'), div('', pacmanWarning())),
      input.images && mono(input.images.join(', ')),
      config.key && mono(tr('Upstream public key · ') + config.key),
      ...keyAddresses(config).map(([label, address]) => div('', small(label), mono(address))),
      check(tr('Allow anonymous access to the initial sync and later changes.'), agree),
      progress,
    ];
    editor(
      'sources-review',
      tr('Confirm upstream connection'),
      summary,
      tr('Sync and publish'),
      async () => {
        progress.text = tr('Syncing the initial version.');
        try {
          return await api('/sources', input);
        } finally {
          progress.text = '';
        }
      },
      (source) => {
        dialog.close();
        location.hash = syncRoute(source.input.name);
        notice(tr('Upstream connected and published'));
      },
    );
  }
  return [
    title(
      tr('Upstream connection'),
      link(tr('Connections'), sourcesUrl, 'btn'),
      tr('Each sync also updates the public version.'),
    ),
    distributionForm(start?.name || '', 0, null, [], {
      initial: start?.format,
      controls,
      bind,
      review,
      upstream: {
        label,
        armor,
        fields,
        mode,
        filesField,
        updateFiles,
        packages,
        packageFields,
        condaArch,
        condaFields,
        apkArch,
        apkFields,
        pacmanDB,
        pacmanFields,
        images,
        ociFields,
      },
    }),
  ];
}

async function syncView(name, container, source) {
  const path = '/sources/' + encodeURIComponent(name);
  const { input, version, files, bytes: size, checked_at, last_error } = source;
  const { config } = input;
  const error = alertBox();
  error.text = last_error;
  const state = sourceState(source);
  const sync = btn(
    tr('Sync now'),
    async () => {
      sync.props.disabled = true;
      sync.text = tr('Syncing…');
      error.text = '';
      try {
        const result = await api(path + '/sync', { version });
        if (!container.active) return;
        notice(
          result.version === version ? tr('No changes.') : 'v' + result.version + tr(' Sync complete'),
        );
        navigate();
      } catch (err) {
        if (err.status === 502) {
          state.props.class = 'badge delete';
          state.text = tr('Sync failed');
          error.text = explain(err) + tr(' Existing public version retained.');
        } else error.text = explain(err);
      } finally {
        sync.props.disabled = false;
        sync.text = tr('Sync now');
      }
    },
    'primary',
  );
  container.set(
    div(
      'stack',
      div(
        'card',
        div('row wrap spread', div('row wrap', el('h3', {}, tr('Public v') + version), state), sync),
        small(tr('Last checked ') + when(checked_at) + ' · ' + sourceInterval(input.interval)),
        error,
        div(
          'row wrap',
          badge(formats[config.format]),
          mono(tr('Files ') + files + tr(' · ') + bytes(size)),
        ),
        config.format === 'files' && fileModeSummary(input),
        input.mode === 'proxy' &&
          small(
            input.files_mode === 'on-demand' ||
              [
                'pypi',
                'npm',
                'cargo',
                'go',
                'maven',
                'pub',
                'nuget',
                'gems',
                'terraform',
                'cran',
                'conan',
                'swift',
                'composer',
                'galaxy',
              ].includes(config.format)
              ? tr(
                  'Counts and sizes reflect the last pinned cache. Newly fetched files enter the next sync.',
                )
              : tr('Counts and sizes reflect the entire list. Only requested files are stored.'),
          ),
        config.format === 'deb' && aptSummary(config),
        ['helm', 'cran'].includes(config.format) &&
          small(tr('Selected packages · ') + config.components.join(', ')),
        config.format === 'conda' && small(condaTargets(config.architectures)),
        config.format === 'ipk' && small(ipkWarning()),
        config.format === 'cran' && small(cranWarning()),
        config.format === 'apk' &&
          div('box', who(config.architectures.join(', ')), div('', apkWarning())),
        config.format === 'arch' && div('box', who(config.suite || 'pkgpod'), div('', pacmanWarning())),
        input.images && mono(input.images.join(', ')),
        addressRow(tr('Upstream URL'), input.url),
        addressRow(tr('Public URL'), publicBase(config)),
        config.key && mono(tr('Upstream public key · ') + config.key),
      ),
      div('row wrap', link(tr('Connections'), sourcesUrl, 'btn')),
    ),
  );
}

function forkRepo(repo, version, proxy) {
  const name = el('input', {
    required: true,
    maxlength: 64,
    autofocus: true,
    placeholder: 'local-builds',
  });
  const pin = el('input', { type: 'number', min: 1, max: repo.head, value: version, required: true });
  const progress = el('div', { role: 'status', class: 'muted' });
  editor(
    'sources-forkRepo',
    localized('Fork repository', '저장소 포크'),
    [
      div('row wrap', who(repo.name), badge(tr('Current v') + repo.head)),
      field(tr('Source version'), pin),
      field(tr('New repository name'), name),
      small(
        tr(
          'Create an editable v1 from this version. The fork stops tracking upstream. Configure signing and distribution separately.',
        ),
      ),
      proxy &&
        small(
          proxy === 'on-demand' || proxy === 'cran'
            ? tr('Fork only files cached at sync time. Download required files and sync again first.')
            : tr('Fetching missing files from upstream may take time.'),
        ),
      progress,
    ],
    tr('Create fork'),
    async () => {
      progress.text = tr('Copying selected version.');
      try {
        return await api(endpoint(repo.name) + '/fork', {
          name: name.value,
          version: pin.valueAsNumber,
        });
      } finally {
        progress.text = '';
      }
    },
    (result) => {
      dialog.close();
      location.hash = route(result.name);
      notice(
        result.source +
          ' v' +
          result.source_version +
          tr(' from ') +
          result.name +
          ' v' +
          result.version +
          tr(' created.'),
      );
    },
  );
}

export {
  sourcesUrl,
  syncRoute,
  apkWarning,
  sourceModes,
  sourceInterval,
  sourceState,
  sourcesView,
  sourceEditor,
  syncView,
  forkRepo,
};
