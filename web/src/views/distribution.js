// SPDX-License-Identifier: AGPL-3.0-only
import {
  route,
  div,
  small,
  mono,
  copy,
  field,
  api,
  badge,
  link,
  title,
  btn,
  empty,
  when,
  query,
  endpoint,
  explain,
  snapshotPager,
  snapshotRead,
  navigate,
  sharedRead,
  bytes,
  noMatches,
  snapshotUrl,
  distributionLocation,
  dialog,
  validPath,
  modal,
  actions,
} from './app';
import { labelMap, tr, localized } from './language';
import { select, option, editor, who, check, alertBox, accountUrl } from './identity';
import { el } from './fields';
import { onLeave } from './lifetime';
import { fileWindows, publicWindow } from './fileWindows';
import { liveProxyNote } from './groups';
import { apkWarning } from './sources';
import { ociRoute } from './oci';

// Public distributions point to an immutable version, independently of the
// working repository. The server produces the final installation instructions.
const distributionRoute = (repo) => route(repo, '/distribution');
// Groups accept the hosted formats. Upstreams add supported feeds with their available sync modes.
const sharedFormats = { files: 'Files', deb: 'APT', rpm: 'RPM' };
const registries = labelMap(() => ({
  [tr('OS packages')]: {
    apk: ['Alpine APK', tr('Build APKINDEX per architecture from Alpine v2 .apk files.')],
    arch: [
      'Arch Linux',
      tr(
        'Upload one .pkg.tar.zst, .pkg.tar.xz, .pkg.tar.gz or .pkg.tar per package. Add a matching .sig if available.',
      ),
    ],
    ipk: ['OpenWrt IPK', tr('Build an opkg Packages list from .ipk files containing control.tar.gz.')],
  },
  [tr('Language packages')]: {
    pypi: [
      'PyPI',
      tr(
        'Build a simple/ index from original .whl or .tar.gz filenames. Include pkgpod-yanks.json at the root to yank files or versions.',
      ),
    ],
    npm: [
      'npm',
      tr('Upload .tgz files from npm pack. Names and versions come from package/package.json.'),
    ],
    cargo: [
      'Cargo',
      tr('Build a sparse index from Cargo.toml in each .crate produced by cargo package.'),
    ],
    maven: [
      'Maven',
      tr('Keep the Maven 2 layout, e.g. com/example/app/1.0/app-1.0.jar and app-1.0.pom.'),
    ],
    go: [
      tr('Go modules'),
      tr('Upload a Go module .zip with a module-path@version/ directory and go.mod.'),
    ],
    gems: ['RubyGems', tr('Read metadata.gz from .gem files produced by gem build.')],
    nuget: ['NuGet', tr('Build a NuGet v3 index.json from .nupkg files with a .nuspec at the root.')],
    composer: ['Composer', tr('Upload a .zip with name and version in composer.json.')],
    pub: [
      'Dart pub',
      tr(
        'Upload a .tar.gz with name and version in pubspec.yaml at the root. Record retractions in pkgpod-yanks.json at the repository root.',
      ),
    ],
    cran: [
      'CRAN',
      tr(
        'Upload .tar.gz files from R CMD build. Latest versions go to src/contrib/ and earlier versions to Archive/.',
      ),
    ],
    conda: [
      'Conda',
      tr('Build platform repodata.json from .conda or .tar.bz2 files containing info/index.json.'),
    ],
    conan: [
      'Conan 2',
      tr(
        'Place recipes in name/version/user/channel/rrev/ and binaries in packages/pid/prev/ below it. Use _ for empty user and channel.',
      ),
    ],
    swift: ['Swift', tr('Upload a source archive containing Package.swift to scope/name/version.zip.')],
  },
  [tr('Infrastructure packages')]: {
    helm: ['Helm', tr('Upload the .tgz from helm package and optionally its .tgz.prov.')],
    terraform: [
      'Terraform',
      tr(
        'Use modules/NS/NAME/SYSTEM/VERSION.tar.gz for modules. Put providers at providers/NS/TYPE/VERSION/terraform-provider-TYPE_VERSION_OS_ARCH.zip and select a signing key.',
      ),
    ],
    galaxy: [
      'Ansible Galaxy',
      tr('Read MANIFEST.json from the .tar.gz produced by ansible-galaxy collection build.'),
    ],
  },
}));
const registryInfo = labelMap(() => Object.assign({}, ...Object.values(registries)));
const registryProxies = [
  'pypi',
  'npm',
  'cargo',
  'go',
  'maven',
  'pub',
  'nuget',
  'gems',
  'terraform',
  'conan',
  'swift',
  'composer',
  'galaxy',
];
const formats = labelMap(() => ({
  oci: 'OCI',
  ...sharedFormats,
  ...Object.fromEntries(Object.entries(registryInfo).map(([id, [label]]) => [id, label])),
}));
const publicBase = (c) =>
  c.format === 'oci'
    ? c.host + '/' + c.prefix + '/'
    : location.protocol + '//' + c.host + '/' + (c.prefix ? c.prefix + '/' : '');
const needsKey = (format) => format === 'deb' || format === 'rpm';

function formatPicker(includeRegistries) {
  const picker = select(tr('Distribution format'), Object.entries(sharedFormats));
  if (includeRegistries) {
    for (const [label, items] of Object.entries(registries)) {
      picker.add(
        el(
          'optgroup',
          { label },
          Object.keys(items).map((id) => option(id, formats[id])),
        ),
      );
    }
  }
  return picker;
}
const publicObject = (config, path) =>
  publicBase(config) + path.split('/').map(encodeURIComponent).join('/');
const fingerprint = (value) =>
  div(
    'row',
    div('flex', small(tr('Full fingerprint')), mono(value)),
    copy(tr('Copy fingerprint'), value),
  );

function createKey(onCreated) {
  const id = el('input', { required: true, placeholder: 'archive', maxlength: 64, autofocus: true });
  const uid = el('input', { required: true, placeholder: 'Example Archive <apt@example.test>' });
  const progress = el('div', { role: 'status', class: 'muted' });
  editor(
    'distribution-createKey',
    tr('Create signing key'),
    [
      field(tr('Key ID'), id),
      field(tr('OpenPGP user ID'), uid),
      progress,
      small(tr('Generate a key on this server. Choose public key URLs per repository.')),
    ],
    tr('Generate key'),
    async () => {
      progress.text = tr('Generating signing key. Please wait.');
      try {
        return await api('/keys', { id: id.value.trim(), uid: uid.value.trim() });
      } finally {
        progress.text = '';
      }
    },
    onCreated,
  );
}

async function keysView() {
  const [keys, releases] = await Promise.all([api('/keys'), api('/distributions')]);
  const cards = keys.map((key) => {
    const usages = releases.filter(
      (item) => item.config.key === key.id || item.config.key_routes?.extra_key === key.id,
    );
    return div(
      'card',
      div(
        'row spread wrap',
        who(key.id),
        badge(tr('Repository ') + usages.length + localized('', '개')),
      ),
      div('', key.uid),
      fingerprint(key.fingerprint),
      usages.length
        ? div(
            'row wrap',
            usages.map((item) => link(item.repo, distributionRoute(item.repo))),
          )
        : small(tr('Unused in public distributions.')),
    );
  });
  return [
    title(
      tr('Signing keys'),
      btn(tr('Create signing key'), () => createKey(), 'primary', 'plus'),
      tr('Share a key across APT, RPM and Terraform provider distributions.'),
    ),
    div(
      'box stack',
      el('h3', {}, tr('Register existing key')),
      small(
        tr(
          'To preserve a fingerprint, register the key under a new ID on the server host. The console does not upload keys.',
        ),
      ),
      mono('pkgpod import-signing-key --help'),
      small(
        tr(
          'To rotate keys, select an additional key and a deadline in the public distribution settings.',
        ),
      ),
    ),
    keys.length
      ? div('stack', cards)
      : empty(
          'box',
          tr('No signing keys yet'),
          tr('Create a key and select it in the public distribution settings.'),
        ),
  ];
}

function distributionsView(releases) {
  const cards = releases.map(({ repo, config, created_at }) =>
    div(
      'row spread wrap account-row',
      div(
        'flex',
        div(
          'row wrap',
          link(repo, distributionRoute(repo)),
          badge(formats[config.format]),
          mono('v' + config.version),
        ),
        mono(publicBase(config)),
        (config.additional_suites?.length > 0 || config.apt_selections?.length > 0) &&
          aptSummary(config),
        small(when(created_at)),
      ),
      link(tr('Installation'), distributionRoute(repo), 'btn'),
    ),
  );
  return [
    title(
      tr('Public distribution'),
      link(tr('View repositories'), '#/', 'btn'),
      tr('These URLs require no sign-in.'),
    ),
    cards.length
      ? div('panel', cards)
      : empty(
          'box',
          tr('No public distributions'),
          tr('Choose a version and a public URL in a repository.'),
        ),
  ];
}

function addressRow(label, url) {
  return div('row', div('flex', small(label), mono(url)), copy(label + tr(' Copy'), url));
}
const keyScopes = () => [
  ['host', tr('Host-wide'), '_key.asc'],
  ['repo', tr('Per repository'), 'key.asc'],
  ['central', tr('Central distribution'), 'key.asc'],
];
function keyAddresses(config) {
  const host = location.protocol + '//' + config.host;
  const central = location.protocol + '//' + (config.key_routes?.central_host || config.host);
  const bases = {
    host: host + '/',
    repo: publicBase(config),
    central: central + '/keys/' + config.key + '/',
  };
  const routes = config.key_routes || {};
  const rank = ([scope]) => (scope === routes.preferred ? 0 : 1);
  return keyScopes()
    .filter(([scope]) => config[scope + '_key'])
    .sort((a, b) => rank(a) - rank(b))
    .flatMap(([scope, label, fallback]) =>
      [routes[scope + '_name'] || fallback, ...(routes[scope + '_aliases'] || [])].map((name, i) => [
        label + (i ? tr(' Aliases') : ''),
        bases[scope] + name,
      ]),
    );
}

function pinnedAddresses(config) {
  if (!config.central_key || config.format !== 'deb') return [];
  const root = location.protocol + '//' + (config.key_routes?.central_host || config.host);
  return (config.key_routes?.pinned_keys || []).map((fp) =>
    addressRow(tr('Historical verification'), root + '/keys/by-fingerprint/' + fp + '.asc'),
  );
}

function keyOptions(config, keys, upstream) {
  const saved = config?.key_routes || {};
  const centralHost = el('input', { value: saved.central_host || '', placeholder: 'keys.example.test' });
  const pins = el('input', { value: (saved.pinned_keys || []).join(', ') });
  const pinField = field(tr('Public signing fingerprints, comma-separated'), pins);
  const central = div(
    'stack',
    field(tr('Central key host and port'), centralHost),
    small(tr('Enter another host pointing here. Leave blank to use the distribution host.')),
    pinField,
  );
  const preferred = select(tr('Preferred URL'), [
    ['auto', tr('Automatic')],
    ['host', tr('Host')],
    ['repo', tr('Repository')],
    ['central', tr('Central')],
  ]);
  preferred.value = saved.preferred || 'auto';
  const manual = el('input', {
    value: saved.manual || '',
    placeholder: tr('Ask the administrator for the keyring.'),
  });
  const extra = select(tr('Additional key during rotation'), [
    ['none', tr('Disabled')],
    ...keys.map((k) => ['id-' + k.id, k.id]),
  ]);
  extra.value = saved.extra_key ? 'id-' + saved.extra_key : 'none';
  const until = el('input', { type: 'date', value: saved.transition_until || '' });
  const rotation = div(
    'stack',
    div(
      'dist-fields',
      field(tr('Additional key during rotation'), extra),
      field(tr('Keyring update deadline'), until),
    ),
    small(tr('Publish both keys. Remove the additional key after the deadline and republish.')),
  );
  const scopes = keyScopes().map(([scope, , fallback]) => {
    const name = el('input', { value: saved[scope + '_name'] || '', placeholder: fallback });
    const aliases = el('input', {
      value: (saved[scope + '_aliases'] || []).join(', '),
      placeholder: 'legacy.asc',
    });
    const title = { host: tr('Shared'), repo: tr('Dedicated'), central: tr('Central') }[scope];
    const row = div(
      'dist-fields',
      field(title + tr(' Filename'), name),
      field(title + tr(' Aliases'), aliases),
    );
    return { scope, name, aliases, row };
  });
  const view = el(
    'details',
    {},
    el('summary', {}, tr('Filenames, aliases and preferred URL')),
    div(
      'stack',
      small(tr('Use an .asc filename and up to eight comma-separated aliases.')),
      scopes.map((s) => s.row),
      central,
      field(tr('Preferred URL'), preferred),
      field(tr('Manual setup'), manual),
      rotation,
    ),
  );
  function read(data) {
    const routes = {};
    central.props.hidden = !data.central_key;
    pinField.props.hidden = data.format !== 'deb';
    if (centralHost.value.trim()) routes.central_host = centralHost.value.trim().toLowerCase();
    if (!pinField.props.hidden && pins.value.trim())
      routes.pinned_keys = pins.value
        .toUpperCase()
        .split(/[,\s]+/)
        .filter(Boolean);
    rotation.props.hidden = Boolean(upstream) || data.format !== 'deb';
    for (const { scope, name, aliases, row } of scopes) {
      row.props.hidden = !data[scope + '_key'];
      if (name.value.trim()) routes[scope + '_name'] = name.value.trim();
      if (aliases.value.trim())
        routes[scope + '_aliases'] = aliases.value
          .trim()
          .split(/[,\s]+/)
          .filter(Boolean);
    }
    if (preferred.value !== 'auto') routes.preferred = preferred.value;
    if (manual.value.trim()) routes.manual = manual.value.trim();
    if (!rotation.props.hidden && extra.value !== 'none') {
      routes.extra_key = extra.value.slice(3);
      routes.transition_until = until.value;
    }
    if (data.key && Object.keys(routes).length) data.key_routes = routes;
    return data;
  }
  return { view, read, add: (key) => extra.add(option('id-' + key.id, key.id)) };
}

function rotationDetails(config, extra) {
  return (
    extra &&
    div(
      'stack',
      badge(tr('Key rotation')),
      small(
        tr('Update local keyring by ') +
          config.key_routes.transition_until +
          tr(
            '. Repeat the download and installation steps on existing clients and check both fingerprints.',
          ),
      ),
      fingerprint(extra),
    )
  );
}
function manualInstructions(config) {
  return config.key_routes?.manual || tr('No public key URL enabled. Register the key separately.');
}
async function signingHistory(repo, suite, signal) {
  const suffix = suite ? query({ suite }) : '';
  const rows = await api(
    endpoint(repo) + '/distribution/history' + suffix,
    undefined,
    undefined,
    signal,
  );
  if (!rows.length) return null;
  return el(
    'details',
    {},
    el('summary', {}, tr('APT signing history · ') + rows.length + localized('', '건')),
    small(
      tr(
        'Use this to verify historical releases. For new installations use the current keyring. Compare fingerprints and InRelease hashes with an independent record.',
      ),
    ),
    rows.map((row) => {
      const file = (suite ? suite + '-' : '') + row.generation + '.json';
      const cmd =
        'pkgpod verify-apt-proof --input ' +
        file +
        ' --fingerprint ' +
        row.fingerprint +
        ' --sha256 ' +
        row.sha256;
      return div(
        'box stack',
        div(
          'row wrap',
          badge(row.active ? tr('Current distribution') : tr('Previous distribution')),
          small('v' + row.version + ' · ' + when(row.created_at)),
        ),
        mono(row.generation),
        fingerprint(row.fingerprint),
        small('InRelease SHA-256'),
        mono(row.sha256),
        row.available
          ? div(
              'stack',
              el(
                'a',
                {
                  class: 'btn',
                  download: file,
                  href:
                    '/api/v1' +
                    endpoint(repo) +
                    '/distribution/proof/' +
                    encodeURIComponent(row.generation) +
                    suffix,
                },
                tr('Download verification files'),
              ),
              div('row', mono(cmd), copy(tr('Copy verification commands'), cmd)),
            )
          : small(tr('Individual signer certificates were not retained.')),
      );
    }),
  );
}

const aptPolicies = labelMap(() => ({
  automatic: tr(' Normal (500)'),
  manual: tr('Low priority (1)'),
  upgrades: tr('Allow installed packages to update (100)'),
}));

const aptSuites = (config) => [config.suite, ...(config.additional_suites || [])];

function aptSummary(config) {
  const suites = aptSuites(config);
  const describe = (item) =>
    tr('Components ') +
    item.components.join(', ') +
    tr(' · Architectures ') +
    item.architectures.join(', ');
  const overrides = config.apt_selections || [];
  const defaults = suites.filter((name) => !overrides.some((item) => item.suite === name));
  const rows = overrides.map((item) => small(item.suite + ' · ' + describe(item)));
  return div(
    'apt-summary',
    defaults.length > 0 && small(tr('Suite ') + defaults.join(', ') + ' · ' + describe(config)),
    rows.length > 4
      ? el('details', {}, el('summary', {}, tr(' Customize ') + rows.length + localized('', '개')), rows)
      : rows,
  );
}

// Keep the selected commands, copy target and proof on the same suite.
// A slower response for an earlier selection writes only to its detached node.
function aptInstructions(
  { distribution, commands, apt_commands, apt_deb822 },
  preview = false,
  reader = false,
  signal,
) {
  const { repo, config } = distribution;
  const suites = aptSuites(config);
  const picker = select(
    tr('Suite to install'),
    suites.map((name) => [name, name]),
  );
  const style = select(tr('APT configuration'), [
    ['list', tr('One line (.list)')],
    ['deb822', 'deb822 (.sources)'],
  ]);
  const detail = div('stack');
  const history = div('stack');
  let selectedSuite;
  function show() {
    const suite = picker.value;
    const lines =
      style.value === 'deb822'
        ? apt_deb822?.[suite]
        : suite === config.suite
          ? commands
          : apt_commands?.[suite];
    const snippet = Array.isArray(lines) && lines.join('\n');
    detail.set();
    if (config.apt_selections?.length) {
      const selected = config.apt_selections.find((item) => item.suite === suite) || config;
      detail.add(small(tr('Target architecture · ') + selected.architectures.join(', ')));
    }
    if (snippet) {
      detail.add(
        div('row spread wrap', mono(suite), copy(tr('Copy command'), snippet)),
        el('pre', { class: 'box mono instructions' }, snippet),
      );
    } else if (commands.length) {
      detail.add(small(tr('No installation command for this suite.')));
    }
    if (preview || reader) return;
    detail.add(history);
    if (suite === selectedSuite) return;
    selectedSuite = suite;
    const rows = div('stack', small(tr('Checking signing history.')));
    history.set(rows);
    signingHistory(repo, suite, signal)
      .then((details) => {
        if (details) rows.set(details);
        else rows.remove();
      })
      .catch((err) =>
        rows.set(
          div('error', explain(err)),
          btn(tr('Reload signing history'), () => {
            selectedSuite = undefined;
            show();
          }),
        ),
      );
  }
  picker.props.onChange = show;
  style.props.onChange = show;
  show();
  return div(
    'stack',
    !preview && el('h3', {}, tr('Installation')),
    div(
      'row wrap',
      suites.length > 1 && field(tr('Suite to install'), picker),
      apt_deb822 && field(tr('APT configuration'), style),
    ),
    apt_deb822 && small(tr('Use either .list or .sources for a repository. Avoid duplicate entries.')),
    detail,
  );
}

const splitValues = (input) =>
  input.value
    .trim()
    .split(/[,\s]+/)
    .filter(Boolean);
const aptLabel = /^[a-zA-Z0-9][a-zA-Z0-9+._-]{0,127}$/;

// Keep overrides attached to the corresponding suite input through renames and deletions.
function aptOverride(suite, defaults) {
  const use = el('input', { type: 'checkbox' });
  const components = el('input', { required: true, placeholder: 'main, universe' });
  const architectures = el('input', { required: true, placeholder: 'amd64, arm64' });
  const fields = div(
    'dist-fields',
    field(tr('Components'), components),
    field(tr('Architectures'), architectures),
  );
  use.props.onInput = () => {
    if (use.checked) {
      components.value ||= defaults.components.value;
      architectures.value ||= defaults.arch.value;
    }
  };
  function update(label, apt) {
    use.props['aria-label'] = label + tr(' Customize');
    components.props['aria-label'] = label + tr(' Components');
    architectures.props['aria-label'] = label + tr(' Architectures');
    fields.props.hidden =
      components.props.disabled =
      architectures.props.disabled =
        !apt || !use.checked;
  }
  function selection() {
    return use.checked
      ? [
          {
            suite: suite.value.trim(),
            components: splitValues(components),
            architectures: splitValues(architectures),
          },
        ]
      : [];
  }
  function reset() {
    use.checked = false;
    components.value = architectures.value = '';
  }
  return { view: div('stack', check(tr(' Custom settings'), use), fields), update, selection, reset };
}

function aptSuiteEditor(config, defaults) {
  const limit = defaults ? 128 : 16;
  const primary = defaults && aptOverride(defaults.suite, defaults);
  const bulk = el('textarea', { rows: 2, placeholder: 'jammy, noble, noble-updates' });
  const feedback = alertBox();
  const batch = el(
    'details',
    {},
    el('summary', {}, tr('Add multiple suites')),
    field(tr('Additional suites'), bulk),
    small(tr('Separate with commas, spaces or line breaks.')),
    feedback,
    btn(tr('Add list'), () => {
      const names = splitValues(bulk);
      const all = [defaults.suite.value.trim(), ...extra.map((row) => row.input.value.trim()), ...names];
      if (
        !names.length ||
        names.some((name) => !aptLabel.test(name)) ||
        all.length > limit ||
        new Set(all).size !== all.length
      ) {
        feedback.text =
          tr('Check names and duplicates. Maximum including the default suite ') +
          limit +
          localized('.', '개입니다.');
        bulk.focus();
        return;
      }
      const start = extra.length;
      names.forEach(append);
      bulk.value = feedback.text = '';
      batch.props.open = false;
      changed();
      extra[start].input.focus();
    }),
  );
  const extra = [];
  const rows = div('dist-fields');
  const examples = div('box');
  const add = btn(
    tr('Add suite'),
    () => {
      append('');
      changed();
      extra.at(-1).input.focus();
    },
    '',
    'plus',
  );
  const view = div(
    'stack',
    defaults &&
      small(
        tr(
          'First suite is the default. Up to 128 suites share one key. Customize components and architectures per suite.',
        ),
      ),
    primary?.view,
    rows,
    div(
      'row wrap',
      add,
      !defaults &&
        small(
          tr(
            'First suite is the default. Up to 16 suites share components, architectures and signing key.',
          ),
        ),
    ),
    defaults && batch,
    examples,
  );
  function changed() {
    view.element.dispatchEvent(new Event('input', { bubbles: true }));
  }
  function append(name) {
    const input = el('input', { value: name, required: true, maxlength: 128, placeholder: 'testing' });
    const label = field('', input);
    const remove = btn(tr('Delete'), () => {
      const i = extra.indexOf(item);
      extra.splice(i, 1);
      row.remove();
      changed();
      (extra[i]?.input || extra.at(-1)?.input || add).focus();
    });
    const override = defaults && aptOverride(input, defaults);
    const row = div(
      'stack apt-option',
      div('row apt-suite', div('flex', label), remove),
      override?.view,
    );
    const item = { input, label, remove, override };
    extra.push(item);
    rows.add(row);
  }
  function reset(values = []) {
    primary?.reset();
    bulk.value = feedback.text = '';
    batch.props.open = false;
    rows.set();
    extra.length = 0;
    values.forEach(append);
  }
  function update(data) {
    rows.props.hidden = !extra.length;
    add.props.disabled = extra.length >= limit - 1;
    primary?.update(tr('Default suite'), data.format === 'deb');
    extra.forEach(({ input, label, remove, override }, i) => {
      input.props.disabled = data.format !== 'deb';
      const text = tr('Additional suites ') + (i + 1);
      label.items[0].text = text;
      remove.props['aria-label'] = text + tr(' Remove');
      override?.update(text, data.format === 'deb');
    });
    examples.props.hidden = Boolean(defaults) || !data.additional_suites?.length;
    if (!examples.props.hidden) {
      const component = data.components[0] || 'main';
      examples.set(
        small(
          tr(
            'Upload all packages under suite folders, including the default. Example paths use the first component.',
          ),
        ),
        ...aptSuites(data).map((name) =>
          div('mono', 'pool/' + component + '/' + (name || tr('Suite')) + '/NAME.deb'),
        ),
      );
    }
  }
  function selections() {
    return primary ? [...primary.selection(), ...extra.flatMap((row) => row.override.selection())] : [];
  }
  function validate(first) {
    if (bulk.value.trim()) {
      batch.props.open = true;
      bulk.focus();
      throw new Error(tr('Add the list or clear the input.'));
    }
    const names = new Set();
    for (const input of [first, ...extra.map((row) => row.input)]) {
      const name = input.value.trim();
      if (!aptLabel.test(name)) {
        input.focus();
        throw new Error(
          tr('Start with a letter or digit. Use up to 128 ASCII letters, digits or + . _ - characters.'),
        );
      }
      if (names.has(name)) {
        input.focus();
        throw new Error(tr('Duplicate suite name. ') + name);
      }
      names.add(name);
    }
    for (const selection of selections()) {
      for (const values of [selection.components, selection.architectures]) {
        if (
          !values.length ||
          new Set(values).size !== values.length ||
          values.some((v) => !aptLabel.test(v))
        ) {
          throw new Error(selection.suite + tr(' requires distinct components and architectures.'));
        }
      }
    }
  }
  reset(config?.additional_suites || []);
  return {
    view,
    update,
    reset,
    validate,
    selections,
    values: () => extra.map((row) => row.input.value.trim()),
  };
}

async function publicFiles(repo, config, groupFiles, signal) {
  const { version } = config;
  const result = div('');
  const label = tr('Search public paths');
  const load = (params, signal) => {
    if (groupFiles) {
      const rows = params.q
        ? groupFiles.filter((file) => file.path.toLowerCase().includes(params.q))
        : groupFiles;
      const start = params.after ? rows.findIndex((file) => file.path === params.after) + 1 : 0;
      return { files: rows.slice(start, start + params.limit) };
    }
    return publicWindow((filter) => snapshotRead(repo, version, filter, signal), params);
  };
  const { files } = await load({ limit: 101 }, signal);
  signal?.throwIfAborted();
  const pager = snapshotPager(load, files, render, result, {
    label,
    key: 'public',
    version,
    pathOnly: true,
  });
  function render(rows) {
    const links = div('panel');
    for (const entry of rows) {
      const url = publicObject(config, entry.path);
      links.add(
        div(
          'row account-row',
          div(
            'flex',
            el(
              'a',
              { class: 'text mono', href: url, download: entry.path.split('/').at(-1) },
              entry.path,
            ),
            small(bytes(entry.size)),
          ),
          copy(entry.path + tr(' Copy public URL'), url),
        ),
      );
    }
    result.set(rows.length ? links : noMatches());
  }
  const count = groupFiles ? groupFiles.length : files.length > 100 ? '100+' : files.length;
  if (files.length) pager.display();
  return div(
    'stack',
    el('h3', {}, tr('Public files ') + count + localized('', '개')),
    files.length > 100 && pager.filter,
    files.length > 0 && pager.view,
    files.length > 0 && result,
  );
}

async function distributionGuide(
  guide,
  head,
  groupFiles,
  source = false,
  liveProxy = null,
  reader = false,
  signal,
) {
  const { distribution, key_url, commands, extra_fingerprint } = guide;
  const { repo, config, fingerprint: hash, created_at } = distribution;
  const behind = config.version !== head;
  const body = div(
    'stack',
    div(
      'row spread wrap',
      div(
        'row wrap',
        badge(tr('Public'), 'edit'),
        el('h3', {}, formats[config.format] + ' · v' + config.version),
      ),
      small(when(created_at)),
    ),
    addressRow(tr('Public URL'), publicBase(config)),
    div(
      'row wrap',
      link(tr('Source v') + config.version, snapshotUrl(repo, config.version)),
      liveProxy
        ? liveProxyNote(liveProxy)
        : small(
            source
              ? tr('New versions from sync update this distribution automatically.')
              : groupFiles
                ? tr('Read-only distribution built from pinned member versions.')
                : behind
                  ? tr('Working version v') + head + tr('. The public version remains unchanged.')
                  : tr('Publishing new files leaves this distribution unchanged.'),
          ),
    ),
  );
  if (config.format === 'files') {
    if (source.files_mode === 'on-demand') {
      body.add(
        small(
          tr(
            'Append the upstream relative path to the public URL. Only files saved at the last sync appear below.',
          ),
        ),
      );
    }
    const load = () => publicFiles(repo, config, groupFiles, signal);
    if (source.files_mode === 'directory') {
      const error = alertBox();
      const open = btn(tr('Show public files'), async () => {
        open.props.disabled = true;
        open.text = tr('Loading…');
        error.text = '';
        try {
          const list = await load();
          open.before(list);
          open.remove();
          list.find('input', 'a')?.focus();
        } catch (err) {
          error.text = explain(err);
          open.props.disabled = false;
          open.text = tr('Reopen public files');
          open.focus();
        }
      });
      body.add(small(tr('Open the list to browse file metadata in pages of 100.')), open, error);
    } else {
      const listing = div('stack', small(tr('Loading…')));
      body.add(listing);
      async function refresh() {
        try {
          listing.set(await load());
        } catch (err) {
          if (!signal?.aborted) listing.set(div('error', explain(err)), btn(tr('Retry'), refresh));
        }
      }
      void refresh();
    }
  } else if (config.key) {
    const addresses = keyAddresses(config);
    body.add(
      div(
        'box stack',
        el('h3', {}, (source ? tr('Upstream public key · ') : tr('Signing key · ')) + config.key),
        fingerprint(hash),
        rotationDetails(config, extra_fingerprint),
        addresses.map(([label, url]) => addressRow(label, url)),
        ...pinnedAddresses(config),
        config.format === 'terraform'
          ? small(tr('Provider metadata includes the public key for verifying checksum signatures.'))
          : key_url
            ? small(tr('Installation URL · ') + key_url)
            : small(manualInstructions(config)),
      ),
    );
  }
  if (config.format === 'arch') {
    body.add(
      div(
        'box stack',
        hash
          ? [small(tr('Both index signatures verified.')), fingerprint(hash)]
          : small(tr('Unsigned Arch index.')),
        small(tr('Verify package signatures with pacman.')),
      ),
    );
  }
  if (config.format === 'apk') body.add(div('box', apkWarning()));
  if (config.format === 'deb') {
    body.add(aptSummary(config), aptInstructions(guide, false, reader, signal));
  } else if (commands.length) {
    const snippet = commands.join('\n');
    body.add(
      div('row spread', el('h3', {}, tr('Installation')), copy(tr('Copy command'), snippet)),
      el('pre', { class: 'box mono instructions' }, snippet),
    );
  }
  if (config.format === 'deb') {
    body.add(
      small(
        source
          ? tr('APT priorities follow the signed upstream policy.')
          : tr('APT default priority · ') + aptPolicies[config.apt_policy || 'automatic'],
      ),
    );
  }
  return body;
}

// All publication flows share host, path, format and public key addresses.
// Groups and upstreams supply their own controls and confirmation steps.
function distributionForm(repo, head, config, keys, custom, initial, signal) {
  const upstream = custom?.upstream;
  const group = custom && !upstream;
  const version = el('input', { type: 'number', min: 1, max: head, value: head, required: true });
  const format = formatPicker(!upstream);
  if (upstream) {
    format.add(option('apk', formats.apk), option('arch', formats.arch));
    format.add(option('helm', formats.helm), option('cran', formats.cran));
    for (const id of ['ipk', 'conda']) format.add(option(id, formats[id]));
    for (const kind of registryProxies) format.add(option(kind, formats[kind] + tr(' · Proxy only')));
  }
  if (custom) format.add(option('oci', 'OCI'));
  format.value = config?.format || custom?.initial || initial || 'files';
  const host = el('input', {
    required: true,
    value: config?.host || distributionLocation.host,
    placeholder: 'repo.example.test',
  });
  const prefix = el('input', {
    value: config?.prefix ?? repo,
    placeholder: tr('Leave blank for host root'),
  });
  const suite = el('input', { value: config?.suite || 'stable' });
  const components = el('input', { value: config?.components.join(', ') || 'main' });
  const arch = el('input', { value: config?.architectures.join(', ') || 'amd64' });
  const suites = group ? null : aptSuiteEditor(config, upstream && { suite, components, arch });
  const key =
    upstream?.label ||
    select(tr('Signing keys'), [
      ['', tr('Choose key')],
      ...keys.map((k) => [k.id, k.id + ' · ' + k.uid]),
    ]);
  if (config?.key) key.value = config.key;
  const addKey = btn(
    tr('Create signing key'),
    () =>
      createKey((created) => {
        keys.push(created);
        options.add(created);
        key.add(option(created.id, created.id + ' · ' + created.uid));
        key.value = created.id;
        custom?.invalidate?.();
        dialog.close();
        render();
        key.focus();
      }),
    '',
    'plus',
  );
  const toggle = (checked) => el('input', { type: 'checkbox', checked });
  const hostKey = toggle(config?.host_key);
  const repoKey = toggle(config?.key ? config.repo_key : true);
  const centralKey = toggle(config?.central_key);
  const policy = select(tr('APT policy'), [
    [
      '',
      group
        ? tr('Keep policy, default to normal installation')
        : tr('Keep policy, inherit for new forks'),
    ],
    ...Object.entries(aptPolicies),
    ...(group ? [] : [['inherit', tr('Copy upstream policy at fork time')]]),
  ]);
  policy.props.required = false;
  const deb = div(
    'stack',
    div(
      'dist-fields',
      field(tr('Suite'), suite),
      field(tr('Components'), components),
      field(tr('Architectures'), arch),
    ),
    small(
      group
        ? tr('Separate values with commas or spaces. Add source to architectures for source packages.')
        : tr(
            'Separate components and architectures with commas or spaces. Add source for source packages.',
          ),
    ),
    suites?.view,
    upstream
      ? small(tr('Keep the signed upstream APT policy.'))
      : field(tr('Default APT priority'), policy),
  );
  const details = div('stack');
  const options = keyOptions(config, keys, upstream);
  const addresses = div(
    'stack',
    el('h3', {}, tr('Public key distribution')),
    div(
      'row wrap',
      check(tr('Host-wide'), hostKey),
      check(tr('Per repository'), repoKey),
      check(tr('Central distribution'), centralKey),
    ),
    options.view,
    details,
  );
  const signing = div(
    'stack',
    upstream?.fields || div('row wrap', div('flex', field(tr('Signing keys'), key)), addKey),
    addresses,
  );
  const hint = small('');
  const limit = small(
    group
      ? tr(
          'Up to 10,000 input files across members and 128 MiB of combined sources. Sources and indexes become public.',
        )
      : tr('Up to 10,000 files and 128 MiB total. Sources and indexes become public.'),
  );
  const matching =
    group &&
    div(
      'box',
      el('h3', {}, tr('Combine by input path')),
      small(
        tr('Compare files with identical full paths. Choose the preferred source for any conflicts.'),
      ),
      small(tr('Include every distinct path. Duplicate package versions can prevent indexing.')),
    );
  const url = div('mono');
  const error = alertBox();
  const submit = el(
    'button',
    { class: 'primary' },
    group ? tr('Preview combination') : tr('Review public access'),
  );
  const form = el(
    'form',
    { class: 'card distribution' },
    custom?.controls,
    el(
      'h3',
      {},
      upstream
        ? tr('Public distribution settings')
        : group
          ? tr('Group distribution settings')
          : config
            ? tr('Change public version')
            : tr('Publish pinned version'),
    ),
    div(
      'dist-fields',
      field(tr('Distribution format'), format),
      !custom && field(tr('Source version'), version),
    ),
    hint,
    custom?.live,
    matching,
    limit,
    upstream?.filesField,
    div('dist-fields', field(tr('Host and port'), host), field(tr('Path'), prefix)),
    small(tr('Enter only the host and port. Omit leading and trailing slashes from the path.')),
    url,
    deb,
    upstream?.packageFields,
    upstream?.condaFields,
    upstream?.apkFields,
    upstream?.pacmanFields,
    upstream?.ociFields,
    signing,
    error,
    div('row end', submit),
  );
  function input() {
    const apt = format.value === 'deb';
    const additional = apt && suites ? suites.values() : [];
    const selections = apt && upstream ? suites.selections() : [];
    const signed =
      needsKey(format.value) || (!upstream && format.value === 'terraform' && Boolean(key.value));
    return options.read({
      version: custom ? head : version.valueAsNumber,
      format: format.value,
      host: host.value.trim().toLowerCase(),
      prefix: prefix.value.trim(),
      suite: apt
        ? suite.value.trim()
        : upstream && format.value === 'arch'
          ? upstream.pacmanDB.value.trim()
          : '',
      components: apt
        ? splitValues(components)
        : upstream && ['helm', 'cran'].includes(format.value)
          ? splitValues(upstream.packages)
          : [],
      architectures: apt
        ? splitValues(arch)
        : upstream && format.value === 'conda'
          ? splitValues(upstream.condaArch)
          : upstream && format.value === 'apk'
            ? splitValues(upstream.apkArch)
            : [],
      ...(additional.length ? { additional_suites: additional } : {}),
      ...(selections.length ? { apt_selections: selections } : {}),
      ...(apt && !upstream && policy.value ? { apt_policy: policy.value } : {}),
      key: signed ? key.value : '',
      host_key: signed && hostKey.checked,
      repo_key: signed && repoKey.checked,
      central_key: signed && centralKey.checked,
    });
  }
  function render() {
    const data = input();
    const apt = data.format === 'deb';
    const optionalKey = !upstream && data.format === 'terraform';
    const signed = needsKey(data.format);
    deb.props.hidden = !apt;
    suites?.update(data);
    signing.props.hidden = !signed && !optionalKey;
    key.props.disabled = signing.props.hidden;
    key.props.required = signed;
    if (!upstream) key.options[0].text = optionalKey ? tr('No key · Modules only') : tr('Choose key');
    addresses.props.hidden = optionalKey && !data.key;
    limit.props.hidden = Boolean(upstream) || !registryInfo[data.format];
    if (custom?.live) custom.live.props.hidden = data.format !== 'maven';
    if (matching) matching.props.hidden = !registryInfo[data.format];
    for (const item of [suite, components, arch]) item.props.required = apt;
    let filesHint;
    if (upstream) {
      upstream.packageFields.props.hidden = upstream.packages.props.disabled = ![
        'helm',
        'cran',
      ].includes(data.format);
      const apk = data.format === 'apk';
      const lazy = registryProxies.includes(data.format);
      upstream.mode.options.find((o) => o.value === 'mirror').props.disabled = lazy;
      if (lazy) upstream.mode.value = 'proxy';
      filesHint = upstream.updateFiles(data.format);
      upstream.mode.props.onChange();
      const pacman = data.format === 'arch';
      upstream.pacmanFields.props.hidden = upstream.pacmanDB.props.disabled = !pacman;
      upstream.ociFields.props.hidden = upstream.images.props.disabled = data.format !== 'oci';
      upstream.armor.props.disabled = !signed;
      upstream.condaFields.props.hidden = upstream.condaArch.props.disabled = data.format !== 'conda';
      upstream.apkFields.props.hidden = upstream.apkArch.props.disabled = !apk;
    }
    hint.text = upstream
      ? ({
          oci: tr(
            'Include /v2/ and a repository path in the source URL. Use the new repository name for the destination path.',
          ),
          files: filesHint,
          deb: tr('Select suites, components and architectures from the APT repository.'),
          rpm: tr('Read signed metadata from the RPM repository.'),
          pub: tr('Enter a pub v2 URL serving both api/packages/ and api/archives/.'),
          nuget: tr(
            'Enter a NuGet v3 base URL with index.json and v3-flatcontainer/. A registration/ subdirectory is supported.',
          ),
          composer: tr('Enter a Composer v2 base URL with packages.json, p2/ and ZIPs under files/.'),
          galaxy: tr('Enter a Galaxy base URL with api/v3/collections/ and download/.'),
          swift: tr('Enter a Swift v1 registry root serving versions, Package.swift and ZIPs.'),
          conan: tr('Enter a Conan 2 remote URL with its own path separate from OCI.'),
          terraform: tr(
            'Use discovery at the registered host root. Store module archives and provider signatures and checksums. Allow any additional file servers.',
          ),
          gems: tr('Enter a RubyGems URL with compact and Marshal 4.8 indexes and gems/.'),
          arch: tr('Use the directory containing both .db and .files indexes.'),
          ipk: tr('Enter a feed with Packages or Packages.gz. opkg verifies upstream signatures.'),
          conda: tr('Enter a channel root to sync repodata.json for selected platforms and noarch.'),
          helm: tr(
            'Enter the URL serving index.yaml and a chart name. Proxy mode requires HEAD and content length.',
          ),
          cran: tr(
            'Enter a root serving src/contrib/PACKAGES or PACKAGES.gz. Proxy mode selects one version per package and fetches sources on demand.',
          ),
          apk: tr(
            'Use an unsigned pkgpod Alpine APK v2 source. Proxy mode needs APKINDEX.pkgpod.json per architecture.',
          ),
        }[data.format] ??
        tr('Enter the upstream registry root. Cache paths on demand and pin them at sync.'))
      : (registryInfo[data.format]?.[1] ??
        {
          oci: tr(
            'Combine OCI images under the group name. Choose a source for conflicting tag digests.',
          ),
          files: group
            ? tr('Combine member paths. Choose a source for conflicting content.')
            : tr('All files in the selected version will be accessible without signing in.'),
          deb: data.additional_suites?.length
            ? tr('Index .deb files under pool/component/suite/ per suite.')
            : tr('Index .deb files under pool/component/ for APT.'),
          rpm: tr('Index .rpm files under Packages/ for RPM.'),
        }[data.format]);
    error.text = '';
    url.text = publicBase(data);
    const chosen = keys.find((k) => k.id === data.key);
    const links = keyAddresses(data);
    details.set(
      ...(chosen || upstream
        ? [
            ...(chosen ? [fingerprint(chosen.fingerprint)] : []),
            ...links.map(([label, value]) => div('', small(label), mono(value))),
            ...pinnedAddresses(data),
            small(
              optionalKey
                ? tr('Provider metadata also includes the public key.')
                : links.length
                  ? tr('Installation instructions use the first URL.')
                  : manualInstructions(data),
            ),
          ]
        : [small(tr('Select a key or create one.'))]),
    );
  }
  custom?.bind(prefix, form, { format, suite, components, arch, suites });
  form.props.onInput = () => {
    custom?.invalidate?.();
    render();
  };
  form.props.onSubmit = async (event) => {
    event.preventDefault();
    const data = input();
    if (/[/?#@\s]/.test(data.host) || (data.prefix && !validPath(data.prefix))) {
      error.text = tr('Check the host and path.');
      return;
    }
    // Keep the trigger focusable while the confirmation is prepared.
    if (submit.props['aria-disabled'] != null) return;
    submit.props['aria-disabled'] = 'true';
    try {
      if (data.format === 'deb') suites?.validate(suite);
      if (upstream && data.format === 'deb') {
        const targets = aptSuites(data).reduce((total, name) => {
          const selected = data.apt_selections?.find((item) => item.suite === name) || data;
          return total + selected.components.length * selected.architectures.length;
        }, 0);
        if (targets > 4096)
          throw new Error(tr('Reduce suite component and architecture combinations to 4,096 total.'));
      }
      if (custom) return await custom.review(data);
      // Confirmation needs the exact size and count for this pinned version.
      // Stream pages and keep just the first preview, never an entire inventory.
      const read = (params) =>
        api(
          endpoint(repo) + '/files' + query({ version: data.version, ...params }),
          undefined,
          undefined,
          signal,
        );
      let count = 0;
      let size = 0;
      let first = [];
      for await (const batch of fileWindows(read)) {
        if (!form.active || JSON.stringify(input()) !== JSON.stringify(data)) return;
        if (!count) first = batch.slice(0, 100);
        count += batch.length;
        size += batch.reduce((n, file) => n + file.size, 0);
        if (
          data.format === 'terraform' &&
          !data.key &&
          batch.some((file) => file.path.startsWith('providers/'))
        ) {
          key.focus();
          throw new Error(tr('Choose a key to sign Terraform provider checksums.'));
        }
        if (registryInfo[data.format] && count > 10000) {
          throw new Error(tr('More than 10,000 source files in this version.'));
        }
      }
      if (registryInfo[data.format] && size > 128 * 1024 * 1024) {
        throw new Error(tr('Source files exceed 128 MiB. Total ') + bytes(size));
      }
      const proposal = data.key && (await api(endpoint(repo) + '/install', data));
      if (!form.active || JSON.stringify(input()) !== JSON.stringify(data)) return;
      const agree = toggle(false);
      agree.props.required = true;
      const files = el(
        'details',
        {},
        el('summary', {}, tr('Source files ') + count + tr(' · ') + bytes(size)),
      );
      const pageError = alertBox();
      const more = btn(localized('Show more files', '파일 더 보기'), append);
      let shown = 0,
        after;
      async function append() {
        if (more.props.disabled) return;
        more.props.disabled = true;
        pageError.text = '';
        try {
          const batch = after ? (await read({ after, limit: 100 })).files : first;
          if (!files.active) return;
          more.before(...batch.map((file) => div('mono', file.path)));
          shown += batch.length;
          after = batch.at(-1)?.path;
          more.props.hidden = shown >= count || !after;
        } catch (err) {
          if (!signal?.aborted) pageError.text = explain(err);
        } finally {
          more.props.disabled = false;
        }
      }
      files.add(more, pageError);
      files.props.onToggle = () => {
        if (files.props.open && !shown) append();
      };
      const removed =
        config?.format === 'deb' && data.format === 'deb'
          ? aptSuites(config).filter((name) => !aptSuites(data).includes(name))
          : [];
      const fields = [
        div('row wrap', who(repo), badge(formats[data.format]), mono('v' + data.version)),
        div('box', small(tr('Public URL')), mono(publicBase(data))),
        files,
        data.format === 'deb' && aptSummary(data),
        removed.length > 0 &&
          div('error', tr('Suites removed from distribution · ') + removed.join(', ')),
        data.format === 'deb' &&
          proposal &&
          small(
            tr('Published APT priority · ') +
              aptPolicies[proposal.distribution.config.apt_policy || 'automatic'],
          ),
        data.key &&
          div(
            '',
            small(tr('Signing key · ') + data.key),
            mono(keys.find((k) => k.id === data.key).fingerprint),
          ),
        ...keyAddresses(data).map(([label, address]) => div('', small(label), mono(address))),
        ...pinnedAddresses(data),
        proposal && rotationDetails(data, proposal.extra_fingerprint),
        proposal &&
          div(
            'box stack',
            small(tr('Preview installation instructions')),
            mono(proposal.key_url || manualInstructions(data)),
            data.format === 'deb'
              ? aptInstructions(proposal, true)
              : proposal.commands.length > 0 &&
                  el('pre', { class: 'mono instructions' }, proposal.commands.join('\n')),
          ),
        config?.key &&
          div(
            'stack',
            small(tr('Previous public key URL')),
            keyAddresses(config).map(([, address]) => mono(address)),
          ),
        config &&
          div('error', tr('Existing v') + config.version + tr(' public distribution will be replaced.')),
        check(tr('Allow public access to this version without sign-in.'), agree),
      ];
      editor(
        'distribution-append',
        tr('Confirm public distribution'),
        fields,
        tr('Publish publicly'),
        () => api(endpoint(repo) + '/distribution', data),
      );
    } catch (err) {
      error.text = explain(err);
    } finally {
      submit.props['aria-disabled'] = null;
    }
  };
  render();
  return form;
}

// Compare the public address before every mutation. Keep the publication form
// bound to the original release rather than the recommended read alias.
function moveAddress(repo, current) {
  const host = el('input', { required: true, value: current.host, autofocus: true });
  const prefix = el('input', { value: current.prefix });
  const preview = (target) => api('/addresses/preview', target);
  const status = {
    primary: tr('Preferred'),
    candidate: tr('Verifying'),
    compatible: tr('Previous URL'),
    retired: tr('Retired'),
  };
  editor(
    'distribution-moveAddress',
    tr('Move distribution URL'),
    [
      field(tr('Host and port to review'), host),
      field(tr('Path to review'), prefix),
      small(tr('Enter a host and path. Look up the current URL to see all registered addresses.')),
    ],
    tr('Review impact'),
    () => preview({ repo, host: host.value.trim(), prefix: prefix.value.trim() }),
    review,
  );

  function review(plan) {
    const { target, addresses, origin, format, generation, revision } = plan;
    const matches = (a) => a.host === target.host && a.prefix === target.prefix;
    const selected = addresses.find(matches);
    const labels = {
      stage: tr('Add read URL'),
      promote: tr('Make preferred'),
      retire: tr('Retire permanently'),
    };
    const controls = [];
    const error = alertBox();
    const reasons = {
      'Move a hosted publication or a fork. Sources and groups have separate routing.': tr(
        'Only hosted repositories and forks can move URLs.',
      ),
      'This protocol requires its own host discovery or registry namespace.': tr(
        'This format uses separate discovery or a registry path.',
      ),
      'Retired paths are permanently reserved.': tr('Retired URLs cannot be reused.'),
      'This path is reserved for another protocol.': tr('Path reserved for another protocol.'),
      'Keep a prefix when moving a prefixed distribution.': tr(
        'Distributions on a subpath require a path after moving.',
      ),
      'Use a repository or central key before moving between hosts.': tr(
        'Choose per-repository or central keys before moving hosts.',
      ),
    };
    const absolute = plan.origin_required;
    const summary = div(
      'box stack',
      div(
        'row wrap',
        who(repo),
        badge(formats[format]),
        mono('ID ' + plan.repo_id + ' · v' + plan.version),
      ),
      addressRow(tr('Publishing origin'), publicBase(origin)),
      addressRow(tr('URL to review'), publicBase(target)),
    );
    const notice = div(
      'stack',
      small(
        tr(
          'Check DNS, certificates and how long to keep the previous host. Publish and upload URLs stay unchanged.',
        ),
      ),
      small(
        tr(
          'Update examples, absolute URLs, lockfiles, CI, share links, pinned bundles and public key URLs manually.',
        ),
      ),
      small(
        tr(
          'If moving the console, update passkey RP ID, callbacks, CLI contexts and CI URLs separately.',
        ),
      ),
      small(
        tr('Only the last access per address is stored. Consult external logs for earlier activity.'),
      ),
      absolute &&
        div('error', tr('Keep the original URL for absolute index URLs or a shared key path.')),
    );
    function option(action) {
      const agree = el('input', { type: 'checkbox' });
      agree.props.required = true;
      const confirm = {
        stage: tr('Both URLs serve the same version.'),
        promote: tr(
          'I checked reads, publishing, pinned versions and resumed downloads at the new URL.',
        ),
        retire: tr('I checked recent traffic and external settings. Retired URLs cannot be reused.'),
      };
      controls.push(
        btn(
          labels[action],
          () =>
            editor(
              'distribution-option',
              labels[action],
              [summary, notice, check(confirm[action], agree)],
              labels[action],
              () => api('/addresses', { target, action, generation, revision }),
            ),
          action === 'retire' ? 'danger' : 'primary',
        ),
      );
    }
    if (!plan.blocked && !selected) option('stage');
    if (!plan.blocked && selected && selected.state !== 'primary') {
      if (selected.verified) option('promote');
      else
        notice.add(
          small(tr('Read the current public version at this URL and refresh to enable promotion.')),
        );
      if (!absolute || !matches(origin)) option('retire');
    }
    const rows = addresses.map((a) =>
      div(
        'row wrap',
        div(
          'flex',
          badge(status[a.state]),
          mono(publicBase(a)),
          small(
            tr('State since ') +
              when(a.since) +
              tr(' · Last read ') +
              (a.last_used ? when(a.last_used) : tr('No record')),
          ),
        ),
        btn(tr('Look up URL'), async () => {
          try {
            review(await preview({ repo, host: a.host, prefix: a.prefix }));
          } catch (err) {
            error.text = explain(err);
          }
        }),
      ),
    );
    modal(
      'distribution-option2',
      tr('Move distribution URL'),
      div(
        'stack',
        summary,
        div('box stack', rows),
        notice,
        plan.blocked &&
          div(
            'error',
            reasons[plan.blocked] ||
              tr('Path overlaps another distribution, reserved URL or download page.'),
          ),
        error,
        actions(...controls),
      ),
    );
  }
}

async function distributionView(
  repo,
  head,
  access,
  container,
  source,
  archived,
  profile,
  reader = false,
) {
  const controller = new AbortController();
  const { signal } = controller;
  onLeave(() => controller.abort());
  const optional = (suffix) =>
    api(endpoint(repo) + suffix, undefined, undefined, signal).catch((err) => {
      if (err.status !== 404) throw err;
      return null;
    });
  // Installation may use a preferred alias. Only edit the canonical address
  // from /distribution and never combine different publication generations.
  const editable = !reader && !source && !archived && !access.approval_required && head;
  const installation = optional('/install');
  const controls =
    editable &&
    Promise.allSettled([
      profile?.published ? optional('/distribution') : null,
      profile?.format === 'oci' && !profile.published ? [] : sharedRead('/keys', signal),
    ]);
  const guide = await installation;
  if (signal.aborted) return;
  if (reader) {
    container.set(
      guide
        ? div('card distribution', await distributionGuide(guide, head, null, false, null, true, signal))
        : small(tr('No public distribution')),
    );
    return;
  }
  if (source) {
    if (!guide) throw new Error(tr('Installation instructions unavailable.'));
    container.set(
      div('card distribution', await distributionGuide(guide, head, null, source, null, false, signal)),
    );
    return;
  }
  const stack = div('stack');
  container.set(stack);
  if (guide)
    stack.add(
      div('card distribution', await distributionGuide(guide, head, null, false, null, false, signal)),
    );
  else
    stack.add(
      div(
        'box',
        el('h3', {}, tr('No public distribution')),
        small(tr('Choose a version and URL, then confirm publication.')),
      ),
    );
  if (archived) {
    stack.add(div('box', tr('Archived distributions cannot be changed.')));
  } else if (access.approval_required) {
    stack.add(div('box', tr('Public distribution is unavailable when approval is required.')));
  } else if (!head) {
    stack.add(
      empty(
        'file',
        tr('No published versions'),
        tr('Publish files first.'),
        link(tr('View files'), route(repo), 'btn'),
      ),
    );
  } else {
    const [origin, keys] = await controls;
    if (signal.aborted) return;
    if (origin.status === 'rejected' || keys.status === 'rejected') {
      const message = explain(origin.status === 'rejected' ? origin.reason : keys.reason);
      stack.add(div('error', message), btn(tr('Retry'), navigate));
      return;
    }
    // Missing or stale profile hints must not turn an edit into a fresh
    // publication. Verify unexpected changes against the canonical record.
    const current = guide && !profile?.published ? await optional('/distribution') : origin.value;
    if (current?.generation !== guide?.distribution.generation) {
      stack.add(
        div(
          'error',
          localized(
            'Distribution changed. Reload to edit.',
            '배포가 변경되었습니다. 다시 불러온 뒤 편집하세요.',
          ),
        ),
        btn(tr('Retry'), navigate),
      );
      return;
    }
    const original = current?.config;
    if (original) {
      stack.add(
        div(
          'box stack',
          div(
            'row spread wrap',
            el('h3', {}, tr('Move distribution URL')),
            btn(tr('Review URL migration'), () => moveAddress(repo, guide.distribution.config)),
          ),
          small(tr('Check additional URLs, change the preferred URL or retire an old one.')),
          addressRow(tr('Publishing origin'), publicBase(original)),
        ),
      );
    }
    if (profile?.format === 'oci' && !original)
      stack.add(link(localized('Open OCI instructions', 'OCI 사용 안내'), ociRoute(repo), 'btn'));
    else
      stack.add(
        distributionForm(repo, head, original || undefined, keys.value, null, profile?.format, signal),
      );
  }
  stack.add(
    div(
      'row wrap',
      link(tr('Manage signing keys'), accountUrl('keys'), 'btn'),
      link(tr('All public distributions'), accountUrl('distributions'), 'btn'),
    ),
  );
}

export {
  registries,
  distributionRoute,
  registryInfo,
  registryProxies,
  formats,
  publicBase,
  needsKey,
  formatPicker,
  publicObject,
  keysView,
  distributionsView,
  addressRow,
  keyAddresses,
  aptSuites,
  aptSummary,
  distributionGuide,
  distributionForm,
  moveAddress,
  distributionView,
};
