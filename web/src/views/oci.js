// SPDX-License-Identifier: AGPL-3.0-only
import {
  route,
  div,
  copy,
  small,
  distributionLocation,
  link,
  field,
  modal,
  api,
  endpoint,
  query,
  search,
  empty,
  noMatches,
  btn,
  badge,
  mono,
  bytes,
  fileInfo,
} from './app';
import { el } from './fields';
import { fileWindows } from './fileWindows';
import { onLeave } from './lifetime';
import { tr, localized } from './language';
import { accountUrl, select, who } from './identity';

const ociRoute = (repo, version) => route(repo, '/oci' + (version == null ? '' : '/' + version));
const ociComponent = (value) => /^[a-z0-9]+(?:(?:__?|[.]|-+)[a-z0-9]+)*$/.test(value);

// The registry protocol addresses the current head. Read a versioned snapshot
// through the console session instead, including its then-current tag links.
function collectImages(images, repo, files) {
  for (const file of files) {
    if (!file.path.startsWith('oci/')) continue;
    const match = /^oci\/(.+)\/@\/(manifests|tags|blobs)\/([^/]+)$/.exec(file.path);
    if (!match || !/^[a-f0-9]{64}$/.test(file.sha256)) continue;
    const [, name, kind, value] = match;
    if (repo.length + 1 + name.length > 255 || !name.split('/').every(ociComponent)) continue;
    if (kind === 'tags' ? !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(value) : value !== file.sha256)
      continue;
    if (!images.has(name)) images.set(name, { name, manifests: new Map(), blobs: 0, blobSize: 0 });
    const image = images.get(name);
    if (kind === 'blobs') {
      image.blobs++;
      image.blobSize += file.size;
      continue;
    }
    const digest = 'sha256:' + file.sha256;
    if (!image.manifests.has(digest)) image.manifests.set(digest, { digest, tags: [] });
    const entry = image.manifests.get(digest);
    if (kind === 'tags') entry.tags.push(value);
    else entry.file = file;
  }
}

function ociCommand(label, command) {
  return div(
    'stack',
    div('row spread', el('h3', {}, label), copy(label + tr(' Copy'), command)),
    el('pre', { class: 'box instructions mono' }, command),
  );
}
function ociLogin(session) {
  if (session.dev) return small(tr(' Development mode allows anonymous access.'));
  return div(
    'stack',
    ociCommand(tr('Registry login'), 'docker login ' + distributionLocation.host),
    div(
      '',
      small(tr('Use your username and an API token for this repository as the password.')),
      link(tr('My tokens'), accountUrl('tokens')),
    ),
  );
}
function ociPull(repo, image, entry, historical, session) {
  const base = distributionLocation.host + '/' + repo + '/' + image.name;
  const fixed = base + '@' + entry.digest;
  const body = div(
    'stack',
    ociLogin(session),
    ociCommand(tr('Container image · Pull by digest'), 'docker pull ' + fixed),
  );
  if (historical) {
    body.add(small(tr('Tags can move. Use digests for historical versions.')));
  } else if (entry.tags.length) {
    const tag = select(
      tr('Tag'),
      entry.tags.map((t) => [t, t]),
    );
    const output = div('');
    tag.props.onChange = () =>
      output.set(ociCommand(tr('Pull by tag'), 'docker pull ' + base + ':' + tag.value));
    tag.props.onChange();
    if (entry.tags.length > 1) body.add(field(tr('Tag'), tag));
    body.add(output);
  }
  const http = distributionLocation.protocol === 'http:' ? '--plain-http ' : '';
  body.add(ociCommand(tr('OCI artifact · ORAS'), 'oras pull ' + http + fixed));
  modal('oci-ociPull', tr('OCI downloads'), body);
}

async function ociView({ name, head }, rawVersion, section, access, session) {
  const version = rawVersion == null ? head : Number(rawVersion);
  if (!Number.isSafeInteger(version) || version < 0 || version > head)
    throw new Error(tr('Check repository version.'));
  const historical = version !== head;
  const controller = new AbortController();
  onLeave(() => controller.abort());
  const read = (version) => (params) =>
    api(
      endpoint(name) + '/files' + query({ version, ...params }),
      undefined,
      undefined,
      controller.signal,
    );
  const images = new Map();
  for await (const files of fileWindows(read(version), { mode: 'prefix', q: 'oci/' })) {
    collectImages(images, name, files);
  }
  // A historical tag can point to a manifest that is no longer served.
  // For a single manifest, use an indexed path lookup rather than searching
  // the entire current snapshot. For many, batch the manifest lookup.
  const retained = new Set();
  if (historical) {
    const wanted = new Map();
    for (const image of images.values()) {
      for (const { file } of image.manifests.values()) {
        if (file) wanted.set(file.path, file.sha256);
      }
    }
    if (wanted.size) {
      const selector =
        wanted.size === 1
          ? { mode: 'exact', q: wanted.keys().next().value }
          : { mode: 'literal', q: '/@/manifests/' };
      for await (const files of fileWindows(read(head), selector)) {
        for (const file of files) {
          if (wanted.get(file.path) === file.sha256) retained.add(file.path);
        }
        if (retained.size === wanted.size) break;
      }
    }
  }
  const number = el('input', { type: 'number', min: 0, max: head, value: version, required: true });
  const controls = el(
    'form',
    { class: 'row wrap controls' },
    field(tr('Repository version'), number),
    el('button', {}, tr('Look up')),
    rawVersion != null && link(tr('Current version'), ociRoute(name), 'btn'),
  );
  controls.props.onSubmit = (event) => {
    event.preventDefault();
    location.hash = ociRoute(name, number.valueAsNumber);
  };
  const items = [];
  let tags = 0;
  for (const image of images.values()) {
    for (const entry of image.manifests.values()) {
      items.push({ image, entry });
      tags += entry.tags.length;
    }
  }
  items.sort(
    (a, b) => a.image.name.localeCompare(b.image.name) || b.entry.tags.length - a.entry.tags.length,
  );
  const result = div('stack');
  const body = div(
    'stack',
    controls,
    historical &&
      div(
        'callout',
        'v' +
          version +
          tr(' tags and digests. Only manifests retained in v') +
          head +
          tr(' are available in the registry.'),
      ),
    div(
      'row spread wrap',
      el('h3', {}, 'OCI · v' + version),
      small(tr('Manifests ') + items.length + tr(' · Tags ') + tags + localized('', '개')),
    ),
    result,
  );
  if (items.length) {
    result.before(search(tr('Search images, tags or digests'), render));
    render('');
  } else {
    result.add(
      empty(
        'box',
        tr('No OCI manifests'),
        historical
          ? tr('Choose another version.')
          : tr('Published images and artifacts will appear here.'),
      ),
    );
  }
  if (!historical && access.publish) {
    const sample = distributionLocation.host + '/' + name + '/demo/app:latest';
    body.add(
      el(
        'details',
        { open: !items.length, class: 'card distribution' },
        el('summary', {}, tr('Publish a Docker image')),
        div(
          'stack',
          ociLogin(session),
          small(tr('Replace local-app:latest with your local image name.')),
          ociCommand(
            tr('Publish image'),
            'docker tag local-app:latest ' + sample + '\ndocker push ' + sample,
          ),
        ),
      ),
    );
  }
  section.set(body);

  function render(query) {
    const matching = items.filter(
      ({ image, entry }) =>
        !query ||
        image.name.includes(query) ||
        entry.digest.includes(query) ||
        entry.tags.some((tag) => tag.toLowerCase().includes(query)),
    );
    result.set();
    if (!matching.length) return result.add(noMatches());
    const more = btn(tr('More manifests'), next);
    result.add(more);
    let offset = 0;
    function next() {
      const end = Math.min(offset + 30, matching.length);
      for (; offset < end; offset++) {
        const { image, entry } = matching[offset];
        const { digest, tags, file } = entry;
        const present = !historical || (file && retained.has(file.path));
        const action =
          file && present
            ? btn(
                localized(' Download', '받기'),
                () => ociPull(name, image, entry, historical, session),
                'primary',
                'download',
              )
            : badge(file ? tr('Missing from current version') : tr('No manifests'), 'delete');
        if (action.tag === 'button') action.props['data-entry'] = '';
        more.before(
          div(
            'card distribution',
            div('row spread wrap', who(image.name), action),
            div(
              'row wrap',
              tags.length ? tags.map((tag) => badge(tag)) : badge(tr('No tags'), 'subtle'),
            ),
            div('row', div('flex', mono(digest)), copy(tr('Copy digest'), digest)),
            div(
              'row wrap spread',
              small(tr('Full image path · Blobs ') + image.blobs + tr(' · ') + bytes(image.blobSize)),
              file && btn(tr('Manifest details'), () => fileInfo(name, file, version), 'text'),
            ),
          ),
        );
      }
      if (offset === matching.length) more.remove();
    }
    next();
  }
}

export { ociRoute, ociComponent, ociView };
