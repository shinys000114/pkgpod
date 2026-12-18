// SPDX-License-Identifier: AGPL-3.0-only
import { panels } from './fields';
import { localized, tr } from './language';
import { formats, registryInfo, needsKey, distributionRoute, publicObject } from './distribution';
import { select, accountUrl, alertBox, accountPages, check } from './identity';
import {
  div,
  btn,
  formatIcon,
  small,
  field,
  link,
  route,
  badge,
  mono,
  copy,
  api,
  endpoint,
  td,
  icon,
  bytes,
  explain,
  table,
  createRepo,
  title,
  navigate,
  query,
  fileInfo,
  downloadUrl,
  noMatches,
  snapshotPager,
  search,
  empty,
} from './app';
import { el } from './fields';
import { ociRoute } from './oci';
import { syncRoute } from './sources';
import { podNavigation } from './navigation';
import { opsUrl } from './operations';
import { inspectedPackages } from './downloads';

function publicStatus(p) {
  return p.published
    ? localized('Public', '공개 중') + ' · ' + formats[p.published] + ' v' + p.version
    : localized('No public distribution', '공개 배포 없음');
}

function formatAdvice(format) {
  if (format === 'deb')
    return localized(
      'Place .deb files in pool/main/. Select suites, architectures and a signing key for APT.',
      'pool/main/ 아래에 .deb를 올리고 APT 배포판, 아키텍처와 서명 키를 선택하세요.',
    );
  if (format === 'rpm')
    return localized(
      'Upload .rpm files. Select a signing key to build repository metadata.',
      ' .rpm 파일을 올리고 메타데이터에 서명할 키를 선택하세요.',
    );
  if (format === 'oci')
    return localized(
      'Use docker push or ORAS. Repository names must be lowercase OCI components.',
      'docker push 또는 ORAS를 사용하세요. 저장소 이름은 OCI 규칙에 맞는 소문자여야 합니다.',
    );
  return (
    registryInfo[format]?.[1] ||
    localized(
      'Upload any files together. Restore individual files or the entire snapshot.',
      '여러 파일을 한 번에 게시하고 파일별로 또는 저장소 전체를 복원하세요.',
    )
  );
}

function creationChoice() {
  const [, , target, action, mode, format, name] = location.hash.split('/');
  if (
    action !== 'new' ||
    !Object.hasOwn(formats, format) ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)
  )
    return;
  if (target === 'groups' ? mode === 'group' : ['proxy', 'mirror'].includes(mode))
    return { mode, format, name };
}

function startHint({ name, profile }) {
  return div(
    'callout starter',
    div('flex', el('strong', {}, formats[profile.format]), small(formatAdvice(profile.format))),
    link(localized('Setup and commands', '설정과 명령어'), route(name, '/overview'), 'btn'),
  );
}

function overview({ name, head, profile: p }, section, source, admin) {
  const oci = p.format === 'oci';
  const commands = ['pkgpod repo show ' + name, 'pkgpod guide ' + p.format];
  if (p.published) commands.push('pkgpod distribution install ' + name);
  const step = (n, text, label, to) =>
    div('row wrap account-row', badge(n), div('flex', text), link(label, to, 'btn'));
  section.set(
    div(
      'stack',
      div(
        'panel',
        !head &&
          step(
            '1',
            source ? source.url : formatAdvice(p.format),
            source ? tr('Sync') : oci ? 'OCI' : localized('Original files', '원본 파일'),
            source ? syncRoute(name) : oci ? ociRoute(name) : route(name),
          ),
        admin &&
          !p.published &&
          !source &&
          needsKey(p.format) &&
          step(
            '2',
            localized('Prepare the signing key.', '배포 서명에 사용할 키를 준비하세요.'),
            tr('Signing keys'),
            accountUrl('keys'),
          ),
        !oci &&
          (p.published || admin) &&
          step(
            p.published ? '✓' : '→',
            publicStatus(p) + ' · ' + localized('Working version', '작업 버전') + ' v' + head,
            p.published ? tr('Installation') : tr('Public distribution'),
            distributionRoute(name),
          ),
        p.published &&
          p.version !== head &&
          div(
            'row wrap account-row',
            badge(localized('Unpublished changes', '미게시 변경'), 'pending'),
            link(tr('Compare'), route(name, '/diff/' + p.version + '/' + head), 'btn'),
            admin &&
              !source &&
              link(
                localized('Review public update', '공개 배포 업데이트 검토'),
                distributionRoute(name),
                'btn primary',
              ),
          ),
        !admin && !p.published && small(publicStatus(p)),
      ),
      div(
        'row wrap',
        head > 0 && link(tr('Version history'), route(name, '/versions'), 'btn'),
        p.published &&
          !oci &&
          admin &&
          link(localized('Published files', '배포 파일'), route(name, '/published'), 'btn'),
        source && link(tr('Sync'), syncRoute(name), 'btn'),
        link(tr('Permissions'), route(name, '/access'), 'btn'),
      ),
      admin && preferences(p, source),
      div(
        'card stack',
        el('h3', {}, 'CLI'),
        commands.map((cmd) => div('row spread', mono(cmd), copy(tr('Copy'), cmd))),
      ),
    ),
  );
}

async function publishedView({ name, profile }, section, encoded) {
  const directory = decodeURIComponent(encoded || '');
  const guide = await api(endpoint(name) + '/install');
  const { config, generation } = guide.distribution;
  const folder = (path) => route(name, '/published/' + encodeURIComponent(path));
  const base = directory ? directory + '/' : '';
  const crumbs = div('row wrap', link(formats[config.format] + ' v' + config.version, folder('')));
  if (directory)
    directory
      .split('/')
      .forEach((part, i, parts) => crumbs.add('/', link(part, folder(parts.slice(0, i + 1).join('/')))));
  const list = el('tbody', {});
  const status = alertBox();
  let after = '';
  const more = btn(tr('More files'), load);
  async function load() {
    more.props.disabled = true;
    try {
      const page = await api('/published-directory', { name, directory, after, generation });
      for (const item of page.items) {
        const path = base + item.path;
        const url = publicObject(config, path);
        const dir = item.path.endsWith('/');
        list.add(
          el(
            'tr',
            {},
            td(
              div(
                'row',
                icon(dir ? 'box' : 'file'),
                link(item.path, dir ? folder(path.slice(0, -1)) : url),
              ),
            ),
            td(dir ? '—' : bytes(item.size)),
            td(mono(item.sha256.slice(0, 12)), 'medium'),
            td(dir ? '' : copy(tr('Public URL'), url)),
          ),
        );
        after = item.path;
      }
      more.props.hidden = !page.more;
      status.text = '';
    } catch (err) {
      status.text = explain(err);
    } finally {
      more.props.disabled = false;
    }
  }
  section.set(
    div(
      'stack',
      div(
        'row wrap spread',
        crumbs,
        profile?.browse
          ? link(tr('Public URL'), publicObject(config, base), 'btn')
          : link(
              localized('Enable browser listing', '브라우저 목록 설정'),
              route(name, profile?.mode === 'group' ? '/settings' : '/overview'),
              'btn',
            ),
      ),
      small(
        localized(
          'Active distribution, including generated indexes. Mirrors and proxies can fetch file bodies on download.',
          '생성된 색인을 포함한 실제 배포 경로입니다. 미러와 프록시는 다운로드할 때 파일을 가져올 수 있습니다.',
        ),
      ),
      table(
        tr('File path'),
        [[tr('File path')], [tr('Size'), '20%'], ['SHA-256', '23%', 'medium'], ['', 52]],
        list,
      ),
      status,
      more,
    ),
  );
  await load();
}

function setupChecklist(session, repos) {
  const t = localized;
  const card = div('card stack'),
    progress = el('progress', { max: 5, value: 0 });
  const hide = btn(t('Dismiss setup', '시작 안내 닫기'), () => {
    podNavigation.dismiss(true);
    card.remove();
  });
  const status = div('stack');
  card.add(
    div('row wrap spread', el('strong', {}, t('Set up this instance', '서버 시작하기')), hide),
    progress,
    status,
  );
  const step = (done, label, href) =>
    div(
      'row wrap',
      badge(done ? '✓' : '○', done ? 'edit' : 'subtle'),
      typeof href === 'function' ? btn(label, href, 'text') : link(label, href),
    );
  Promise.all([api('/inspection'), api('/keys')])
    .then(([data, keys]) => {
      const repo = repos[0];
      const tasks = [
        [!session.dev, t('Administrator account', '관리자 계정'), accountUrl('users')],
        [data.volumes.some((v) => v.online), tr('Storage'), opsUrl('storage')],
        [!!repo, t('Create a repository', '저장소 생성'), createRepo],
        [
          repos.some((r) => r.head > 0),
          repo
            ? t('Publish the first version', '첫 버전 게시')
            : t('Choose a format before uploading', '업로드할 저장소 형식 선택'),
          repo ? route(repo.name) : createRepo,
        ],
        [
          data.repositories.some((r) => r.version !== null),
          t('Public address (optional)', '공개 주소 (선택)'),
          accountUrl('distributions'),
        ],
      ];
      progress.value = tasks.filter((r) => r[0]).length;
      status.set(
        ...tasks.map((row) => step(...row)),
        step(
          keys.length > 0,
          t('Signing key (format dependent)', '서명 키 (형식별 선택)'),
          accountUrl('keys'),
        ),
        small(t('Verify backups on the server host.', '백업 상태는 서버 호스트에서 확인하세요.')),
        mono('pkgpod verify-backup --input PATH'),
      );
    })
    .catch((e) => {
      status.text = explain(e);
    });
  return card;
}
function gettingStarted(session, repos) {
  return [
    title(accountPages.guide),
    div(
      'stack',
      session.admin && setupChecklist(session, repos),
      div(
        'card stack',
        el('h2', {}, localized('From upload to installation', '업로드부터 설치까지')),
        localized(
          'Publish files together to create a version. Choose that version under Public distribution to generate indexes and installation instructions. A later upload leaves the public version pinned.',
          '파일을 함께 게시하면 저장소 버전이 생깁니다. 공개 배포에서 버전을 선택하면 색인과 설치 안내가 생성됩니다. 파일을 더 올려도 공개 버전은 유지됩니다.',
        ),
        session.admin &&
          div(
            'row wrap',
            btn(tr('Create repository'), createRepo, 'primary', 'plus'),
            link(accountPages.server, accountUrl('server'), 'btn'),
          ),
      ),
      div(
        'card stack',
        el('h2', {}, localized('How content arrives', '콘텐츠를 가져오는 방식')),
        small(
          localized(
            'Hosted receives your uploads. Mirror keeps the selected upstream in sync. Proxy downloads files on demand. Fork starts an editable copy. Group combines repositories of one format.',
            'Hosted는 직접 게시합니다. Mirror는 선택한 원본을 동기화하고 Proxy는 요청 시 파일을 가져옵니다. Fork는 수정 가능한 사본을 만들고 Group은 같은 형식의 저장소를 묶습니다.',
          ),
        ),
      ),
      div(
        'card stack',
        el('h2', {}, localized('Choose a format', '형식 선택')),
        ...Object.entries(formats).map(([id, label]) =>
          el(
            'details',
            {},
            el('summary', {}, formatIcon(id), ' ', label),
            small(formatAdvice(id)),
            mono('pkgpod guide ' + id),
          ),
        ),
      ),
      div(
        'card stack',
        el('h2', {}, localized('Find a command or page', '명령과 페이지 찾기')),
        small(
          localized(
            'Ctrl+K or ⌘K opens search. Teams contain users. Groups combine repositories.',
            'Ctrl+K 또는 ⌘K로 화면을 찾습니다. 팀은 사용자 묶음이고 그룹은 저장소 묶음입니다.',
          ),
        ),
        mono('pkgpod guide'),
      ),
    ),
  ];
}

function preferences(p, source) {
  const format = select(tr('Distribution format'), Object.entries(formats));
  format.value = p.format;
  format.props.disabled = Boolean(source) || p.mode === 'group';
  const listing = el('input', { type: 'checkbox', checked: p.browse });
  const error = alertBox();
  const save = btn(
    localized('Save preferences', '기본 설정 저장'),
    async () => {
      save.props.disabled = true;
      try {
        await api('/repository-profiles', {
          name: p.name,
          format: format.value,
          browse: listing.checked,
          expected_revision: p.revision,
        });
        panel.props['data-dirty'] = 'false';
        await navigate();
      } catch (err) {
        error.text =
          err.status === 409
            ? localized(
                'Preferences changed. Refresh before saving.',
                '설정이 변경됐습니다. 새로 고침 후 다시 저장하세요.',
              )
            : explain(err);
      } finally {
        save.props.disabled = false;
      }
    },
    'primary',
  );
  const panel = div(
    'card stack',
    el('h3', {}, localized('Repository preferences', '저장소 기본 설정')),
    field(localized('Default for first publication', '최초 공개 배포 기본 형식'), format),
    small(
      localized(
        'Changing this preference leaves your files and current distribution intact.',
        '기본 형식을 바꿔도 원본 파일과 현재 공개 배포가 유지됩니다.',
      ),
    ),
    p.published !== 'oci' &&
      check(
        localized('List public directories in a browser', '브라우저에 공개 디렉터리 목록 제공'),
        listing,
      ),
    small(
      localized(
        'Anyone can enumerate published paths and hashes at the distribution URL. Applies to future releases too. OCI uses registry tools.',
        '누구나 배포 주소에서 공개된 경로와 해시를 볼 수 있습니다. 이후 배포에도 적용됩니다. OCI는 레지스트리 도구를 사용합니다.',
      ),
    ),
    error,
    div('row', save),
  );
  panel.props.onInput = () => {
    panel.props['data-dirty'] = String(format.value !== p.format || listing.checked !== p.browse);
  };
  return panel;
}

function uploadDestination(file, format, prefix = 'pool/main/') {
  const path = file.webkitRelativePath?.split('/').slice(1).join('/');
  if (path) return path;
  return format === 'deb' && /\.(deb|dsc)$/.test(file.name) ? prefix + file.name : file.name;
}

// Filename hints never replace the archive metadata used for indexing.
// Keep every source path reachable, including nonstandard names and signatures.
function packageHint(format, file) {
  const name = file.path.split('/').at(-1);
  const patterns = {
    deb: /^([^_]+)_([^_]+)_([^_]+)\.deb$/,
    rpm: /^(.+)-([^-]+-[^-]+)\.([^.]+)\.rpm$/,
    ipk: /^([^_]+)_([^_]+)_([^_]+)\.ipk$/,
    pypi: /^([^-]+)-([^-]+)-.*-([^-]+)\.whl$/,
    conda: /^(.+)-([^-]+)-([^-]+)\.(?:conda|tar\.bz2)$/,
    cran: /^([^_]+)_([^_]+)\.tar\.gz$/,
    cargo: /^(.+?)-(\d+\.\d+\.\d+.*)\.crate$/,
    helm: /^(.+?)-(\d+\.\d+\.\d+.*)\.tgz$/,
    npm: /^(.+?)-(\d+\.\d+\.\d+.*)\.tgz$/,
    gems: /^(.+?)-(\d+\..*)\.gem$/,
  };
  const match = patterns[format]?.exec(name);
  return match ? match.slice(1) : [name];
}

async function packageView({ name, head, profile }, section, access) {
  const inspected = inspectedPackages(name, head);
  const load = (params, signal) =>
    api(endpoint(name) + '/files' + query({ version: head, ...params }), undefined, undefined, signal);
  const { files } = await load({ limit: 101 });
  const result = div('');
  function render(items) {
    if (items.length) {
      const view = el(panels['package-browser'], {});
      view.viewProps = {
        rows: items.map((file) => {
          const [nameHint, version, target] = packageHint(profile.format, file);
          return {
            name: nameHint,
            version,
            target,
            path: file.path,
            size: file.size,
            displaySize: bytes(file.size),
            open: () => fileInfo(name, file, head, access, inspected),
            url: downloadUrl(name, file.path, head),
          };
        }),
      };
      return result.set(div('package-browser', view));
    }
    result.set(noMatches());
  }
  const pager = snapshotPager(load, files, render, () => result.set());
  const filter = search(tr('Search paths or hashes'), pager.search);
  section.set(
    div(
      'stack',
      div('row wrap spread', filter, inspected.lookup, badge(formats[profile.format] + ' · v' + head)),
      small(
        localized(
          'Version and target hints come from filenames. Open a row to inspect the original. Public indexes use package metadata.',
          '버전과 대상은 파일명에서 추정합니다. 행을 열면 원본을 확인할 수 있습니다. 배포 색인은 패키지 메타데이터를 사용합니다.',
        ),
      ),
      pager.view,
      result,
    ),
  );
  if (files.length) pager.display();
  else {
    pager.view.props.hidden = true;
    result.add(
      empty(
        'box',
        tr('No files'),
        formatAdvice(profile.format),
        link(localized('Original files', '원본 파일'), route(name), 'btn'),
      ),
    );
  }
}

export {
  publicStatus,
  creationChoice,
  formatAdvice,
  startHint,
  overview,
  publishedView,
  setupChecklist,
  gettingStarted,
  preferences,
  uploadDestination,
  packageView,
};
