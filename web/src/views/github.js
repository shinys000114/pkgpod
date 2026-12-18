// SPDX-License-Identifier: AGPL-3.0-only
import { labelMap, tr, localized } from './language';
import { el } from './fields';
import { alertBox, who, editor, select, check } from './identity';
import { btn, badge, small, mono, api, explain, div, field, title, navigate, link, when } from './app';
import { opsTabs, opsUrl } from './operations';

const installationsApi = '/github/installations';
const appFeatures = labelMap(() => ({
  checks: tr('PR checks'),
  comment: tr('PR comment'),
  branch: tr('Branch'),
  release: tr('Compare releases'),
  candidate: tr('Candidate bundle'),
  environment: tr('Environment'),
  deployment: tr('Deployment result'),
}));
const appStates = labelMap(() => ({
  active: tr('Active'),
  suspended: tr('Installation suspended'),
  removed: tr('Removed'),
  ok: tr('Sync complete'),
  queued: tr('Queued'),
  failed: tr('Failed'),
  blocked: tr('Needs review'),
  'rate-limited': tr('API rate limit'),
  'transport-error': tr('Connection failed'),
  pending: tr('Awaiting results'),
}));

function importAppData(installations, report) {
  const file = el('input', { type: 'file', required: true, accept: '.json,application/json' });
  const error = alertBox();
  const button = btn(report ? tr('Review results') : tr('Review inventory'), async () => {
    error.text = '';
    try {
      const selected = file.element.files[0];
      if (!selected || selected.size > 1048576) throw Error(tr('Choose a JSON file up to 1 MiB.'));
      const data = JSON.parse(await selected.text());
      const current = installations.find((item) => item.inventory.installation === data.installation);
      const labels = [
        who(tr('Installation ID ') + data.installation),
        badge(tr('Current revision ') + (current?.revision || 0)),
      ];
      let path, body;
      if (report) {
        if (!current || !Array.isArray(data.updates))
          throw Error(tr('Select a result file for a registered installation.'));
        labels.push(
          small(tr('Target revision ') + data.base + ' · ' + data.updates.length + localized('', '건')),
          ...data.updates.map((item) =>
            mono(item.repository_id + ' · ' + appFeatures[item.feature] + ' · ' + appStates[item.state]),
          ),
        );
        path = 'report';
        body = data;
      } else {
        if (!Array.isArray(data.repositories))
          throw Error(tr('Choose the complete repository list per installation.'));
        const removed = (current?.targets || []).filter((target) => {
          const original = current.inventory.repositories.find(
            (repo) => repo.id === target.repository_id,
          );
          return !data.repositories.some(
            (repo) =>
              repo.id === original.id &&
              repo.full_name.toLowerCase() === original.full_name &&
              repo.private === original.private,
          );
        });
        labels.push(
          who(data.account),
          small('App ' + data.app_id + ' · ' + appStates[data.state]),
          small(
            tr('Repository ') +
              data.repositories.length +
              tr(' · Disconnected ') +
              removed.length +
              localized('', '개'),
          ),
          ...removed.map((target) => mono(tr('Disconnect · ') + target.pkgpod)),
          small(
            tr(
              'Select new repositories manually. Reactivating an installation does not reconnect it automatically.',
            ),
          ),
        );
        path = 'refresh';
        body = { inventory: data, base: current?.revision || 0 };
      }
      editor(
        'github-importAppData',
        report ? tr('Check integration results') : tr('Check installations'),
        labels,
        tr('Apply'),
        () => api(installationsApi + '/' + path, body),
      );
    } catch (err) {
      error.text = explain(err);
    }
  });
  return div(
    'stack',
    field(report ? tr('Runner results JSON') : tr('Installations JSON'), file),
    button,
    error,
  );
}

function appSelection(connection, repos) {
  const { inventory, targets, enabled, revision } = connection;
  const active = el('input', {
    type: 'checkbox',
    checked: enabled,
    disabled: inventory.state !== 'active',
  });
  const fields = inventory.repositories.map((repository) => {
    const old = targets.find((item) => item.repository_id === repository.id);
    const selected = el('input', { type: 'checkbox', checked: !!old });
    const target = select(tr('pkgpod target'), [
      ['', tr('Select repository')],
      ...repos.filter((r) => !r.group).map((r) => [r.name, r.name]),
    ]);
    target.value = old?.pkgpod || '';
    const workflow = el('input', {
      type: 'number',
      value: old?.workflow_id,
      min: 1,
      required: true,
      max: Number.MAX_SAFE_INTEGER,
    });
    const features = Object.entries(appFeatures).map(([key, label]) => {
      const input = el('input', { type: 'checkbox', checked: old?.features.includes(key) });
      return { key, input, control: check(label, input) };
    });
    const settings = div(
      'stack',
      field(tr('pkgpod repository'), target),
      field(tr('Workflow ID'), workflow),
      div('row wrap', ...features.map((f) => f.control)),
    );
    const refresh = () => {
      settings.props.hidden = target.props.disabled = workflow.props.disabled = !selected.checked;
    };
    selected.props.onChange = refresh;
    refresh();
    return {
      selected,
      element: div(
        'box stack',
        check(
          repository.full_name + ' · ' + (repository.private ? tr('Private') : tr('Public')),
          selected,
        ),
        settings,
      ),
      read: () => ({
        repository_id: repository.id,
        pkgpod: target.value,
        workflow_id: workflow.valueAsNumber,
        features: features.filter((f) => f.input.checked).map((f) => f.key),
      }),
    };
  });
  editor(
    'github-appSelection',
    tr('Select repositories and features'),
    [
      who(inventory.account + ' · ' + inventory.installation),
      check(tr('Enable integration'), active),
      small(tr('Enable PR checks for PR comments. This preserves pkgpod account permissions.')),
      ...fields.map((f) => f.element),
    ],
    tr('Save selection'),
    () =>
      api(installationsApi + '/select', {
        base: revision,
        installation: inventory.installation,
        enabled: active.checked,
        targets: fields.filter((f) => f.selected.checked).map((f) => f.read()),
      }),
  );
}

function exportSelection(view) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(view, null, 2)], { type: 'application/json' }),
  );
  const anchor = el('a', {
    href: url,
    download: 'github-' + view.inventory.installation + '-r' + view.revision + '.json',
  });
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function githubAppsView(repos) {
  const items = await api(installationsApi);
  return [
    title(
      'GitHub App',
      btn(tr('Refresh'), () => navigate()),
      tr('Choose repositories and features for each installation and review runner results.'),
    ),
    div(
      'stack',
      div(
        'box stack',
        el('strong', {}, localized('Publish from GitHub Actions', 'GitHub Actions에서 게시')),
        small(
          localized(
            'For package uploads, open CI/CD integration in the destination repository. Use GitHub App below for installation inventory, checks and runner reports.',
            '패키지 업로드는 대상 저장소의 CI/CD 연결에서 설정합니다. 아래 GitHub App은 설치 목록, 검사 결과와 실행기 보고를 관리합니다.',
          ),
        ),
        div(
          'row wrap',
          link(tr('All repositories'), '#/', 'btn'),
          link(opsTabs.deliveries, opsUrl('deliveries'), 'btn'),
        ),
      ),
      div(
        'card stack',
        small(tr('Import lists and results from trusted runners. Exclude tokens and private keys.')),
        div('row wrap', importAppData(items, false), importAppData(items, true)),
      ),
      ...items.map((view) => {
        const { inventory: i } = view;
        return div(
          'card stack',
          div(
            'row wrap spread',
            el('h3', {}, i.account + tr(' · Installation ') + i.installation),
            badge(
              i.state === 'active'
                ? view.enabled
                  ? tr('Enabled')
                  : localized('Disabled', '사용 중지')
                : appStates[i.state],
            ),
          ),
          small('App ' + i.app_id + tr(' · Revision ') + view.revision + ' · ' + when(view.updated_at)),
          small(
            i.events ? tr('External event relay enabled') : tr('Events disabled · Reconcile on runner'),
          ),
          small(
            view.reported_at
              ? tr('Last result received ') + when(view.reported_at)
              : tr('No results received.'),
          ),
          ...view.targets.map((target) => {
            const repo = i.repositories.find((r) => r.id === target.repository_id);
            return div(
              'box stack',
              who(repo.full_name + ' → ' + target.pkgpod),
              small(
                tr('Workflow ') +
                  target.workflow_id +
                  ' · ' +
                  (repo.private ? tr('Private') : tr('Public')),
              ),
              view.unavailable.includes(target.pkgpod) &&
                badge(tr('Target repository unavailable'), 'delete'),
              div(
                'row wrap',
                ...target.features.map((feature) => {
                  const status = view.statuses.find(
                    (s) => s.repository_id === repo.id && s.feature === feature,
                  );
                  return badge(
                    appFeatures[feature] +
                      ' · ' +
                      (status ? appStates[status.state] : localized('No results', '결과 없음')),
                  );
                }),
              ),
            );
          }),
          div(
            'row wrap',
            i.state !== 'removed' &&
              btn(tr('Select repositories and features'), () => appSelection(view, repos), 'primary'),
            btn(tr('Export runner settings'), () => exportSelection(view)),
          ),
        );
      }),
    ),
  ];
}

export { importAppData, appSelection, githubAppsView };
