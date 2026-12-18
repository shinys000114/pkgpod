// SPDX-License-Identifier: AGPL-3.0-only
import { accountUrl, editor, who, check } from './identity';
import { el } from './fields';
import { tr } from './language';
import {
  div,
  badge,
  field,
  small,
  api,
  endpoint,
  dialog,
  notice,
  btn,
  link,
  when,
  route,
  title,
  empty,
} from './app';

const trashRoute = accountUrl('trash');

function trashControls(repo, head) {
  function move() {
    const days = el('input', { type: 'number', min: 1, max: 3650, step: 1, value: 30, required: true });
    const confirm = el('input', { type: 'checkbox', required: true });
    editor(
      'trash-move',
      tr('Move to trash'),
      [
        div('row wrap', who(repo), badge(tr('Current v') + head)),
        field(tr('Minimum retention (days)'), days),
        small(tr('Choose 1–3,650 days. Expiry does not delete automatically.')),
        check(tr('Hide the repository and block file access. Its name stays reserved.'), confirm),
      ],
      tr('Move to trash'),
      () => {
        if (!Number.isSafeInteger(head)) throw new Error(tr('Use the CLI to specify an exact version.'));
        return api(endpoint(repo) + '/trash', { expected_version: head, days: days.valueAsNumber });
      },
      () => {
        dialog.close();
        location.hash = trashRoute;
        notice(repo + tr(' Repository moved to trash.'));
      },
    );
  }
  return div(
    'card distribution',
    el('h3', {}, tr('Repository trash')),
    small(
      tr(
        'Disable public distributions and share links first. Repositories in groups or bundles, with active rollback plans or requiring approval cannot move to trash.',
      ),
    ),
    div('row wrap', btn(tr('Move to trash'), move, 'danger'), link(tr('View trash'), trashRoute, 'btn')),
  );
}

function recoverRepo(item) {
  editor(
    'trash-recoverRepo',
    tr('Restore repository'),
    [
      div('row wrap', who(item.repo), badge('v' + item.version)),
      small(tr('Trash ID ') + item.id + tr(' · Moved at ') + when(item.deleted_at)),
      small(
        tr('Restore under the original name in read-only mode. Unarchive in Settings to publish again.'),
      ),
    ],
    tr('Restore as read only'),
    () => {
      if (!Number.isSafeInteger(item.id)) throw new Error(tr('Use the CLI for an exact trash ID.'));
      return api('/trash/' + encodeURIComponent(item.repo) + '/restore', { id: item.id });
    },
    (restored) => {
      dialog.close();
      location.hash = route(restored.name, '/settings');
      notice(restored.name + tr(' Repository restored as read only.'));
    },
  );
}

async function trashView() {
  const items = await api('/trash');
  const rows = items.map((item) =>
    div(
      'row wrap spread account-row',
      div(
        'flex',
        div('row wrap', who(item.repo), badge('v' + item.version), small(tr('ID ') + item.id)),
        div('', small(tr('Moved by ') + item.actor + ' · ' + when(item.deleted_at))),
        small(tr('Minimum retention ends ') + when(item.eligible_at)),
      ),
      btn(tr('Restore repository'), () => recoverRepo(item)),
    ),
  );
  return [
    title(
      tr('Trash'),
      link(tr('Repository list'), '#/', 'btn'),
      tr(
        'Server administrators can restore these repositories. Retention expiry does not delete automatically.',
      ),
    ),
    rows.length
      ? div('panel', rows)
      : empty('box', tr('Trash is empty'), tr('Move repositories to trash from repository settings.')),
  ];
}

export { trashControls, trashView };
