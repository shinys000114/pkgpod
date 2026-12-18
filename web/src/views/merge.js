// SPDX-License-Identifier: AGPL-3.0-only
import {
  empty,
  div,
  link,
  snapshotUrl,
  small,
  field,
  api,
  endpoint,
  explain,
  download,
  bytes,
  mono,
  btn,
  badge,
  modal,
  busy,
  saved,
  navigate,
  changesPanel,
  actions,
} from './app';
import { tr, localized } from './language';
import { select, alertBox, who } from './identity';
import { el } from './fields';
import { savedBranch } from './refs';

// A fork may advance during review. Pin the incoming version and the parent's
// expected head together, and reuse the reviewed request on an apply retry.
function mergeView({ name, head }, candidates, section) {
  const branches = candidates.filter((r) => r.name !== name && r.head > 0 && !r.group);
  if (!branches.length) {
    section.set(
      empty(
        'compare',
        tr('No repositories to compare'),
        tr('You need read access to a fork of this repository.'),
      ),
    );
    return;
  }
  const branch = select(tr('Fork repository'), [
    ['', tr('Select repository')],
    ...branches.map((r) => [r.name, r.name + ' · v' + r.head]),
  ]);
  const version = el('input', { type: 'number', min: 1, required: true, disabled: true });
  const error = alertBox();
  const button = el('button', { class: 'primary' }, tr('Preview merge'));
  const form = el(
    'form',
    { class: 'card distribution' },
    div(
      'row wrap spread',
      el('h3', {}, tr('Upstream repository')),
      link(name + tr(' · Current v') + head, snapshotUrl(name, head)),
    ),
    small(
      tr(
        'Select a direct fork. Compare both sides from the fork point or last merge. Repositories requiring approval cannot merge.',
      ),
    ),
    div('dist-fields', field(tr('Fork repository'), branch), field(tr('Fork version'), version)),
    error,
    div('row end', button),
  );
  const output = div('stack');
  let revision = 0;
  form.props.onInput = () => {
    revision++;
    error.set();
    output.set();
  };
  branch.props.onChange = () => {
    const selected = branches.find((r) => r.name === branch.value);
    version.value = version.props.max = selected?.head ?? '';
    version.props.disabled = !selected;
  };
  form.props.onSubmit = async (event) => {
    event.preventDefault();
    const input = {
      branch: branch.value,
      version: version.valueAsNumber,
      base: head,
      request_id: crypto.randomUUID(),
      resolutions: [],
    };
    const seq = ++revision;
    button.props.disabled = true;
    error.set();
    output.set();
    try {
      const preview = await api(endpoint(name) + '/merge/preview', input);
      if (seq !== revision || !form.active) return;
      output.set(mergeComparison(name, input, preview));
      output.find('h3').focus();
    } catch (err) {
      if (seq === revision) error.text = explain(err);
    } finally {
      button.props.disabled = false;
    }
  };
  section.set(div('stack', form, output));
}

function mergeVersion(label, repo, version, file) {
  const link = file && repo && download(repo, file.path, version);
  if (link)
    link.props['aria-label'] = label + ' ' + repo + ' ' + file.path + ' v' + version + tr(' Download');
  const size = file ? bytes(file.size) : tr('No file');
  const box = div(
    'box stack merge-version',
    div('row wrap spread', small(label + ' · v' + version + ' · ' + size), link),
  );
  if (file) box.add(mono(file.sha256));
  return box;
}

function mergeComparison(repo, input, preview, sourceLabel = null, pick = null) {
  const sourceRepo = sourceLabel ? repo : input.branch;
  const incoming = sourceLabel ? tr('Version to import') : tr('Fork');
  const destination = sourceLabel ? input.branch : repo;
  const { entries, conflicts, ancestor } = preview;
  const choices = new Map();
  const state = el('h3', { role: 'status', tabindex: '-1' });
  const action = pick ? (pick.action === 'hotfix' ? tr('Hotfix') : tr('Promote')) : tr('Merge');
  const confirm = btn(
    action + tr(' Review'),
    () => {
      const resolutions = Array.from(choices, ([path, side]) => ({ path, side }));
      confirmMerge(repo, { ...input, resolutions }, sourceLabel, pick, action);
    },
    'primary',
  );
  const summary = div('row wrap spread', state, confirm);
  const context = div(
    'row wrap',
    badge(tr('Common base · v') + ancestor, 'subtle'),
    link(tr('Source ') + destination + ' · v' + input.base, snapshotUrl(repo, input.base), 'btn'),
    link(
      (sourceLabel || tr('Fork ') + input.branch) + ' · v' + input.version,
      snapshotUrl(sourceRepo, input.version),
      'btn',
    ),
  );
  const changes = (entry) => entry.current?.sha256 !== entry.incoming?.sha256;
  function render() {
    const unresolved = conflicts - choices.size;
    const total = entries.filter(
      (item) => changes(item) && (choices.get(item.path) || item.side) === 'incoming',
    ).length;
    state.text = unresolved
      ? tr('Unresolved conflicts ') + unresolved + localized('', '건')
      : total
        ? tr('No conflicts · Upstream changes ') + total + localized('', '건')
        : pick
          ? tr('No changes to apply.')
          : entries.length
            ? tr('Record merge history only. File contents stay unchanged.')
            : tr('Nothing new to merge.');
    confirm.props.disabled = Boolean(unresolved) || !entries.length || Boolean(pick && !total);
  }
  const list = div('stack');
  const more = btn(localized('More paths', '경로 더 보기'), next);
  const ordered = [...entries].sort(
    (a, b) => Number(b.side === 'conflict') - Number(a.side === 'conflict'),
  );
  let offset = 0;
  function next() {
    const end = Math.min(offset + 24, ordered.length);
    for (; offset < end; offset++) {
      const item = ordered[offset];
      const conflict = item.side === 'conflict';
      const note = conflict
        ? badge(tr('Conflict'), 'delete')
        : badge(
            item.side === 'incoming'
              ? sourceLabel
                ? localized('Apply changes', '변경 반영')
                : tr('Accept fork')
              : tr('Keep original'),
            'subtle',
          );
      const row = div(
        'card distribution',
        div('row wrap spread', who(item.path), note),
        div(
          'dist-fields',
          mergeVersion(tr('Common base'), null, ancestor, item.ancestor),
          mergeVersion(tr('Original'), repo, input.base, item.current),
          mergeVersion(incoming, sourceRepo, input.version, item.incoming),
        ),
      );
      if (conflict) {
        const pick = select(tr('Resolve conflicts ') + item.path, [
          ['', tr('Choose content to keep')],
          ['current', item.current ? tr('Keep original file') : tr('Keep upstream deletion')],
          ['incoming', item.incoming ? incoming + tr(' Accept file') : incoming + tr(' deletion')],
        ]);
        pick.props.onChange = () => {
          if (pick.value) choices.set(item.path, pick.value);
          else choices.delete(item.path);
          note.text = pick.value ? tr('Resolve') : tr('Conflict');
          note.props.class = pick.value ? 'badge edit' : 'badge delete';
          render();
        };
        row.add(field(tr('Resolve conflicts ') + item.path, pick));
      }
      list.add(row);
    }
    if (offset === ordered.length) more.remove();
  }
  const view = div(
    'stack',
    summary,
    context,
    list,
    more,
    entries.length > 1 && btn(tr('Go to change summary'), () => state.focus()),
  );
  render();
  next();
  return view;
}

async function confirmMerge(repo, input, sourceLabel, pick, action) {
  const path = endpoint(repo) + (pick ? '/refs/selection' : sourceLabel ? '/refs/merge' : '/merge');
  const body = pick ? { ...pick, source: input } : input;
  const content = div('stack', small(tr('Checking selection.')));
  modal('merge-confirmMerge', action + tr(' Confirm'), content);
  try {
    const final = await api(path + '/preview', body);
    if (!content.active) return;
    if (final.conflicts) throw new Error(tr('Unresolved conflicts. Compare again.'));
    const changes = final.entries
      .filter((item) => item.side === 'incoming' && item.incoming?.sha256 !== item.current?.sha256)
      .map((item) => ({ path: item.path, before: item.current, after: item.incoming }));
    if (!final.entries.length) throw new Error(tr('Nothing new to merge.'));
    const error = alertBox();
    const apply = btn(
      action + tr(' Publish'),
      async () => {
        busy(true);
        error.set();
        try {
          const result = await api(path, body);
          if (sourceLabel) savedBranch(repo, input.branch, result);
          else saved(repo, result);
        } catch (err) {
          error.add(explain(err));
          if (err.status === 409) error.add(btn(tr('Refresh upstream'), navigate));
        } finally {
          busy(false);
        }
      },
      'primary',
    );
    content.set(
      div(
        'row wrap',
        who((sourceLabel || input.branch) + ' · v' + input.version),
        '→',
        who((sourceLabel ? input.branch : repo) + ' · v' + input.base),
      ),
      small(
        pick?.action === 'hotfix'
          ? tr('Publish a new pinned label and preserve existing branches.')
          : sourceLabel
            ? tr('Move only the target branch to a new version.')
            : tr('The fork and public distributions remain unchanged.'),
      ),
      changes.length
        ? div(
            'stack',
            small(tr('Publish upstream changes ') + changes.length + tr(' in a new version.')),
            changesPanel(changes),
          )
        : div('box', tr('Record a new version marking this merge and keep the original files.')),
      error,
      actions(apply),
    );
  } catch (err) {
    content.set(div('error', explain(err)), actions(btn(tr('Refresh upstream'), navigate)));
  }
}

export { mergeView, mergeComparison };
