// SPDX-License-Identifier: AGPL-3.0-only
import {
  dialog,
  navigate,
  notice,
  link,
  snapshotUrl,
  endpoint,
  api,
  div,
  field,
  small,
  modal,
  query,
  publish,
  explain,
  actions,
  btn,
  badge,
  diffUrl,
} from './app';
import { tr, localized } from './language';
import { el } from './fields';
import { select, editor, who, alertBox } from './identity';
import { mergeComparison } from './merge';

function savedBranch(repo, branch, result) {
  dialog.close();
  navigate();
  notice(
    branch + ' · v' + result.version + tr(' Published'),
    link(tr('Published version'), snapshotUrl(repo, result.version), ''),
  );
}

async function referencesView(repo, access, settings, section) {
  const path = endpoint(repo) + '/refs';
  const { default_branch, refs } = await api(path);
  const branches = refs.filter((r) => r.kind === 'branch');
  const current = branches.find((r) => r.name === default_branch);
  const labels = refs.filter((r) => r.kind !== 'branch');
  const names = { branch: tr('Branch'), label: tr('Movable label'), fixed: tr('Pinned label') };
  const manage = access.manage && !settings?.archived;
  const write = access.publish && !settings?.archived;
  const versionField = (n) => el('input', { type: 'number', min: 1, required: true, value: n });
  const edit = (action, name, expected, version) => api(path, { action, name, expected, version });
  function create() {
    const name = el('input', { required: true, autocomplete: 'off', autofocus: true });
    const kind = select(tr('Kind'), Object.entries(names));
    const version = versionField(current.version);
    const warning = div('box', tr('Pinned labels cannot be moved or deleted.'));
    warning.props.hidden = true;
    kind.props.onChange = () => {
      warning.props.hidden = kind.value !== 'fixed';
    };
    editor(
      'refs-create',
      tr('Create branch or label'),
      [
        field(tr('Kind'), kind),
        field(localized('Name', '이름'), name),
        field(tr('Base version'), version),
        small(tr('Point to an existing version without creating a new one.')),
        warning,
      ],
      tr('Create'),
      () => edit(kind.value, name.value, 0, version.valueAsNumber),
    );
  }
  function move(ref) {
    const version = versionField(ref.version);
    editor(
      'refs-move',
      tr('Move label'),
      [who(ref.name + tr(' · Current v') + ref.version), field(tr('Destination version'), version)],
      tr('Move'),
      () => edit('move', ref.name, ref.version, version.valueAsNumber),
    );
  }
  function remove(ref) {
    editor(
      'refs-remove',
      names[ref.kind] + tr(' Remove'),
      [
        who(ref.name + ' · v' + ref.version),
        small(tr('Remove this name only. Published versions remain available.')),
      ],
      tr('Delete'),
      () => edit('delete', ref.name, ref.version, 0),
    );
  }
  function changeDefault(ref) {
    editor(
      'refs-changeDefault',
      tr('Change default branch'),
      [
        who(current.name + ' · v' + current.version + ' → ' + ref.name + ' · v' + ref.version),
        small(tr('Requests without an explicit version or branch use this branch.')),
      ],
      tr('Changed'),
      () => edit('default', ref.name, current.version, ref.version),
    );
  }
  async function upload(ref) {
    const content = div('stack', small(tr('Checking base version.')));
    modal('refs-upload', tr('Publish branch files'), content);
    try {
      const snapshot = await api(
        endpoint(repo) + '/files' + query({ version: ref.version, limit: 101 }),
      );
      if (content.active && dialog.open)
        publish(
          repo,
          { ...snapshot, partial: snapshot.files.length > 100 },
          settings?.rules,
          [],
          ref.name,
        );
    } catch (err) {
      content.set(div('error', explain(err)), actions());
    }
  }
  function row(ref) {
    const branch = ref.kind === 'branch';
    const active = branch && ref.name === default_branch;
    const controls = div(
      'row wrap',
      branch && write && btn(tr('Publish files'), () => upload(ref), '', 'upload'),
      branch &&
        manage &&
        !active &&
        !access.approval_required &&
        btn(tr('Make default'), () => changeDefault(ref)),
      manage && ref.kind === 'label' && btn(tr('Move'), () => move(ref)),
      manage && !active && ref.kind !== 'fixed' && btn(tr('Delete'), () => remove(ref), 'danger'),
    );
    return el(
      'div',
      {
        class: 'row wrap spread account-row',
        role: 'group',
        'aria-label': names[ref.kind] + ' ' + ref.name,
      },
      div(
        'row wrap',
        who(ref.name),
        link('v' + ref.version, snapshotUrl(repo, ref.version)),
        active && badge(localized('Default', '기본')),
        !branch && badge(names[ref.kind], 'subtle'),
      ),
      controls,
    );
  }
  section.set(
    div(
      'stack',
      div(
        'row wrap spread',
        el('h3', {}, tr('Branch ') + branches.length + localized('', '개')),
        manage && btn(tr('Create branch or label'), create, 'primary', 'plus'),
      ),
      small(
        tr('Version numbers span the repository. The default branch may point to an earlier version.'),
      ),
      div('panel', branches.map(row)),
      el('h3', {}, tr('Labels ') + labels.length + localized('', '개')),
      labels.length ? div('panel', labels.map(row)) : small(tr('No labels.')),
      referenceComparison(
        repo,
        branches,
        refs,
        current,
        write && access.maintain && !access.approval_required,
        manage && access.release,
      ),
    ),
  );
}

function referenceComparison(repo, branches, refs, current, canMerge, canFix) {
  const optionFor = (ref) => [ref.name, ref.name + ' · v' + ref.version];
  const destination = select(tr('Target branch'), branches.map(optionFor));
  destination.value = current.name;
  const source = select(tr('Source branch or label'), [
    ['', tr('Enter version')],
    ...refs.map(optionFor),
  ]);
  source.props.required = false;
  const version = el('input', { type: 'number', min: 1, required: true });
  const error = alertBox();
  const output = div('stack');
  const preview = el('button', { class: 'primary' }, tr('Preview merge'));
  const methods = [
    ['merge', tr('Full merge')],
    ['promote', tr('Promote paths')],
  ];
  if (canFix) methods.push(['hotfix', tr('Create hotfix label')]);
  const method = select(tr('Method'), methods);
  const paths = el('textarea', {
    rows: 3,
    required: true,
    placeholder: tr('One full package or file path per line'),
  });
  const labelName = el('input', { required: true, maxlength: 64, autocomplete: 'off' });
  const base = el('input', { type: 'number', min: 1, required: true, value: current.version });
  const selected = div(
    'stack',
    field(tr('Selected paths'), paths),
    small(tr('Selecting a deleted path removes it from the target. Merge other changes later.')),
  );
  const hotfix = div(
    'stack',
    div('dist-fields', field(tr('Hotfix base version'), base), field(tr('New pinned label'), labelName)),
    small(
      tr(
        'Create a labeled version with selected changes. Existing branches and public distributions remain unchanged.',
      ),
    ),
  );
  const action = () =>
    ({ merge: tr('Merge'), promote: tr('Promote'), hotfix: tr('Hotfix') })[method.value];
  method.props.onChange = () => {
    hotfix.props.hidden = base.props.disabled = labelName.props.disabled = method.value !== 'hotfix';
    destination.props.disabled = !hotfix.props.hidden;
    selected.props.hidden = paths.props.disabled = method.value === 'merge';
    preview.text = action() + tr(' Preview');
  };
  method.props.onChange();
  const target = () => branches.find((r) => r.name === destination.value);
  const compare = btn(tr('Compare versions'), () => {
    if (form.element.reportValidity())
      location.hash = diffUrl(
        repo,
        hotfix.props.hidden ? target().version : base.valueAsNumber,
        version.valueAsNumber,
      );
  });
  const form = el(
    'form',
    { class: 'card distribution' },
    el('h3', {}, canMerge ? tr('Compare and merge branches') : tr('Compare branches')),
    small(tr('Pin a source version and compare with the target branch.')),
    div(
      'dist-fields',
      field(tr('Target branch'), destination),
      field(tr('Source branch or label'), source),
      field(tr('Version to import'), version),
    ),
    canMerge && field(tr('Method'), method),
    hotfix,
    selected,
    error,
    div('row wrap end', compare, canMerge && preview),
  );
  let revision = 0;
  form.props.onInput = () => {
    revision++;
    output.set();
    error.set();
  };
  source.props.onChange = () => {
    version.value = refs.find((r) => r.name === source.value)?.version ?? '';
    version.props.readOnly = Boolean(source.value);
  };
  form.props.onSubmit = async (event) => {
    event.preventDefault();
    if (!canMerge) return compare.click();
    const input = {
      branch: target().name,
      version: version.valueAsNumber,
      base: target().version,
      request_id: crypto.randomUUID(),
      resolutions: [],
    };
    if (!hotfix.props.hidden) {
      input.branch = labelName.value.trim();
      input.base = base.valueAsNumber;
    }
    const pick = selected.props.hidden
      ? null
      : { action: method.value, paths: paths.value.split(/\r?\n/).filter(Boolean) };
    const label = source.value || tr('Selected version');
    const seq = ++revision;
    preview.props.disabled = true;
    output.set();
    error.set();
    try {
      if (input.base === input.version) throw new Error(tr('Choose two different versions.'));
      const plan = pick
        ? await api(endpoint(repo) + '/refs/selection/preview', { ...pick, source: input })
        : await api(endpoint(repo) + '/refs/merge/preview', input);
      if (seq !== revision || !form.active) return;
      output.set(mergeComparison(repo, input, plan, label, pick));
      output.find('h3').focus();
    } catch (err) {
      if (seq === revision) error.text = explain(err);
    } finally {
      preview.props.disabled = false;
    }
  };
  return div('stack', form, output);
}

export { savedBranch, referencesView };
