// SPDX-License-Identifier: AGPL-3.0-only
import { accountUrl, check, editor, who, option, select, alertBox } from './identity';
import {
  route,
  div,
  badge,
  bytes,
  field,
  small,
  validPath,
  api,
  dialog,
  notice,
  btn,
  title,
  empty,
  endpoint,
  explain,
  link,
  mono,
} from './app';
import { tr, localized } from './language';
import { el } from './fields';
import { trashControls } from './trash';

const templatesUrl = accountUrl('templates');

const settingsUrl = (repo) => route(repo, '/settings');
const templateName = (t) => t.name + ' · v' + t.version;

function rulesSummary(rules) {
  const required = rules.required_paths;
  return div(
    'stack',
    div(
      'row wrap',
      badge(
        rules.immutable ? tr('Block overwrite and deletion') : tr('Allow overwrite and deletion'),
        'subtle',
      ),
      badge(
        rules.max_file_bytes
          ? tr('Per file ') + bytes(rules.max_file_bytes)
          : tr('No additional size limit'),
        'subtle',
      ),
      badge(tr('Required paths ') + required.length + localized('', '개'), 'subtle'),
    ),
    required.length > 0 &&
      div(
        'box',
        required.map((p) => div('mono', p)),
      ),
  );
}

function rulesEditor(rules, canUnprotect = true) {
  const max = el('input', {
    type: 'number',
    required: true,
    min: 0,
    max: Number.MAX_SAFE_INTEGER,
    value: rules?.max_file_bytes ?? 0,
  });
  const immutable = el('input', {
    type: 'checkbox',
    checked: rules?.immutable,
    disabled: rules?.immutable && !canUnprotect,
  });
  const paths = el('textarea', {
    value: rules?.required_paths.join('\n') ?? '',
    rows: 4,
    class: 'mono',
    placeholder: 'README.md\nreleases/index.json',
    spellcheck: 'false',
  });
  const controls = div(
    'stack',
    field(tr('Maximum bytes per file'), max),
    small(tr('Use 0 for the server limit.')),
    check(tr('Block file replacement and deletion'), immutable),
    immutable.props.disabled
      ? small(tr('Removing this restriction requires permission to remove protection.'))
      : null,
    field(tr('Required paths'), paths),
    small(tr('Enter up to 32 required file paths, one per line.')),
  );
  function value() {
    const required = paths.value.split('\n').filter(Boolean);
    if (required.length > 32) throw new Error(tr('Up to 32 required paths.'));
    if (new Set(required).size !== required.length) throw new Error(tr('Duplicate required path.'));
    for (const path of required) {
      if (!validPath(path)) throw new Error(tr('Check required paths. ') + path);
    }
    return { max_file_bytes: max.valueAsNumber, immutable: immutable.checked, required_paths: required };
  }
  return { controls, value };
}

function defineTemplate(previous) {
  const name = el('input', {
    value: previous?.name || '',
    readonly: Boolean(previous),
    required: true,
    maxlength: 64,
    placeholder: 'stable-releases',
    autofocus: !previous,
  });
  const description = el('textarea', {
    value: previous?.description ?? '',
    required: true,
    rows: 2,
    maxlength: 512,
    autofocus: Boolean(previous),
  });
  const remaining = small('');
  description.props.onInput = () => {
    remaining.text = 'UTF-8 ' + new TextEncoder().encode(description.value).length + tr(' / 512 bytes');
  };
  description.props.onInput();
  const rules = rulesEditor(previous?.rules);
  const base = previous?.version || 0;
  editor(
    'standards-defineTemplate',
    previous ? tr('New template version') : tr('Create template'),
    [
      div(
        'row wrap',
        badge('v' + (base + 1)),
        small(tr('New versions preserve existing repository settings.')),
      ),
      field(tr('Template name'), name),
      div('', field(tr('Description'), description), remaining),
      rules.controls,
    ],
    tr('Save template'),
    () => {
      const text = description.value.trim();
      if (!text || new TextEncoder().encode(text).length > 512)
        throw new Error(tr('Enter a description of 1–512 bytes.'));
      return api('/templates', { name: name.value, base, description: text, rules: rules.value() });
    },
  );
}

function retireTemplate(template) {
  editor(
    'standards-retireTemplate',
    tr('Retire template version'),
    [
      who(templateName(template)),
      small(
        tr(
          'Prevent new repositories from using this version. Existing repositories and other versions stay unchanged.',
        ),
      ),
    ],
    localized('Disabled', '사용 중지'),
    () =>
      api(
        '/templates/' + encodeURIComponent(template.name) + '/' + template.version,
        undefined,
        'DELETE',
      ),
  );
}

function createFromTemplate(template) {
  const name = el('input', {
    required: true,
    maxlength: 64,
    autofocus: true,
    placeholder: 'release-files',
  });
  editor(
    'standards-createFromTemplate',
    localized('Create from template', '템플릿으로 저장소 만들기'),
    [
      who(templateName(template)),
      small(template.description),
      rulesSummary(template.rules),
      field(tr('Repository name'), name),
      small(
        tr(
          'Create an empty repository with copied publishing rules. Set permissions, secrets and rollback approval separately.',
        ),
      ),
    ],
    localized('Create repository', '저장소 생성'),
    () =>
      api('/templates/create', { name: name.value, template: template.name, version: template.version }),
    (repo) => {
      dialog.close();
      location.hash = settingsUrl(repo.name);
      notice(repo.name + tr(' Repository created.'));
    },
  );
}

async function templatesView() {
  const templates = await api('/templates');
  const groups = new Map();
  for (const t of templates) {
    if (!groups.has(t.name)) groups.set(t.name, []);
    groups.get(t.name).push(t);
  }
  function card(template, latest) {
    return div(
      'card distribution',
      div(
        'row wrap spread',
        div(
          'row wrap',
          who(template.name),
          badge('v' + template.version),
          template.retired && badge(localized('Retired', '사용 중지됨'), 'delete'),
        ),
        small(tr('Created repositories ') + template.uses + localized('', '개')),
      ),
      div('', template.description),
      rulesSummary(template.rules),
      (latest || !template.retired) &&
        div(
          'row wrap',
          !template.retired &&
            btn(tr('Create repository'), () => createFromTemplate(template), 'primary'),
          latest && btn(tr('New version'), () => defineTemplate(template)),
          !template.retired &&
            btn(localized('Disabled', '사용 중지'), () => retireTemplate(template), 'danger'),
        ),
    );
  }
  const items = Array.from(groups.values(), (versions) => {
    const [latest, ...older] = versions.sort((a, b) => b.version - a.version);
    return div(
      'stack',
      card(latest, true),
      older.length > 0 &&
        el(
          'details',
          {},
          el('summary', {}, latest.name + tr(' Earlier versions ') + older.length + localized('', '개')),
          div(
            'stack',
            older.map((t) => card(t, false)),
          ),
        ),
    );
  });
  return [
    title(
      tr('Repository templates'),
      btn(tr('Create template'), () => defineTemplate(), 'primary', 'plus'),
      tr('Manage publishing rules by template version. Existing repositories keep the original rules.'),
    ),
    items.length
      ? div('stack', items)
      : empty(
          'box',
          tr('No templates yet'),
          tr('Set file limits, overwrite and deletion rules and required paths.'),
        ),
  ];
}

function settingsView(repo, settings, canManage, section, canTrash, head, canUnprotect) {
  const { revision, template, template_version, rules, archived } = settings;
  function update(nextRules, nextArchived) {
    if (!Number.isSafeInteger(nextRules.max_file_bytes)) {
      throw new Error(tr('File size limit exceeds browser integer precision. Use the CLI.'));
    }
    return api(
      endpoint(repo) + '/settings',
      { base: revision, archived: nextArchived, rules: nextRules },
      'PUT',
    );
  }
  function edit() {
    const next = rulesEditor(rules, canUnprotect);
    editor(
      'standards-edit',
      tr('Edit publishing rules'),
      [who(repo), next.controls, small(tr('Applies to future publications in this repository only.'))],
      tr('Save rule'),
      () => update(next.value(), archived),
    );
  }
  function changeState() {
    const action = archived ? tr('Unarchive') : tr('Archive repository');
    editor(
      'standards-changeState',
      action,
      [
        who(repo),
        small(
          archived
            ? tr('Re-enable changes under existing permissions and publishing rules.')
            : tr(
                'Make this repository read only. Files and history remain available. You can unarchive later.',
              ),
        ),
      ],
      action,
      () => update(rules, !archived),
    );
  }
  section.set(
    div(
      'stack',
      div(
        'card distribution',
        div(
          'row wrap spread',
          el('h3', {}, tr('Publishing rules')),
          badge(tr('Settings revision ') + revision, 'subtle'),
        ),
        template
          ? div('row wrap', small(tr('Source template')), who(template + ' · v' + template_version))
          : small(tr('Managed in this repository.')),
        rulesSummary(rules),
        small(
          tr(
            'Checked on publication, merge and rollback. Existing files and rollback policy remain unchanged.',
          ),
        ),
        canManage && div('row', btn(tr('Edit rule'), edit)),
      ),
      div(
        'card distribution',
        div(
          'row wrap spread',
          el('h3', {}, tr('Repository status')),
          badge(archived ? tr('Archived') : tr('Active')),
        ),
        small(
          archived
            ? tr('Archived repositories are read only.')
            : tr('Archiving makes this repository read only.'),
        ),
        canManage &&
          div(
            'row',
            btn(
              archived ? tr('Unarchive') : tr('Archive repository'),
              changeState,
              archived ? '' : 'danger',
            ),
          ),
      ),
      canTrash && trashControls(repo, head),
    ),
  );
}

// A project view does not grant access or change repository addresses.
async function projectsView() {
  const [views, catalog, centers, distributions] = await Promise.all([
    api('/projects'),
    api('/project-catalog'),
    api('/centers'),
    api('/distributions'),
  ]);
  const text = el('input', { type: 'search', placeholder: tr('Project name or ID') });
  const environments = [...new Set(views.map((v) => v.environment).filter(Boolean))].sort();
  const environment = el(
    'select',
    {},
    option('', tr('All environments')),
    environments.map((e) => option(e, e)),
  );
  const closed = el('input', { type: 'checkbox' });
  const list = div('stack');
  function edit(view) {
    const name = el('input', { value: view.project, required: true });
    const env = el('input', { value: view.environment });
    const hide = el('input', { type: 'checkbox', checked: view.closed });
    editor(
      'standards-edit2',
      tr('Edit project view'),
      [
        field(tr('Project name'), name),
        field(tr('Environment'), env),
        check(tr('Close view'), hide),
        small(
          tr(
            'Only the view changes. Repository names, permissions, files and distribution URLs stay unchanged.',
          ),
        ),
      ],
      tr('Save view'),
      () =>
        api(
          '/projects/' + view.plan.input.id,
          {
            base: view.revision,
            project: name.value.trim(),
            environment: env.value.trim(),
            closed: hide.checked,
          },
          'PUT',
        ),
    );
  }
  function center(view, current) {
    const id = view.plan.input.id;
    const spec = el('textarea', { rows: 14, required: true, spellcheck: 'false', class: 'mono' });
    spec.value = JSON.stringify(
      current || {
        id,
        revision: 0,
        project: id,
        title: view.project,
        visibility: 'internal',
        host: location.host,
        mount: 'downloads/' + id,
        items: [],
      },
      null,
      2,
    );
    const candidates = view.bindings.filter((b) => b.repo_id && b.version);
    const repo = select(
      tr('Repository to add'),
      candidates.map((b) => [b.name, b.name + ' · v' + b.version]),
    );
    repo.props.required = false;
    const confirm = el('input', { type: 'checkbox' });
    spec.props.onInput = () => {
      confirm.checked = false;
    };
    const error = alertBox();
    function append(isPublic) {
      error.text = '';
      try {
        const p = JSON.parse(spec.value);
        const target = candidates.find((b) => b.name === repo.value);
        const release = isPublic && distributions.find((d) => d.repo === repo.value);
        if (isPublic && !release)
          throw new Error(tr('No active public distribution for this repository.'));
        if (p.items.length && p.visibility !== (isPublic ? 'public' : 'internal')) {
          throw new Error(tr('Use separate pages for public and internal items.'));
        }
        p.visibility = isPublic ? 'public' : 'internal';
        const version = isPublic ? release.config.version : target.version;
        p.items.push({
          repo: target.name,
          version,
          generation: isPublic ? release.generation : '',
          path: '',
          label: 'v' + version,
          platform: 'Linux',
          architecture: 'amd64',
          stage: 'stable',
          notes: '',
          bundle: '',
          channel: '',
        });
        spec.value = JSON.stringify(p, null, 2);
        spec.props.onInput();
      } catch (e) {
        error.text = explain(e);
      }
    }
    editor(
      'standards-append',
      tr('Download center'),
      [
        candidates.length > 0 && field(tr('Repository to add'), repo),
        candidates.length > 0 &&
          div(
            'row wrap',
            btn(tr('Add internal file'), () => append(false)),
            btn(tr('Add public distribution'), () => append(true)),
          ),
        field(tr('Page JSON'), spec),
        error,
        small(
          tr(
            'For internal paths use the pinned file path. Public paths include the distribution prefix without the initial slash.',
          ),
        ),
        small(tr('Check public host and mount. Set visibility to closed to close the page.')),
        check(
          tr('Display title, description, selected files and installation instructions publicly.'),
          confirm,
        ),
      ],
      tr('Save page'),
      () => {
        const p = JSON.parse(spec.value);
        if (p.project !== id || (current && p.id !== current.id))
          throw new Error(tr('Check page and project IDs.'));
        if (p.visibility === 'public' && !confirm.checked) throw new Error(tr('Check visibility.'));
        return api('/centers', p);
      },
    );
  }
  function pages(view) {
    return div(
      'stack',
      div(
        'row spread wrap',
        el('h4', {}, tr('Download center')),
        !view.closed && btn(tr('Add page'), () => center(view)),
      ),
      centers
        .filter((c) => c.project === view.plan.input.id)
        .map((c) => {
          const href =
            c.visibility === 'internal'
              ? '/api/v1/centers/' + c.id + '/page'
              : location.protocol + '//' + c.host + '/' + (c.mount ? c.mount + '/' : '');
          return div(
            'row spread wrap',
            view.closed || c.visibility === 'closed'
              ? who(c.title)
              : el('a', { href, target: '_blank', rel: 'noopener' }, c.title),
            badge(
              { public: tr('Public'), internal: tr('Internal'), closed: tr('Closed') }[c.visibility],
            ),
            small(tr(' Revision ') + c.revision),
            btn(tr('Edit page'), () => center(view, c)),
          );
        }),
    );
  }
  function render() {
    const q = text.value.trim().toLowerCase();
    const selected = views.filter(
      (v) =>
        v.closed === closed.checked &&
        (!environment.value || environment.value === v.environment) &&
        (v.project + ' ' + v.plan.input.id).toLowerCase().includes(q),
    );
    list.set(
      ...selected.map((view) => {
        const input = view.plan.input;
        const rows = view.bindings.map((b) => {
          const target = input.targets.find((t) => t.name === b.name);
          const failed = b.state === 'failed_group';
          const pending = failed || b.state === 'pending_group';
          return div(
            'row spread wrap account-row',
            div(
              'flex',
              div(
                'row wrap',
                pending ? who(b.name) : link(b.name, route(b.name)),
                badge(target.format),
                small(target.action === 'link' ? tr('Existing link') : tr('New target')),
              ),
              pending
                ? small(
                    (failed ? tr('Group publication failed · ') : tr('Group pending · ')) +
                      target.members.join(', '),
                  )
                : small(tr('Repository ID ') + b.repo_id + ' · v' + b.version),
            ),
            pending
              ? view.closed
                ? badge(tr('View closed'))
                : mono('pkgpod project resume ' + input.id + ' group.json --public')
              : badge(b.state === 'archived' ? tr('Archived') : tr('Ready')),
          );
        });
        const count = (state) => view.bindings.filter((b) => b.state === state).length;
        const totals =
          tr('Total ') +
          rows.length +
          tr(' · Ready ') +
          count('ready') +
          tr(' · Archived ') +
          count('archived') +
          tr(' · Group pending ') +
          count('pending_group') +
          tr(' · Publication failed ') +
          count('failed_group');
        return div(
          'card',
          div(
            'row spread wrap',
            el('h3', {}, view.project),
            btn(tr('Edit view'), () => edit(view)),
          ),
          small(input.id + ' · ' + (view.environment || tr('Environment unspecified'))),
          small(totals),
          rows,
          pages(view),
        );
      }),
    );
    if (!selected.length) list.add(small(tr('No matching project views.')));
  }
  function create() {
    const example = select(tr('Default setup'), [
      ['release', 'DEB · RPM · OCI · Files'],
      ['python', tr('Publish and install Python packages')],
    ]);
    const input = el('textarea', { rows: 13, required: true, spellcheck: 'false', class: 'mono' });
    const choices = div('stack');
    const proposal = div('stack');
    const error = alertBox();
    let plan;
    const clear = () => {
      plan = null;
      proposal.set();
      error.text = '';
    };
    function actions() {
      clear();
      choices.set();
      let spec;
      try {
        spec = JSON.parse(input.value);
      } catch {
        return;
      }
      if (!Array.isArray(spec?.targets) || spec.targets.length > 64) return;
      for (const item of spec.targets) {
        if (typeof item?.name !== 'string') continue;
        const options = [
          ['link', tr('Link existing')],
          ['exclude', tr('Exclude')],
        ];
        if (['hosted', 'group'].includes(item.kind)) options.unshift(['create', tr('Create new')]);
        const action = select(item.name + tr(' Action'), options);
        action.value = item.action;
        const members = item.members;
        action.props.onChange = () => {
          clear();
          item.action = action.value;
          if (item.kind === 'group') item.members = item.action === 'create' ? members : [];
          input.value = JSON.stringify(spec, null, 2);
        };
        choices.add(div('row spread wrap', who(item.name), action));
      }
    }
    example.props.onChange = () => {
      input.value = JSON.stringify(
        catalog.examples.find((e) => e.id === example.value),
        null,
        2,
      );
      actions();
    };
    example.props.onChange();
    input.props.onInput = actions;
    const review = btn(tr('Preview configuration'), async () => {
      clear();
      const value = input.value;
      try {
        const result = await api('/project-preview', JSON.parse(value));
        if (value !== input.value || !input.active) return;
        plan = result;
        const labels = {
          create: tr('New repository'),
          link: tr('Existing link'),
          pending_group: tr('Prepare group'),
        };
        const linked = plan.bindings.filter((b) => b.state === 'link').length;
        const summary =
          tr('New targets ') +
          (plan.bindings.length - linked) +
          tr(' · Existing links ') +
          linked +
          tr(' · No existing settings changed');
        proposal.set(
          el('strong', {}, summary),
          ...plan.bindings.map((b) =>
            div(
              'row wrap',
              badge(labels[b.state]),
              who(b.name),
              b.repo_id ? small(tr('Repository ID ') + b.repo_id + ' · v' + b.version) : null,
            ),
          ),
        );
      } catch (err) {
        error.text = explain(err);
      }
    });
    editor(
      'standards-actions',
      tr('Configure project'),
      [
        field(tr('Default setup'), example),
        choices,
        field(tr('Configuration JSON'), input),
        small(tr('Use create, link or exclude. Sync sources and publish groups separately.')),
        review,
        error,
        proposal,
      ],
      tr('Confirm configuration'),
      () => {
        if (!plan) throw new Error(tr('Preview your changes first.'));
        return api('/projects', plan);
      },
    );
  }
  text.props.onInput = environment.props.onChange = closed.props.onChange = render;
  render();
  return [
    title(
      tr('Projects'),
      btn(tr('Configure project'), create, 'primary', 'plus'),
      tr(
        'Organize different repository formats by environment. Creating repositories keeps them private.',
      ),
    ),
    div(
      'row wrap controls',
      field(tr('Find projects'), text),
      field(tr('Environment'), environment),
      check(tr('Closed views'), closed),
    ),
    list,
  ];
}

export { templatesUrl, rulesSummary, templatesView, settingsView, projectsView };
