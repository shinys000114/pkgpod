// SPDX-License-Identifier: AGPL-3.0-only
import { panels } from './fields';
import { labelMap, localized, tr } from './language';
import { el, chromeState, toast, screenView } from './fields';
import { nextTick } from 'vue';
import {
  $,
  link,
  btn,
  busy,
  api,
  sharedRead,
  dialog,
  navigate,
  explain,
  modal,
  div,
  small,
  when,
  badge,
  instance,
  siteLogo,
  field,
  actions,
  notice,
  route,
  title,
  empty,
  createRepo,
  mono,
  copy,
  refreshAfterDialog,
  endpoint,
  validPath,
} from './app';
import { podNavigation } from './navigation';
import { forget } from './lifetime';
import { passkeysAvailable, signInWithPasskey, passkeyError, passkeysView } from './passkeys';
import { opsTabs, opsUrl, startupView, operationsView } from './operations';
import { formats, keysView, distributionsView } from './distribution';
import { gettingStarted, creationChoice } from './workflows';
import { globalSearch, releasesView } from './releases';
import { githubAppsView } from './github';
import { projectsView, templatesView } from './standards';
import { groupEditor, groupsView } from './groups';
import { sourceEditor, sourcesView } from './sources';
import { trashView } from './trash';
import { ociComponent } from './oci';

// Account screens use a reserved non-repository route. Authentication stays in
// the same-origin browser session. Only user-selected display preferences persist.
function oidcConfig() {
  return fetch('/api/v1/auth/oidc/config', { cache: 'no-store', signal: AbortSignal.timeout(4000) })
    .then((res) => (res.ok ? res.json() : null))
    .catch(() => null);
}

const accountPages = labelMap(() => ({
  workspace: localized('My workspace', '내 작업 공간'),
  server: localized('Server settings', '서버 설정'),
  guide: localized('Getting started', '시작 안내'),
  search: tr('Search all'),
  releases: tr('Releases'),
  operations: tr('Operations'),
  projects: tr('Projects'),
  github: 'GitHub App',
  users: tr('Users'),
  teams: tr('Teams'),
  services: tr('Service accounts'),
  groups: tr('Repository groups'),
  templates: tr('Repository templates'),
  trash: tr('Trash'),
  sources: tr('Mirrors and proxies'),
  keys: tr('Signing keys'),
  distributions: tr('Public distribution'),
  tokens: tr('My tokens'),
  passkeys: tr('My passkeys'),
}));
const roleNames = labelMap(() => ({
  reader: tr('Read'),
  publisher: tr('Publish'),
  maintainer: tr('Publish and delete'),
  release_manager: tr('Rollback'),
  approver: tr('Approve'),
  repository_admin: tr('Repository admin'),
  unprotect: tr('Remove protection'),
  permanent_delete: tr('Permanent deletion permission (action unavailable)'),
}));
function accountUrl(key) {
  return '#/@/' + key;
}
const check = (label, input) => el('label', { class: 'row choice' }, input, label);
const option = (value, label) => el('option', { value }, label);
const alertBox = () => el('div', { role: 'alert', class: 'error' });
const actionName = (role) => roleNames[role] + ' · ' + role;
const who = (name) => el('strong', { class: 'mono' }, name);
function select(label, choices) {
  return el(
    'select',
    { 'aria-label': label, required: true },
    choices.map(([key, value]) => option(key, value)),
  );
}

function visiblePages(session) {
  if (!session) return [];
  if (session.dev)
    return [
      'workspace',
      'server',
      'guide',
      'search',
      'releases',
      'operations',
      'projects',
      'github',
      'groups',
      'templates',
      'trash',
      'sources',
      'keys',
      'distributions',
    ];
  const pages = session.admin
    ? Object.keys(accountPages)
    : ['workspace', 'search', 'guide', 'tokens', 'passkeys'];
  return pages.filter((page) => page !== 'passkeys' || session.passkeys);
}
function selectDestination() {
  nextTick(() => $('aside nav [aria-current=page]')?.scrollIntoView({ block: 'nearest' }));
}
function showSession(session) {
  if (!session) podNavigation.reset();
  const pages = visiblePages(session);
  const destination = (key) => link(accountPages[key], accountUrl(key), '');
  document.body.classList.toggle('signed-out', !session);
  chromeState.session = session;
  chromeState.account = null;
  window.dispatchEvent(
    new CustomEvent('pkgpod:session', {
      detail: {
        owner: session ? (session.dev ? 'development' : 'user.' + session.name) : '',
        destinations: Object.fromEntries(pages.map((key) => [key, accountPages[key]])),
      },
    }),
  );
  if (!session) {
    chromeState.count = '';
    toast.set();
    return;
  }
  chromeState.account = () => {
    const error = alertBox();
    const logout = btn(tr('Sign out'), async () => {
      busy(true);
      try {
        await api('/auth/logout', {});
        dialog.close();
        history.replaceState(null, '', '#/');
        navigate();
      } catch (err) {
        error.text = explain(err);
      } finally {
        busy(false);
      }
    });
    const shortcuts = pages
      .filter((key) =>
        session.dev ? ['server', 'guide'].includes(key) : ['tokens', 'passkeys'].includes(key),
      )
      .map(destination);
    shortcuts.forEach((a) => {
      a.props.class = 'btn';
      a.props.onClick = () => dialog.close();
    });
    if (session.dev) modal('identity-showSession', tr('Management'), div('stack', ...shortcuts));
    else {
      const roles = div('row wrap', who(session.name));
      const external = div('stack');
      external.props.hidden = true;
      modal(
        'identity-showSession2',
        tr('My account'),
        div('stack personal', roles, external, ...shortcuts, error, logout),
      );
      oidcConfig()
        .then(async (config) => {
          if (!config?.issuer || !external.active) return;
          const [account] = await api('/auth/oidc/account');
          if (!external.active) return;
          external.add(
            small(tr('External login · ') + config.issuer),
            account
              ? small(
                  account.subject +
                    tr(' · Last login ') +
                    (account.last_login ? when(account.last_login) : tr('No record')),
                )
              : small(tr('No accounts linked. Contact your administrator.')),
          );
          external.props.hidden = false;
        })
        .catch((err) => {
          error.text = explain(err);
        });
      const label = (role) =>
        ({
          administrator: tr('Server admin'),
          user: tr(' User'),
          ci: tr('Short-lived CI'),
          service: tr('Service accounts'),
          path_reader: tr('Read by path'),
          path_publisher: tr('Publish by path'),
          path_maintainer: tr('Publish and delete by path'),
          none: tr('No access'),
        })[role] || roleNames[role];
      api('/auth/context')
        .then((ctx) => {
          if (ctx.name !== session.name || !roles.active) return;
          roles.add(
            badge(tr('Account role · ') + label(ctx.account_role)),
            badge(tr('Current request · ') + label(ctx.request_role)),
          );
          if (ctx.repo) roles.add(small(ctx.repo + tr(' · Token limit ') + label(ctx.token_role)));
        })
        .catch((err) => {
          error.text = explain(err);
        });
    }
  };
}

function login() {
  forget();
  showSession(null);
  chromeState.page = tr('Sign in');
  document.title = tr('Sign in · pkgpod').replace('pkgpod', () => instance.name);
  const name = el('input', {
    name: 'name',
    required: true,
    autocomplete: 'username',
    autocapitalize: 'none',
  });
  const password = el('input', {
    type: 'password',
    name: 'password',
    required: true,
    autocomplete: 'current-password',
  });
  const error = alertBox();
  const submit = el('button', { class: 'primary' }, tr('Sign in'));
  const result = new URLSearchParams(location.search).get('oidc');
  if (result === 'failed' || result === 'unavailable') {
    error.text =
      result === 'failed'
        ? tr('External sign-in failed. Check account linking or sign in locally.')
        : tr('Identity provider unavailable. Sign in locally or retry later.');
    history.replaceState(null, '', location.pathname + location.hash);
  }
  const passkey = btn(tr('Sign in with a passkey'), () => authenticate(true));
  const alternative = div('stack', passkey, div('divider', tr('or')));
  alternative.props.hidden = true;
  passkeysAvailable.then((enabled) => {
    alternative.props.hidden = !enabled;
  });
  const form = el(
    'form',
    { class: 'card login', method: 'post' },
    div('row', siteLogo(), el('h1', {}, instance.name)),
    small(location.host),
    instance.description && small(instance.description),
    instance.login_message && div('box', instance.login_message),
    field(tr('Username'), name),
    alternative,
    field(tr('Password'), password),
    error,
    submit,
  );
  oidcConfig().then((config) => {
    if (!config?.issuer || !form.active) return;
    if (config.origin === location.origin) {
      form.add(
        div('divider', tr('or')),
        btn(tr('Sign in with external account'), () => location.assign('/api/v1/auth/oidc/start')),
        small(config.issuer),
      );
    } else
      form.add(
        small(
          tr('External sign-in available at ') +
            config.origin +
            localized('.', '에서 사용할 수 있습니다.'),
        ),
      );
  });
  form.props.onSubmit = (event) => {
    event.preventDefault();
    authenticate(false);
  };
  async function authenticate(withPasskey) {
    if (submit.props.disabled || !name.element.reportValidity()) return;
    submit.props.disabled =
      passkey.props.disabled =
      name.props.disabled =
      password.props.disabled =
        true;
    error.text = '';
    try {
      if (withPasskey) {
        password.value = '';
        passkey.text = tr('Verify on your device…');
        await signInWithPasskey(name.value, form);
      } else await api('/auth/login', { name: name.value, password: password.value });
      if (form.active) navigate();
    } catch (err) {
      error.text = withPasskey
        ? err.status === 401
          ? tr('Check the username and registered passkey.')
          : passkeyError(err)
        : err.status === 401
          ? tr('Check your username and password.')
          : explain(err);
    } finally {
      password.value = '';
      submit.props.disabled =
        passkey.props.disabled =
        name.props.disabled =
        password.props.disabled =
          false;
      passkey.text = tr('Sign in with a passkey');
      if (error.text) (withPasskey ? name : password).focus();
    }
  }
  screenView.set(form);
  name.focus();
}

function editor(site, heading, fields, action, submit, afterSave) {
  const error = alertBox();
  const form = el(
    'form',
    { class: 'stack', method: 'post' },
    ...fields,
    error,
    actions(el('button', { class: 'primary' }, action)),
  );
  form.props.onSubmit = async (event) => {
    event.preventDefault();
    error.text = '';
    busy(true);
    try {
      const data = await submit();
      if (afterSave) afterSave(data);
      else {
        dialog.close();
        notice(tr('Changes saved.'));
        navigate();
      }
    } catch (err) {
      error.text = explain(err);
    } finally {
      busy(false);
    }
  };
  modal(site, heading, form);
}
function addUser() {
  const name = el('input', { required: true, autocomplete: 'off', autofocus: true });
  const password = el('input', { type: 'password', required: true, autocomplete: 'new-password' });
  const admin = el('input', { type: 'checkbox' });
  editor(
    'identity-addUser',
    tr('Create user'),
    [
      field(tr('Username'), name),
      field(tr(' Initial password'), password),
      small(tr('Use 12–1,024 bytes in UTF-8.')),
      check(tr('Grant server administrator access'), admin),
    ],
    tr('Create'),
    () => api('/users', { name: name.value, password: password.value, admin: admin.checked }),
  );
}
function roleDescription(detail) {
  const labels = [actionName(detail.grant.role)];
  if (detail.rights.manage) labels.push(tr('Can edit settings and archive status'));
  if (detail.rights.maintain) labels.push(tr('Can delete in a new version'));
  if (!detail.permanent_delete) labels.push(tr('Cannot permanently delete history'));
  labels.push(
    detail.change_approval
      ? tr('Can remove rollback approval requirement')
      : tr('Cannot change approval policy'),
  );
  return labels.join(' · ');
}

function repositoryStatus(item) {
  if (item.archived) return tr('Archived · Direct publication disabled');
  if (item.kind === 'group' && item.write_target) {
    const status =
      {
        ready: tr('Server admins can route group uploads'),
        repin: tr('Pin the latest target version to enable forwarding'),
        archived: tr('Target archived. Forwarding disabled'),
        approval_required: tr('Member requires approval. Forwarding disabled'),
      }[item.group_upload] || tr('Check forwarding status again');
    return tr('Group · Write target ') + item.write_target + ' · ' + status;
  }
  if (item.kind === 'group') return tr('Group · Pinned versions only');
  if (item.kind === 'mirror' || item.kind === 'proxy') return tr('Synced source · Read only');
  return item.direct_upload ? tr('Direct uploads require publish access') : tr('Read only');
}

function repositoryList(items) {
  return el(
    'details',
    { class: 'box' },
    el('summary', {}, tr('Publishing methods · ') + items.length + localized('', '개')),
    items.map((item) =>
      div(
        'row wrap account-row',
        link(item.repo, route(item.repo, item.kind === 'group' ? '' : '/access')),
        small(repositoryStatus(item)),
      ),
    ),
  );
}

// The same grant details drive the team list, account review and repository.
function rolesFor(repositories, match) {
  return repositories.flatMap((item) =>
    item.grants
      .filter((d) => match(d.grant))
      .map((detail) => ({ repo: item.repo, status: repositoryStatus(item), detail })),
  );
}

function accountImpact(user, people) {
  const teams = people.teams.filter((t) => t.members.includes(user.name)).map((t) => t.name);
  const grants = rolesFor(people.repositories, (g) =>
    g.subject === 'team' ? teams.includes(g.name) : g.name === user.name,
  );
  const remaining = new Set(
    people.users.filter((u) => u.enabled && u.name !== user.name).map((u) => u.name),
  );
  const suspended = people.services.filter(
    ({ state, config: c }) =>
      state === 'active' &&
      (c.owner_type === 'admin'
        ? c.owner === user.name
        : teams.includes(c.owner) &&
          !people.teams.find((t) => t.name === c.owner).members.some((m) => remaining.has(m))),
  );
  return { teams, grants, suspended };
}

function reviewRoles(rows, links = true) {
  if (!rows.length) return small(tr('No repository roles linked.'));
  return div(
    'stack',
    rows.map(({ repo, status, detail }) =>
      div(
        '',
        div(
          'row wrap',
          links ? link(repo, route(repo, '/access')) : who(repo),
          badge(
            detail.grant.subject === 'team' ? tr('Team · ') + detail.grant.name : tr('Direct grant'),
          ),
          small(status),
        ),
        small(roleDescription(detail)),
      ),
    ),
  );
}

function changeUser(user, people) {
  const action = user.enabled ? tr('Deactivate') : tr('Activate');
  const impact = accountImpact(user, people);
  const linked = (list) => list.filter((item) => item.user === user.name);
  const sources = linked(people.links);
  const fields = [
    el('p', {}, who(user.name), tr(' Account action ') + action + localized('.', '합니다.')),
    user.admin && badge(tr('Server admin')),
    user.enabled &&
      !!impact.suspended.length &&
      small(
        tr('Service accounts to suspend and tokens to revoke · ') +
          impact.suspended.map((s) => s.name).join(', '),
      ),
    small(
      user.enabled
        ? tr('Sign-in will be blocked. Current sessions and issued tokens will end.')
        : tr(
            'Memberships and roles below apply at next sign-in. Previous sessions and tokens remain revoked.',
          ),
    ),
    div(
      'box stack',
      small(tr('Retained teams · ') + (impact.teams.join(', ') || tr('None'))),
      reviewRoles(impact.grants, false),
    ),
    small(tr('Passkeys and account roles remain. Review team memberships and direct roles separately.')),
    small(tr('External account links and synced teams survive deactivation and reactivation.')),
    sources.length > 0 &&
      small(tr('Review and apply unlinking on the Teams page. Remaining links work again on return.')),
    ...sources.map((item) =>
      small(item.provider + ' · ' + item.subject + ' → ' + teamNames(item.teams)),
    ),
  ];
  editor('identity-changeUser', tr('User ') + action, fields, action, async () => {
    const [latest, links] = await Promise.all([servicePeople(), api('/directory')]);
    const now = latest.users.find((u) => u.name === user.name);
    if (
      !now ||
      now.enabled !== user.enabled ||
      now.admin !== user.admin ||
      JSON.stringify(linked(links)) !== JSON.stringify(sources) ||
      JSON.stringify(accountImpact(now, latest)) !== JSON.stringify(impact)
    ) {
      throw new Error(tr('Account or permissions changed. Refresh and review.'));
    }
    return api('/users/' + encodeURIComponent(user.name), { enabled: !user.enabled }, 'PUT');
  });
}

function usersView(people, session) {
  const rows = people.users.map((u) => {
    const impact = accountImpact(u, people);
    return div(
      'row spread wrap account-row',
      div(
        'flex',
        div(
          'row wrap',
          who(u.name),
          u.admin && badge(tr('Admin')),
          !u.enabled && badge(tr('Inactive'), 'delete'),
        ),
        el(
          'details',
          {},
          el(
            'summary',
            {},
            tr('Teams ') +
              impact.teams.length +
              tr(' · Roles ') +
              impact.grants.length +
              localized('', '개'),
          ),
          small(impact.teams.join(', ') || tr('No teams')),
          reviewRoles(impact.grants),
        ),
      ),
      u.name === session.name
        ? small(tr('My account'))
        : btn(
            u.enabled ? tr('Deactivate') : tr('Activate'),
            () => changeUser(u, people),
            u.enabled ? 'danger' : '',
          ),
    );
  });
  return [
    title(tr('Users'), btn(tr('Create user'), addUser, 'primary', 'plus')),
    el(
      'details',
      { class: 'box' },
      el('summary', {}, tr('Offboarding and return')),
      small(tr('Transfer duties and deactivate the account. Team memberships and direct roles remain.')),
      small(
        tr(
          'External links and synced teams remain. To disconnect, review and apply unlinking in Teams before reactivation. Other links and manual memberships stay intact.',
        ),
      ),
      small(
        tr(
          'Remaining rights and memberships return on reactivation. Revoke direct roles in repository permissions.',
        ),
      ),
      link(tr('Manage team memberships'), accountUrl('teams')),
    ),
    div('panel', rows),
    repositoryList(people.repositories),
  ];
}

function teamNames(teams) {
  return teams.join(', ') || tr('None');
}

function directoryPanel(links) {
  const file = el('input', { type: 'file', accept: '.json,application/json' });
  const error = alertBox();
  async function review(unlink) {
    error.text = '';
    try {
      let input;
      if (unlink) {
        const { user, provider, subject } = unlink;
        input = { action: 'unlink', user, provider, subject, groups: [], rules: [] };
      } else {
        const snapshot = file.element.files[0];
        if (!snapshot || snapshot.size > 2097152) throw new Error(tr('Choose a JSON file up to 2 MiB.'));
        input = JSON.parse(await snapshot.text());
      }
      const plan = await api('/directory/preview', input);
      const action = plan.input.action === 'unlink' ? tr('Unlink') : tr('Sync memberships');
      editor(
        'identity-review',
        tr('Review external memberships'),
        [
          div(
            'row wrap',
            badge(action),
            who(plan.input.user),
            plan.admin && badge(tr('Admin')),
            !plan.enabled && badge(tr('Inactive'), 'delete'),
          ),
          small(plan.input.provider + ' · ' + plan.input.subject),
          plan.input.action === 'unlink' &&
            small(
              tr(
                'Apply to remove this link and its memberships and end sessions using this link. Manual memberships, other links and local sessions remain.',
              ),
            ),
          small(tr('Manual membership · ') + teamNames(plan.manual)),
          !!plan.suspended.length &&
            small(tr('Service accounts to suspend and tokens to revoke · ') + teamNames(plan.suspended)),
          small(
            tr('Managed by this link · ') +
              teamNames(plan.previous?.teams || []) +
              ' → ' +
              teamNames(plan.managed),
          ),
          div(
            'box stack',
            small(tr('Add · ') + teamNames(plan.added)),
            small(tr('Remove · ') + teamNames(plan.removed)),
            small(tr('Keep · ') + teamNames(plan.retained)),
          ),
          el(
            'details',
            {},
            el('summary', {}, tr('Directory groups and mappings')),
            small(tr('Directory group · ') + teamNames(plan.input.groups)),
            plan.input.rules.map((rule) => div('', rule.group + ' → ' + rule.team)),
          ),
          small(tr('Roles shown for active accounts. Admin rights and account status are unchanged.')),
          ...plan.scopes.map((scope) =>
            div('', who(scope.repo), ' · ' + teamNames(scope.before) + ' → ' + teamNames(scope.after)),
          ),
        ],
        tr('Apply changes'),
        () => api('/directory/apply', plan),
      );
    } catch (err) {
      error.text = explain(err);
    }
  }
  return div(
    'box stack',
    el('h3', {}, tr('Link external memberships')),
    small(
      tr(
        'Review the full list of directory groups and mappings for one user. Manual memberships and other links remain.',
      ),
    ),
    field(tr('External memberships JSON'), file),
    btn(tr('Preview memberships'), () => review()),
    error,
    links.map((item) =>
      div(
        'row spread wrap account-row',
        div(
          'flex',
          who(item.user),
          small(item.provider + ' · ' + item.subject + ' → ' + teamNames(item.teams)),
          small(tr('Last applied · ') + when(item.synced_at)),
        ),
        btn(tr('Review unlinking'), () => review(item)),
      ),
    ),
  );
}

function teamsView({ teams, users, repositories, manual, links }) {
  function create() {
    const name = el('input', { required: true, autofocus: true });
    editor('identity-create', tr('Create team'), [field(tr('Team name'), name)], tr('Create'), () =>
      api('/teams', { name: name.value }),
    );
  }
  function edit(team) {
    if (!team) return notice(tr('Team changed. Refresh and check again.'));
    const members = new Set(team.members);
    const options = users.map((user) =>
      check(
        user.name,
        el('input', {
          type: 'checkbox',
          checked: members.has(user.name),
          change: (event) => (event.target.checked ? members.add(user.name) : members.delete(user.name)),
        }),
      ),
    );
    editor(
      'identity-edit',
      tr('Edit team members'),
      [
        who(team.name),
        small(tr('Only manual memberships change here. Manage external memberships via their links.')),
        div('box', options),
      ],
      tr('Save members'),
      async () => {
        const current = (await api('/teams')).find((item) => item.name === team.name);
        if (JSON.stringify(current?.members) !== JSON.stringify(team.members)) {
          throw new Error(tr('Team changed. Refresh and check again.'));
        }
        return api('/teams/' + encodeURIComponent(team.name), { members: [...members] }, 'PUT');
      },
    );
  }
  const disabled = new Set(users.filter((u) => !u.enabled).map((u) => u.name));
  const rows = teams.map((team) =>
    div(
      'row spread wrap account-row',
      div(
        'flex',
        who(team.name),
        small(
          team.members.map((name) => name + (disabled.has(name) ? tr(' (inactive)') : '')).join(', ') ||
            tr('No members.'),
        ),
        reviewRoles(rolesFor(repositories, (g) => g.subject === 'team' && g.name === team.name)),
      ),
      btn(tr('Edit members'), () => edit(manual.find((item) => item.name === team.name))),
    ),
  );
  return [
    title(
      tr('Teams'),
      btn(tr('Create team'), create, 'primary', 'plus'),
      tr(
        'Each entry shows the permissions from this team role. Direct grants and other teams also apply.',
      ),
    ),
    rows.length
      ? div('panel', rows)
      : empty('person', tr('No teams yet'), tr('Create a team and add users.')),
    directoryPanel(links),
    repositoryList(repositories),
  ];
}
async function accountView(key, session, repoList, action) {
  if (!visiblePages(session).includes(key)) {
    throw new Error(tr('You cannot view this page.'));
  }
  document.title = accountPages[key] + ' · ' + instance.name;
  chromeState.page = accountPages[key];
  let page;
  if (key === 'server') {
    const branding = action === 'branding';
    const agents = action === 'mcp';
    const panel = el(panels['agent-center'], {});
    panel.viewProps = { request: api, explain, admin: session.admin };
    const tabs = div(
      'tabs',
      el(
        'a',
        { href: accountUrl('server'), 'aria-current': branding || agents ? null : 'page' },
        tr('Startup settings'),
      ),
      el(
        'a',
        { href: accountUrl('server') + '/branding', 'aria-current': branding ? 'page' : null },
        localized('Branding & appearance', '브랜드 및 화면'),
      ),
      el(
        'a',
        { href: accountUrl('server') + '/mcp', 'aria-current': agents ? 'page' : null },
        localized('AI & MCP', 'AI 및 MCP'),
      ),
    );
    const shortcuts = div(
      'row wrap server-links',
      ...['storage', 'permissions', 'deliveries', 'alerts', 'doctor'].map((id) =>
        link(opsTabs[id], opsUrl(id), 'btn'),
      ),
      ...['users', 'teams', 'services', 'keys', 'github', 'distributions']
        .filter((id) => visiblePages(session).includes(id))
        .map((id) => link(accountPages[id], accountUrl(id), 'btn')),
    );
    page = [
      title(accountPages.server),
      tabs,
      agents
        ? panel
        : branding
          ? div('card', div('instance-branding', el(panels['instance-branding'], {})))
          : div('stack', shortcuts, await startupView()),
    ];
  }
  if (key === 'workspace') {
    const [repos, profiles] = await Promise.all([repoList, api('/repository-profiles?readable=true')]);
    const map = new Map(profiles.map((p) => [p.name, p]));
    const panel = el(panels['personal-workspace'], {});
    panel.viewProps = {
      create: createRepo,
      ...podNavigation.visits(),
      repos: repos.map(({ name, head }) => {
        const profile = map.get(name);
        return {
          name,
          head,
          format: formats[profile?.format] || tr('Repository'),
          published: formats[profile?.published],
          live: profile?.version,
        };
      }),
    };
    page = [
      title(accountPages.workspace, link(tr('All repositories'), '#/', 'btn')),
      div('personal-workspace', panel),
    ];
  }
  if (key === 'guide') page = gettingStarted(session, await repoList);
  if (key === 'search') page = globalSearch(await repoList);
  if (key === 'github') page = await githubAppsView(await repoList);
  if (key === 'projects') page = await projectsView();
  if (key === 'operations') page = await operationsView(session, action);
  if (key === 'releases') page = await releasesView(await repoList, action);
  if (key === 'services') page = servicesView(await servicePeople(sharedRead));
  if (key === 'users' || key === 'teams') {
    const [people, links, manual] = await Promise.all([
      servicePeople(sharedRead),
      sharedRead('/directory'),
      key === 'teams' ? api('/teams') : null,
    ]);
    people.links = links;
    page = key === 'users' ? usersView(people, session) : teamsView({ ...people, manual });
  }
  if (key === 'groups')
    page =
      action === 'new' ? await groupEditor(await repoList, null, creationChoice()) : await groupsView();
  if (key === 'sources')
    page =
      action === 'new'
        ? sourceEditor(await repoList, await api('/project-catalog'), creationChoice())
        : await sourcesView();
  if (key === 'templates') page = await templatesView();
  if (key === 'trash') page = await trashView();
  if (key === 'keys') page = await keysView();
  if (key === 'distributions') page = distributionsView(await api('/distributions'));
  if (key === 'passkeys') page = await passkeysView(session);
  if (key === 'tokens' && action === 'mcp') {
    const panel = el(panels['agent-center'], {});
    panel.viewProps = { request: api, explain };
    return [panel];
  }
  if (key === 'tokens') {
    const [tokens, delegations, repos] = await Promise.all([
      api('/tokens'),
      api('/delegations'),
      repoList,
    ]);
    page = [
      link(localized('AI & MCP', 'AI 및 MCP'), accountUrl('tokens') + '/mcp', 'btn'),
      ...tokensView(tokens, repos, delegations, session),
    ];
  }
  return page;
}

async function servicePeople(read = api) {
  const [people, services] = await Promise.all([read('/people'), read('/service-accounts')]);
  return { ...people, services };
}

function servicesView(people) {
  const endpoint = (name) => '/service-accounts/' + encodeURIComponent(name);
  const enabled = new Set(people.users.filter((u) => u.enabled).map((u) => u.name));
  const owners = [
    ...people.users
      .filter((u) => u.enabled && u.admin)
      .map((u) => ['admin/' + u.name, tr('Admin · ') + u.name]),
    ...people.teams
      .filter((t) => t.members.some((n) => enabled.has(n)))
      .map((t) => ['team/' + t.name, tr('Team · ') + t.name]),
  ];
  const targets = people.repositories.filter((r) => r.kind !== 'group');
  const status = {
    active: tr('Active'),
    disabled: tr('Suspended'),
    expired: tr('Expired'),
    owner_inactive: tr('Owner inactive'),
  };
  function edit(item) {
    const c = item?.config;
    const name = el('input', {
      required: true,
      pattern: '[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}',
      value: item?.name,
      disabled: !!item,
    });
    const kind = select(tr('Account type'), [
      ['service', tr('Service')],
      ['ci', tr('Short-lived CI')],
    ]);
    const owner = select(tr('Owner'), [['', tr('Choose owner')], ...owners]);
    const repo = select(tr('Target repository'), [
      ['', tr('Choose repository')],
      ...targets.map((r) => [r.repo, r.repo]),
    ]);
    const role = select(
      tr('Token role'),
      ['reader', 'publisher', 'maintainer', 'release_manager'].map((r) => [r, actionName(r)]),
    );
    const date = new Date(c ? c.expires_at * 1000 : Date.now() + 30 * 86400000);
    const local = new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
    const expires = el('input', { type: 'datetime-local', required: true, value: local, step: 1 });
    const active = el('input', { type: 'checkbox', checked: !item || item.state === 'active' });
    if (c) {
      kind.value = c.kind;
      kind.props.disabled = true;
      owner.value = c.owner_type + '/' + c.owner;
      repo.value = c.repo;
      role.value = c.role;
    }
    repo.props.onChange = () => {
      const selected = targets.find((r) => r.repo === repo.value);
      const readOnly = selected && selected.kind !== 'hosted';
      for (const option of role.options) option.props.disabled = readOnly && option.value !== 'reader';
      if (readOnly) role.value = 'reader';
    };
    repo.props.onChange();
    editor(
      'identity-edit2',
      item ? tr('Edit service account') : tr('Create service account'),
      [
        field(tr('Service account name'), name),
        field(tr('Account type'), kind),
        field(tr('Owner'), owner),
        field(tr('Target repository'), repo),
        field(tr('Token role'), role),
        field(tr('Account expiry (local time)'), expires),
        check(tr('Activate account'), active),
        item && small(tr('Changes revoke all existing tokens.')),
      ],
      tr('Save account'),
      () => {
        const [owner_type, principal] = owner.value.split('/');
        const expires_at = Math.floor(new Date(expires.value).getTime() / 1000);
        if (!(expires_at > Date.now() / 1000)) throw new Error(tr('Select a future time.'));
        return api(
          endpoint(name.value),
          {
            kind: kind.value,
            owner_type,
            owner: principal,
            repo: repo.value,
            role: role.value,
            enabled: active.checked,
            expires_at,
            revision: c?.revision || 0,
          },
          'PUT',
        );
      },
    );
  }
  function issue(item) {
    const c = item.config;
    const max = Math.min(
      c.kind === 'ci' ? 60 : 43200,
      Math.floor((c.expires_at - Date.now() / 1000) / 60),
    );
    if (max < 1) return notice(tr('Account expires in under a minute. Check expiry first.'));
    const minutes = el('input', {
      type: 'number',
      min: 1,
      max,
      required: true,
      value: Math.min(15, max),
    });
    editor(
      'identity-issue',
      tr('Issue service token'),
      [
        who(item.name),
        small(c.repo + ' · ' + actionName(c.role)),
        small(tr('Account expires · ') + when(c.expires_at)),
        field(tr('Lifetime (minutes)'), minutes),
      ],
      tr('Issue'),
      () =>
        api(endpoint(item.name) + '/tokens', {
          revision: c.revision,
          ttl_seconds: minutes.valueAsNumber * 60,
        }),
      showIssuedToken,
    );
  }
  async function tokens(item) {
    const url = endpoint(item.name) + '/tokens';
    try {
      const rows = (await api(url)).map((token) =>
        div(
          'row wrap spread account-row',
          div('flex', who(token.id), small(tr('Expires · ') + when(token.expires_at))),
          btn(
            tr('Revoke'),
            () =>
              editor(
                'identity-tokens',
                tr('Revoke service token'),
                [who(item.name), small(token.id)],
                tr('Revoke'),
                () => api(url + '/' + encodeURIComponent(token.id), undefined, 'DELETE'),
              ),
            'danger',
          ),
        ),
      );
      modal(
        'identity-tokens2',
        tr('Service tokens'),
        who(item.name),
        rows.length ? div('stack', rows) : small(tr('No tokens issued.')),
      );
    } catch (err) {
      notice(explain(err));
    }
  }
  function disable(item) {
    editor(
      'identity-disable',
      tr('Suspend service account'),
      [who(item.name), small(tr('All issued tokens will be revoked.'))],
      tr('Suspended'),
      () => api(endpoint(item.name) + '/disable', { revision: item.config.revision }),
    );
  }
  const rows = people.services.map((item) => {
    const c = item.config;
    return div(
      'row wrap spread account-row',
      div(
        'flex',
        div(
          'row wrap',
          who(item.name),
          badge(c.kind === 'ci' ? 'CI' : tr('Service')),
          badge(status[item.state]),
        ),
        div(
          '',
          small((c.owner_type === 'admin' ? tr('Admin owner · ') : tr('Team owner · ')) + c.owner),
        ),
        div(
          '',
          small(
            c.repo + ' · ' + actionName(c.role) + localized(' · Revision ', ' · 리비전 ') + c.revision,
          ),
        ),
        small(tr('Expires · ') + when(c.expires_at)),
      ),
      div(
        'row wrap',
        btn(tr('Changed'), () => edit(item)),
        btn(tr('Tokens'), () => tokens(item)),
        item.state === 'active' &&
          el(
            'button',
            { type: 'button', id: 'issue-service-' + item.name, click: () => issue(item) },
            tr('Issue token'),
          ),
        c.enabled && btn(tr('Suspended'), () => disable(item), 'danger'),
      ),
    );
  });
  return [
    title(
      tr('Service accounts'),
      btn(tr('Create service account'), () => edit(), 'primary', 'plus'),
      tr('Service tokens last up to 30 days and CI tokens up to one hour.'),
    ),
    small(
      tr(
        'An inactive admin owner or a team with no active users suspends the account and revokes existing tokens.',
      ),
    ),
    rows.length
      ? div('panel', rows)
      : empty('person', tr('No service accounts'), tr('Choose a repository and an automation owner.')),
  ];
}

function showIssuedToken(issued) {
  // Show the value once and drop its DOM references when the modal closes.
  modal(
    'identity-showIssuedToken',
    tr('Issued token'),
    div(
      'stack',
      small(tr('Shown once. Store it securely.')),
      div('box row', div('flex', mono(issued.token)), copy(tr('Copy token'), issued.token)),
      small(tr('Expires · ') + when(issued.expires_at)),
      btn(tr('Confirm'), () => dialog.close(), 'primary'),
    ),
  );
  refreshAfterDialog();
  nextTick(() => dialog.querySelector('button')?.focus());
}

function tokensView(tokens, repos, delegations, session) {
  function issue() {
    const repo = select(
      tr('Repository'),
      repos.map((r) => [r.name, r.name]),
    );
    const role = select(tr('Role'), []);
    const minutes = el('input', { type: 'number', min: 1, max: 43200, required: true, value: 60 });
    const status = el('div', { role: 'status', class: 'muted' });
    async function roles() {
      const selected = repo.value;
      role.set();
      status.text = tr('Checking available roles…');
      try {
        const access = await api(endpoint(selected) + '/access');
        if (repo.value !== selected) return;
        const permissions = {
          reader: access.read,
          publisher: access.publish,
          maintainer: access.maintain,
          release_manager: access.release,
        };
        for (const [key, allowed] of Object.entries(permissions)) {
          if (allowed) role.add(option(key, actionName(key)));
        }
        status.text = tr('Only valid for the selected repository.');
      } catch (err) {
        status.text = explain(err);
      }
    }
    repo.props.onChange = roles;
    editor(
      'identity-roles',
      tr('Issue token'),
      [
        field(tr('Repository'), repo),
        field(tr('Role'), role),
        status,
        field(tr('Lifetime (minutes)'), minutes),
      ],
      tr('Issue'),
      () =>
        api('/tokens', { repo: repo.value, role: role.value, ttl_seconds: minutes.valueAsNumber * 60 }),
      showIssuedToken,
    );
    roles();
  }
  function revoke(token) {
    editor(
      'identity-revoke',
      tr('Revoke token'),
      [el('p', {}, who(token.id), tr(' will be revoked.'))],
      tr('Revoke'),
      () => api('/tokens/' + encodeURIComponent(token.id), undefined, 'DELETE'),
    );
  }
  const rows = tokens.map((t) =>
    div(
      'row spread wrap account-row',
      div(
        'flex',
        div('row wrap', who(t.repo), badge(roleNames[t.role])),
        small('ID · ' + t.id),
        small(tr('Expires · ') + when(t.expires_at)),
      ),
      btn(tr('Revoke'), () => revoke(t), 'danger'),
    ),
  );
  const create = btn(tr('Issue token'), issue, 'primary', 'plus');
  create.props.id = 'issue-token';
  return [
    title(tr('My tokens')),
    delegationPanel(delegations, repos, session),
    div(
      'row spread wrap',
      el('h2', {}, localized('Single-repository tokens', '단일 저장소 토큰')),
      repos.length ? create : null,
    ),
    rows.length
      ? div('panel', rows)
      : empty(
          'person',
          tr('No tokens issued'),
          repos.length
            ? tr('Choose a repository and role to issue an expiring token.')
            : tr('You need an accessible repository.'),
        ),
  ];
}

const grantFormats = labelMap(() => ({
  files: [
    'Files',
    tr('Directory'),
    'reports/daily',
    tr('Omit the trailing slash. Includes subdirectories.'),
  ],
  oci: [
    'OCI',
    tr('OCI image name'),
    'tools/base',
    tr('Omit the repository name and tag. Applies to all tags of this image only.'),
  ],
  npm: [
    'npm',
    tr('npm scope or package'),
    '@acme, @acme/widget, widget',
    tr('A scope alone includes all its packages.'),
  ],
  maven: [
    'Maven',
    'Maven groupId',
    'com.example',
    tr('Includes all artifacts in this groupId. Excludes nested groupIds.'),
  ],
}));

function grantPrefix(repo, format, value) {
  if (format === 'oci') {
    if (
      ociComponent(repo) &&
      repo.length + 1 + value.length <= 255 &&
      value.split('/').every(ociComponent)
    )
      return 'oci/' + value + '/@';
  } else if (format === 'npm') {
    const parts = value.startsWith('@') ? value.slice(1).split('/') : [value];
    if (
      value !== '-' &&
      value.length <= 214 &&
      parts.length <= 2 &&
      parts.every((s) => /^[a-z0-9~-][a-z0-9._~-]*$/.test(s))
    )
      return 'private/npm/' + value;
  } else {
    let prefix = value;
    if (format === 'maven') {
      if (!value.split('.').every((s) => /^[A-Za-z0-9_-]+$/.test(s))) return null;
      prefix = 'private/maven/' + value.replaceAll('.', '/') + '/@';
    }
    if (validPath(prefix) && new TextEncoder().encode(prefix).length <= 4094) return prefix;
  }
  return null;
}

// No format is persisted. Only interpret a prefix if it round-trips exactly.
function grantTarget(repo, prefix) {
  for (const [format, pattern] of [
    ['oci', /^oci\/(.+)\/@$/],
    ['npm', /^private\/npm\/(.+)$/],
    ['maven', /^private\/maven\/(.+)\/@$/],
  ]) {
    const match = prefix.match(pattern);
    if (!match) continue;
    const value = format === 'maven' ? match[1].replaceAll('/', '.') : match[1];
    if (grantPrefix(repo, format, value) === prefix) return { format, value };
  }
  return { format: 'files', value: prefix };
}

function grantSupport(repo, format, role) {
  const files =
    'Files · ' +
    {
      reader: tr('Read'),
      publisher: tr('Read and publish'),
      maintainer: tr('Read, publish and delete'),
    }[role];
  if (format === 'files') return small(files);
  if (format === 'oci') return small(files + ' / OCI · ' + (role === 'reader' ? 'pull' : 'pull·push'));
  return div(
    '',
    small(files + ' / ' + grantFormats[format][0] + tr(' · Read only')),
    mono('/_packages/' + repo + '/' + format + '/'),
    small(tr('Private read URL. Publish through Files paths only.')),
  );
}

function grantSummary(repo, grant) {
  const { format, value } = grantTarget(repo, grant.prefix);
  return div(
    'grant-summary',
    format !== 'files' && div('row wrap', badge(grantFormats[format][0]), who(value)),
    mono(grant.prefix),
    grantSupport(repo, format, grant.role),
  );
}

const grantNotice = () =>
  tr('Also covers Files operations on this path. Public distribution access is separate.');

async function directoryRoles(repo, users, teams) {
  const url = endpoint(repo) + '/paths';
  const saved = await api(url);
  const subjects = [...users.map((u) => ['user', u.name]), ...teams.map((t) => ['team', t.name])];
  const subject = select(
    tr('Path target'),
    subjects.map(([type, name], index) => [
      index,
      (type === 'team' ? tr('Team · ') : tr('User · ')) + name,
    ]),
  );
  const role = select(
    tr('Path role'),
    ['reader', 'publisher', 'maintainer'].map((k) => [k, actionName(k)]),
  );
  const format = select(
    tr('Scope type'),
    Object.entries(grantFormats).map(([key, [label]]) => [key, label]),
  );
  format.options.find((o) => o.value === 'oci').props.disabled = !ociComponent(repo);
  const input = el('input', {
    autocomplete: 'off',
    spellcheck: 'false',
    maxlength: 4094,
    'aria-describedby': 'scope-hint scope-error',
  });
  const target = field('', input);
  const hint = el('small', { id: 'scope-hint' });
  const error = el('div', { id: 'scope-error', role: 'alert', class: 'error' });
  const prefix = el('code', { 'aria-label': tr('Storage path'), role: 'status' });
  const support = div('');
  const list = div('grant-list');
  const add = btn(tr('Add to list'), stage);
  const cancel = btn(tr('Cancel edit'), () => reset());
  let editing = null;
  let currentPath;

  function update() {
    const [, label, example, help] = grantFormats[format.value];
    target.items[0].text = label;
    input.props.placeholder = example;
    hint.text =
      help +
      (format.value === 'files' && !ociComponent(repo)
        ? tr(' This repository name cannot be used for OCI.')
        : '');
    currentPath = grantPrefix(repo, format.value, input.value);
    prefix.text = currentPath || '—';
    support.set(grantSupport(repo, format.value, role.value));
    error.text = input.value && !currentPath ? tr('Check format. Example · ') + example : '';
    input.props['aria-invalid'] = String(Boolean(error.text));
    cancel.props.hidden = !editing && !input.value;
    cancel.text = editing ? tr('Cancel edit') : tr('Clear input');
  }
  function reset() {
    editing = null;
    input.value = '';
    add.text = tr('Add to list');
    update();
    render();
  }
  function edit(grant) {
    if (input.value) {
      error.text = tr('Add the pending scope or clear it first.');
      input.focus();
      return;
    }
    editing = grant;
    subject.selectedIndex = subjects.findIndex(
      ([type, name]) => type === grant.subject && name === grant.name,
    );
    role.value = grant.role;
    const selected = grantTarget(repo, grant.prefix);
    format.value = selected.format;
    input.value = selected.value;
    add.text = tr('Update list');
    update();
    render();
    input.focus();
  }
  function stage() {
    const path = grantPrefix(repo, format.value, input.value);
    if (!path || !subject.value) {
      update();
      if (!error.text) error.text = tr('Enter a target and scope.');
      input.focus();
      return;
    }
    const [type, name] = subjects[subject.value];
    if (
      saved.grants.some(
        (g) => g !== editing && g.subject === type && g.name === name && g.prefix === path,
      )
    ) {
      error.text = tr('Path already listed for this target. Edit that entry.');
      input.focus();
      return;
    }
    if (!editing && saved.grants.length >= 256) {
      error.text = tr('Up to 256 per repository.');
      return;
    }
    const next = { subject: type, name, role: role.value, prefix: path };
    if (editing) saved.grants[saved.grants.indexOf(editing)] = next;
    else saved.grants.push(next);
    reset();
    input.focus();
  }
  function render() {
    list.set(
      ...saved.grants.map((g, i) => {
        const change = btn(tr('Modified'), () => edit(g));
        const remove = btn(
          tr('Remove from list'),
          () => {
            saved.grants.splice(i, 1);
            render();
          },
          'danger',
        );
        change.props.disabled = remove.props.disabled = Boolean(editing);
        return div(
          'grant-item',
          div(
            'row spread wrap',
            div(
              '',
              who(g.name),
              small((g.subject === 'team' ? tr('Teams') : tr('Users')) + ' · ' + actionName(g.role)),
            ),
            g === editing ? badge(tr('Editing')) : div('row', change, remove),
          ),
          grantSummary(repo, g),
        );
      }),
    );
  }
  format.props.onChange = () => {
    const selected = currentPath && grantTarget(repo, currentPath);
    input.value =
      format.value === 'files'
        ? currentPath || ''
        : selected?.format === format.value
          ? selected.value
          : '';
    update();
  };
  input.props.onInput = role.props.onChange = subject.props.onChange = update;
  input.props.onKeydown = (event) => {
    if (event.key === 'Enter' && !event.isComposing) {
      event.preventDefault();
      stage();
    }
  };
  reset();
  editor(
    'identity-render',
    tr('Files path permissions'),
    [
      small(tr('Grants are additive. Broader roles still apply. ') + grantNotice()),
      div('grant-fields', field(tr('Path target'), subject), field(tr('Path role'), role)),
      div('grant-selector', field(tr('Scope type'), format), target),
      div('grant-summary', hint, error),
      div('box grant-summary', small(tr('Storage path')), prefix, support),
      div('row wrap end', cancel, add),
      list,
    ],
    tr('Save path permissions'),
    () => {
      if (input.value || editing) throw new Error(tr('Apply your pending scope to the list first.'));
      return api(url, saved, 'PUT');
    },
  );
}

async function accessView(repo, access, session, container, source) {
  const root = endpoint(repo);
  const summary = {
    read: tr('Read'),
    publish: tr('Publish'),
    maintain: tr('Delete'),
    release: tr('Rollback'),
    approve: tr('Approve'),
    manage: tr('Manage'),
    unprotect: tr('Remove protection'),
    permanent_delete: tr('Permanent deletion permission (action unavailable)'),
  };
  const rights = Object.entries(summary)
    .filter(([key]) => access[key])
    .map(([, label]) => badge(label));
  const info = div(
    'card',
    el('h3', {}, tr('My permissions')),
    div('row wrap', rights),
    small(
      source
        ? tr('Mirrors and proxies support read roles only.')
        : access.approval_required
          ? tr('Another reviewer must approve rollbacks.')
          : tr('No additional rollback approval required.'),
    ),
  );
  container.set(info);
  if (!session.admin && !source && access.unprotect && access.approval_required) {
    info.add(
      btn(
        tr('Remove rollback approval requirement'),
        () =>
          editor(
            'identity-accessView',
            tr('Remove rollback approval requirement'),
            [
              who(repo),
              small(
                tr(
                  'Rollbacks will no longer need review. Only a server administrator can restore the requirement.',
                ),
              ),
            ],
            tr('Remove requirement'),
            () => api(root + '/policy', { approval_required: false }, 'PUT'),
          ),
        'danger',
      ),
    );
  }
  if (!session.admin || session.dev) return;
  const { users, teams, repositories } = await api('/people');
  const current = repositories.find((item) => item.repo === repo);
  if (!current) throw new Error(tr('Check the repository again.'));
  info.add(small(repositoryStatus(current)));
  const grants = current.grants.map((d) => d.grant);
  if (!source && !current.kind.includes('group'))
    info.add(
      btn(tr('Files path permissions'), () =>
        directoryRoles(repo, users, teams).catch((err) => notice(explain(err))),
      ),
    );
  function policy() {
    const required = el('input', { type: 'checkbox', checked: access.approval_required });
    editor(
      'identity-policy',
      tr('Rollback policy'),
      [
        check(tr('Require one other reviewer'), required),
        small(tr('Reviewers cannot approve their own plans.')),
      ],
      tr('Save policy'),
      () => api(root + '/policy', { approval_required: required.checked }, 'PUT'),
    );
  }
  async function save(next) {
    const current = await api(root + '/grants');
    if (JSON.stringify(current) !== JSON.stringify(grants)) {
      throw new Error(tr('Roles changed. Refresh and check again.'));
    }
    return api(root + '/grants', { grants: next }, 'PUT');
  }
  function grant() {
    const subjects = [...users.map((u) => ['user', u.name]), ...teams.map((t) => ['team', t.name])];
    const subject = select(
      tr('Target'),
      subjects.map(([type, name], index) => [
        index,
        (type === 'team' ? tr('Team · ') : tr('User · ')) + name,
      ]),
    );
    const allowed = source ? ['reader'] : Object.keys(roleNames);
    const role = select(
      tr('Role'),
      allowed.map((k) => [k, actionName(k)]),
    );
    const hint = small('');
    subject.props.onChange = role.props.onChange = () => {
      const [type, name] = subjects[subject.value] || [];
      const exists = grants.some((g) => g.name === name && g.subject === type && g.role === role.value);
      hint.text = exists
        ? localized(
            'Already granted directly. Select a different role or subject.',
            '이미 직접 부여한 권한입니다. 다른 역할 또는 대상을 선택하세요.',
          )
        : {
            reader: localized(
              'Read versions and download files.',
              '버전 조회와 파일 다운로드를 허용합니다.',
            ),
            publisher: localized('Read and publish content.', '조회와 게시를 허용합니다.'),
            maintainer: localized(
              'Includes deleting files from the next version.',
              '다음 버전에서 파일을 삭제할 수 있습니다.',
            ),
            approver: localized(
              'Review rollback plans submitted by others.',
              '다른 사용자가 요청한 롤백을 검토합니다.',
            ),
            release_manager: localized(
              'Can request a rollback. Review requirements still apply.',
              '롤백을 요청할 수 있으며 승인 정책이 적용됩니다.',
            ),
            unprotect: tr(
              'Can remove rollback approval requirements. With settings access, can also remove file overwrite and deletion restrictions.',
            ),
            permanent_delete: tr('Records permission only. Permanent history deletion is unavailable.'),
          }[role.value] || '';
    };
    role.props.onChange();
    editor(
      'identity-grant',
      tr('Grant role'),
      [
        field(tr('Target'), subject),
        field(tr('Role'), role),
        small(tr('All roles include read access.')),
        hint,
      ],
      tr('Grant'),
      () => {
        const [type, name] = subjects[subject.value];
        if (grants.some((g) => g.name === name && g.subject === type && g.role === role.value))
          throw new Error(hint.text);
        return save([...grants, { subject: type, name, role: role.value }]);
      },
    );
  }
  function remove(g) {
    editor(
      'identity-remove',
      tr('Revoke role'),
      [
        el(
          'p',
          {},
          g.subject === 'user' ? tr('User ') : tr('Teams '),
          who(g.name),
          localized(' · ', '의 '),
          roleNames[g.role],
          tr(' role will be revoked.'),
        ),
      ],
      tr('Remove'),
      () => save(grants.filter((item) => item !== g)),
    );
  }
  const rows = grants.map((g, index) =>
    div(
      'row spread wrap account-row',
      div(
        'row wrap',
        badge(g.subject === 'user' ? tr('Users') : tr('Teams'), 'subtle'),
        who(g.name),
        small(roleDescription(current.grants[index])),
      ),
      btn(tr('Remove'), () => remove(g), 'danger'),
    ),
  );
  if (!source) info.add(div('row', btn(tr('Rollback policy'), policy)));
  container.set(
    div(
      'stack',
      info,
      div(
        'row spread',
        el('h3', {}, tr('User and team roles')),
        btn(tr('Grant role'), grant, 'primary', 'plus'),
      ),
      rows.length ? div('panel', rows) : small(tr('No roles granted directly on this repository.')),
    ),
  );
}

// Keep the draft in memory. The server recomputes every grant on submission.
function delegationPanel(items, repos, session) {
  const t = localized;
  const content = div('stack');
  const names = {
    'artifact.read': t('Browse metadata', '목록·메타데이터 조회'),
    'artifact.download': t('Download files', '파일 다운로드'),
    'apt.refresh': t(
      'Refresh signed APT indexes after my upload',
      '내가 업로드한 패키지로 APT 색인 재서명',
    ),
    'artifact.create': t('Publish new files', '새 파일 게시'),
    'artifact.overwrite': t('Replace existing files', '기존 파일 덮어쓰기'),
    'artifact.delete': t('Delete files', '파일 삭제'),
    'version.compare': t('Compare versions', '버전 비교'),
    'version.rollback.plan': t('Plan rollbacks', '롤백 계획 작성'),
    'version.rollback.apply': t('Apply saved rollbacks', '저장된 롤백 실행'),
  };
  function decisions(rows) {
    const groups = new Map();
    for (const row of rows) {
      const key = row.repo + '/' + (row.path || '');
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(row);
    }
    return [...groups].map(([key, rules]) =>
      div(
        'stack box',
        who(key),
        div(
          'row wrap',
          rules.filter((r) => r.allowed).map((r) => badge('✓ ' + names[r.action])),
        ),
        small(
          t('Denied · ', '거부 · ') +
            rules
              .filter((r) => !r.allowed)
              .map((r) => names[r.action])
              .join(', '),
        ),
        rules.some((r) => !r.allowed && r.reason !== 'token') &&
          small(
            t(
              'The repository or current owner and team grants do not allow this scope.',
              '현재 저장소 상태 또는 소유자와 팀의 권한으로는 이 범위를 허용할 수 없습니다.',
            ),
          ),
      ),
    );
  }
  function row(item) {
    const url = '/delegations/' + encodeURIComponent(item.id);
    const details = div('stack');
    async function inspect() {
      try {
        const [rules, events] = await Promise.all([api(url + '/permissions'), api(url + '/history')]);
        details.set(
          ...decisions(rules),
          small(t('Recent activity', '최근 활동')),
          ...events
            .filter((e) => ['predecessor', 'successor'].includes(e.event))
            .map((e) =>
              mono(
                (e.event === 'successor'
                  ? t('Replaced by', '교체 토큰')
                  : t('Previous token', '이전 토큰')) +
                  ' · ' +
                  e.operation,
              ),
            ),
          small(
            t(
              'HTTP status records the response, not completion of streaming downloads.',
              'HTTP 상태는 응답 시점을 나타냅니다. 스트리밍 다운로드 완료 여부는 별도입니다.',
            ),
          ),
          ...events
            .slice(0, 12)
            .map((e) => small([when(e.at), e.event, e.operation, e.peer].join(' · '))),
        );
      } catch (err) {
        details.text = explain(err);
      }
    }
    function restrict() {
      const error = alertBox(),
        fields = div('stack');
      const removed = { actions: [], tools: [], repos: [] };
      for (const key of Object.keys(removed))
        for (const value of item.policy[key]) {
          if (key === 'repos' && item.policy.repos.length === 1) continue;
          if (
            key === 'actions' &&
            (value === 'artifact.read' ||
              (value === 'artifact.download' && item.policy.audience === 'package'))
          )
            continue;
          const input = el('input', { type: 'checkbox', value });
          removed[key].push(input);
          fields.add(
            check((key === 'repos' ? tr('Repository') + ' · ' : '') + (names[value] || value), input),
          );
        }
      const save = btn(
        t('Remove selected grants', '선택한 권한 제거'),
        async () => {
          const data = {};
          for (const [key, inputs] of Object.entries(removed))
            data[key] = inputs.filter((i) => i.checked).map((i) => i.value);
          save.props.disabled = true;
          try {
            await api(url + '/restrict', data);
            navigate();
          } catch (err) {
            error.text = explain(err);
            save.props.disabled = false;
          }
        },
        'danger',
      );
      details.set(
        small(
          t(
            'Selected grants and dependent tools will be removed immediately. Expanding access requires a new token.',
            '선택한 권한과 이에 의존하는 도구는 즉시 제거됩니다. 다시 권한을 늘리려면 새 토큰을 발급하세요.',
          ),
        ),
        fields,
        error,
        div(
          'row wrap',
          btn(tr('Cancel'), () => details.set()),
          save,
        ),
      );
      fields.find('input')?.focus();
    }
    function confirmChange(rotate) {
      const error = alertBox();
      const seconds = el('input', { type: 'number', min: 0, max: 3600, value: 0, required: true });
      const family = el('input', { type: 'checkbox' });
      const go = btn(
        rotate ? t('Issue replacement', '교체 토큰 발급') : t('Revoke now', '지금 폐기'),
        async () => {
          if (rotate && !seconds.element.reportValidity()) return;
          go.props.disabled = true;
          try {
            if (rotate)
              showIssuedToken(await api(url + '/rotate', { grace_seconds: seconds.valueAsNumber }));
            else {
              await api(url + (family.checked ? '?family=true' : ''), undefined, 'DELETE');
              navigate();
            }
          } catch (err) {
            error.text = explain(err);
            go.props.disabled = false;
          }
        },
        rotate ? 'primary' : 'danger',
      );
      details.set(
        who(item.policy.name),
        rotate
          ? field(
              t('Old token grace period in seconds (0–3600)', '기존 토큰 유예 시간, 초 (0~3600)'),
              seconds,
            )
          : small(
              t(
                'This immediately ends access for this credential.',
                '이 토큰의 접근 권한이 즉시 사라집니다.',
              ),
            ),
        rotate
          ? small(
              t(
                'A replacement has its own request and byte counters. During the grace period both tokens work.',
                '교체 토큰의 요청 수와 게시 용량은 0에서 시작합니다. 유예 기간에는 두 토큰 모두 사용할 수 있습니다.',
              ),
            )
          : check(
              t(
                'Also revoke all linked replacements and predecessors',
                '연결된 이전 토큰과 교체 토큰도 모두 폐기',
              ),
              family,
            ),
        error,
        div(
          'row wrap',
          btn(tr('Cancel'), () => details.set()),
          go,
        ),
      );
      go.focus();
    }
    return div(
      'card stack',
      div(
        'row wrap spread',
        div(
          'row wrap',
          who(item.policy.name),
          badge(item.policy.audience.toUpperCase()),
          small([item.owner, item.policy.team].filter(Boolean).join(' · ')),
        ),
        div(
          'row wrap',
          btn(t('Permissions & activity', '권한·활동'), inspect),
          (item.policy.repos.length > 1 ||
            item.policy.tools.length > 1 ||
            item.policy.actions.length > (item.policy.audience === 'package' ? 2 : 1)) &&
            btn(t('Restrict', '권한 축소'), restrict),
          btn(t('Rotate', '교체'), () => confirmChange(true)),
          btn(tr('Revoke'), () => confirmChange(false), 'danger'),
        ),
      ),
      small('ID · ' + item.id),
      small(item.policy.repos.join(', ')),
      item.expires_at * 1000 - Date.now() < 86400000 &&
        badge(t('Expires within 24 hours', '24시간 이내 만료')),
      item.policy.upload_bytes > 0 &&
        small(
          t('Published bytes · ', '게시 용량 (바이트) · ') +
            item.published_bytes +
            ' / ' +
            item.policy.upload_bytes,
        ),
      item.policy.networks.length > 0 && small('CIDR · ' + item.policy.networks.join(', ')),
      item.policy.publish_packages.length > 0 &&
        small(t('Publication only · ', '게시 제한 · ') + item.policy.publish_packages.join(', ')),
      item.policy.tools.length > 0 && small('MCP · ' + item.policy.tools.join(', ')),
      small(
        tr('Expires · ') +
          when(item.expires_at) +
          ' · ' +
          (item.last_used
            ? t('Last used ', '최근 사용 ') + when(item.last_used) + ' · ' + item.last_ip
            : t('Unused', '사용 이력 없음')),
      ),
      details,
    );
  }
  function draft() {
    const text = (placeholder = '') => el('input', { type: 'text', autocomplete: 'off', placeholder });
    const number = (value, min = 0, max = 2147483647) =>
      el('input', { type: 'number', required: true, value, min, max });
    const name = text('release-agent'),
      team = text(),
      service = text(),
      prefixes = text('reports/daily'),
      packages = text('oci:tools/base, npm:@org/pkg');
    name.props.required = true;
    const publishPackages = text('deb:sfsd:amd64, pypi:example');
    const network = text('192.0.2.0/24'),
      ttl = number(60, 1, 43200),
      idle = number(0),
      concurrency = number(4, 1, 32),
      hours = text('0, 1, 2, 3'),
      rpm = number(0),
      quota = number(0, 0, Number.MAX_SAFE_INTEGER);
    const audience = select(t('Use with', '사용 목적'), [
      ['api', 'API / CLI'],
      ['package', t('Package client', '패키지 클라이언트')],
      ['mcp', 'MCP'],
    ]);
    const scope = div('delegation-options');
    const repositories = repos
      .filter((r) => !r.group)
      .map((r) => {
        const input = el('input', { type: 'checkbox', value: r.name });
        scope.add(check(r.name, input));
        return input;
      });
    const permissions = div('delegation-options'),
      tools = div('delegation-options');
    const selected = el('small', { role: 'status' });
    const repoSearch = el('input', {
      type: 'search',
      'aria-label': tr('Search repositories'),
      placeholder: tr('Search repositories'),
    });
    function filterRepos() {
      const term = repoSearch.value.trim().toLowerCase();
      for (const box of repositories)
        box.parent.props.hidden = !box.checked && !box.value.toLowerCase().includes(term);
      selected.text =
        t('Selected repositories · ', '선택한 저장소 · ') +
        repositories.filter((box) => box.checked).length +
        ' / 64';
    }
    repoSearch.props.onInput = filterRepos;
    scope.props.onChange = filterRepos;
    filterRepos();
    const descriptions = {
      repository_list: t('List repositories', '저장소 목록'),
      repository_get: t('Repository details', '저장소 정보'),
      instance_info: t('Instance information', '인스턴스 정보'),
      policy_explain: t('Explain access', '권한 설명'),
      version_list: t('List versions', '버전 목록'),
      artifact_history: t('Inspect file history', '파일 이력'),
      artifact_search: t('Search metadata', '메타데이터 검색'),
      artifact_verify: t('Check stored SHA-256', '저장된 SHA-256 확인'),
      artifact_get: t('Inspect metadata', '메타데이터 조회'),
      version_diff: t('Compare versions', '버전 비교'),
      change_preview: t('Preview a rollback', '롤백 미리보기'),
      plan_get: t('Inspect a plan', '계획 조회'),
      plan_create: t('Create a rollback plan', '롤백 계획 생성'),
      plan_apply: t('Apply an approved plan', '승인된 계획 실행'),
    };
    const clientHint = div(
      'box stack',
      mono('pkgpod --server ' + location.origin + ' mcp --stdio'),
      field(t('Concurrent MCP calls', 'MCP 동시 호출 수'), concurrency),
      field(
        t(
          'Allowed UTC hours 0–23 (comma separated, empty for all)',
          '허용 시간 UTC 0~23 (쉼표 구분, 비우면 전체 허용)',
        ),
        hours,
      ),
      small(
        t(
          'Only tool calls count toward the MCP minute limit.',
          'MCP 분당 한도에는 도구 요청만 집계됩니다.',
        ),
      ),
      small(
        t(
          'Set PKGPOD_TOKEN in the agent environment. For plans or apply, explicitly select repositories with --plan-repo or --apply-repo.',
          '에이전트 환경에 PKGPOD_TOKEN을 설정하세요. 계획과 실행에는 --plan-repo 또는 --apply-repo로 저장소를 명시하세요.',
        ),
      ),
    );
    const read = 'artifact.read',
      download = 'artifact.download';
    const preset = select(t('Preset', '프리셋'), []);
    const observer = [read, 'repository_list', 'repository_get', 'artifact_search', 'artifact_get'];
    const analyst = [...observer, 'version.compare', 'version_diff'];
    const planner = [...analyst, 'version.rollback.plan', 'change_preview', 'plan_create', 'plan_get'];
    function applyPreset() {
      const values = {
        observer,
        historian: [...observer, 'version_list', 'artifact_history'],
        analyst,
        planner,
        rollback: [...planner, 'version.rollback.apply', 'plan_apply'],
        downloader: ['artifact.read', 'artifact.download'],
        publisher: ['artifact.read', 'artifact.create'],
      }[preset.value];
      if (values)
        for (const node of [permissions, tools])
          for (const input of node.fields('input')) {
            if (!input.props.disabled) input.checked = values.includes(input.value);
          }
    }
    preset.props.onChange = applyPreset;
    function choices() {
      permissions.set();
      tools.set();
      const mcp = audience.value === 'mcp',
        pkg = audience.value === 'package';
      preset.set();
      clientHint.props.hidden = !mcp;
      if (pkg) preset.add(option('downloader', t('Download', '다운로드')));
      else {
        preset.add(
          option('observer', t('Observer', '관찰자')),
          ...(mcp ? [option('historian', t('History reader', '이력 조회자'))] : []),
          option('analyst', t('Analyst', '분석가')),
          option('planner', t('Plan changes', '변경 계획 작성')),
          option('rollback', t('Approved rollback', '승인된 롤백')),
        );
        if (!mcp)
          preset.add(
            option('downloader', t('Download', '다운로드')),
            option('publisher', t('New files only', '신규 게시 전용')),
          );
      }
      preset.add(option('custom', t('Custom', '직접 설정')));
      for (const [key, label] of Object.entries(names)) {
        if (key === 'apt.refresh' && (mcp || pkg || !session.admin)) continue;
        if (
          (mcp && key.startsWith('artifact.') && key !== read) ||
          (pkg && (key.startsWith('version.') || key === 'artifact.delete'))
        )
          continue;
        const required = key === read || (pkg && key === download);
        permissions.add(
          check(
            label,
            el('input', { type: 'checkbox', value: key, checked: required, disabled: required }),
          ),
        );
      }
      if (mcp)
        for (const toolName of [
          'repository_list',
          'repository_get',
          'instance_info',
          'policy_explain',
          'artifact_search',
          'artifact_get',
          'artifact_verify',
          'version_list',
          'artifact_history',
          'version_diff',
          'change_preview',
          'plan_get',
          'plan_create',
          'plan_apply',
        ]) {
          tools.add(
            div(
              'stack',
              check(toolName, el('input', { type: 'checkbox', value: toolName })),
              small(descriptions[toolName]),
            ),
          );
        }
      applyPreset();
    }
    const needs = {
      version_diff: 'version.compare',
      change_preview: 'version.rollback.plan',
      plan_get: 'version.rollback.plan',
      plan_create: 'version.rollback.plan',
      plan_apply: 'version.rollback.apply',
    };
    tools.props.onChange = (event) => {
      preset.value = 'custom';
      const permission = needs[event.target.value];
      if (permission && event.target.checked)
        permissions.fields('input').find((box) => box.value === permission).checked = true;
    };
    permissions.props.onChange = (event) => {
      preset.value = 'custom';
      if (!event.target.checked)
        for (const box of tools.fields('input')) {
          if (needs[box.value] === event.target.value) box.checked = false;
        }
    };
    audience.props.onChange = choices;
    choices();
    const output = div('stack'),
      error = alertBox();
    const submit = el('button', { class: 'primary' }, t('Review permissions', '권한 미리보기'));
    const reviewLabel = submit.text;
    const form = el(
      'form',
      { class: 'card stack delegation-form' },
      div(
        'cards',
        field(t('Token name', '토큰 이름'), name),
        field(t('Use with', '사용 목적'), audience),
      ),
      small(
        t(
          'Leave ownership fields empty for personal use. A team limits this grant to its current permissions.',
          '개인용은 소유 설정을 비워 두세요. 팀을 지정하면 해당 팀의 현재 권한 안에서만 사용할 수 있습니다.',
        ),
      ),
      div(
        'cards',
        field(t('Team (optional)', '팀 (선택)'), team),
        session.admin && field(t('Service account (optional)', '서비스 계정 (선택)'), service),
      ),
      div('row wrap spread', el('strong', {}, t('Repositories', '저장소')), selected),
      repositories.length > 6 && repoSearch,
      scope,
      field(t('Preset', '프리셋'), preset),
      el('strong', {}, t('Allowed actions', '허용할 작업')),
      permissions,
      clientHint,
      tools,
      small(
        t(
          'A second user must approve a delegated rollback. Version actions cover a full repository.',
          '위임 토큰으로 롤백하려면 다른 사용자의 승인이 필요합니다. 버전 작업은 저장소 전체에 적용됩니다.',
        ),
      ),
      session.admin &&
        small(
          t(
            'APT refresh requires a personal API token with new-file access, one published repository, a pool/component/suite directory and deb:name selectors.',
            'APT 재서명에는 개인 API 토큰, 새 파일 게시 권한, 공개된 저장소 하나, pool/컴포넌트/배포판 경로 하나와 deb:이름 제한이 필요합니다.',
          ),
        ),
      field(t('Lifetime (minutes)', '유효기간 (분)'), ttl),
      el(
        'details',
        {},
        el('summary', {}, t('Resources & limits', '리소스와 한도')),
        div(
          'stack',
          small(
            t(
              'Separate selectors with commas. Empty selectors cover the entire repository. Version actions require whole-repository access.',
              '여러 항목은 쉼표로 구분합니다. 경로와 패키지를 모두 비우면 저장소 전체에 적용됩니다. 버전 작업에는 저장소 전체 권한이 필요합니다.',
            ),
          ),
          field(t('Directories', '디렉터리'), prefixes),
          field(t('Package selectors (OCI, npm, Maven)', '패키지 선택 (OCI, npm, Maven)'), packages),
          field(
            t(
              'Only publish these packages (API, new files only)',
              '게시할 패키지 제한 (API, 신규 게시 전용)',
            ),
            publishPackages,
          ),
          small(
            t(
              'deb, rpm, pypi, cargo, helm. This only limits uploads. Set directories separately for reading.',
              'deb, rpm, pypi, cargo, helm을 지원합니다. 읽기 범위는 디렉터리에서 별도로 제한하세요.',
            ),
          ),
          field(t('Direct peer CIDRs', '직접 연결 주소 (CIDR)'), network),
          small(t('Zero disables each limit.', '각 한도는 0이면 적용하지 않습니다.')),
          field(t('Idle expiry (minutes)', '미사용 만료 (분)'), idle),
          field(t('Requests per minute', '분당 요청 수'), rpm),
          field(t('Total published bytes', '누적 게시 용량 (바이트)'), quota),
        ),
      ),
      output,
      error,
      div(
        'dialog-actions',
        btn(tr('Cancel'), () => {
          content.set();
          create.focus();
        }),
        submit,
      ),
    );
    let reviewed = '',
      revision = 0;
    form.props.onInput = () => {
      revision++;
      reviewed = '';
      output.set();
      submit.text = reviewLabel;
      error.text = '';
    };
    const split = (input) =>
      input.value
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    const values = (node) => [...node.fields('input').filter((box) => box.checked)].map((e) => e.value);
    form.props.onSubmit = async (event) => {
      event.preventDefault();
      const repos = repositories.filter((r) => r.checked).map((r) => r.value);
      if (!repos.length || repos.length > 64) {
        error.text = t('Select 1–64 repositories.', '저장소를 1~64개 선택하세요.');
        scope.scrollIntoView({ block: 'center' });
        repositories[0]?.focus();
        return;
      }
      const policy = {
        name: name.value.trim(),
        audience: audience.value,
        repos,
        team: team.value.trim() || null,
        service: service.value.trim() || null,
        prefixes: split(prefixes),
        packages: split(packages),
        publish_packages: split(publishPackages),
        actions: values(permissions),
        tools: values(tools),
        ttl_seconds: ttl.valueAsNumber * 60,
        idle_seconds: idle.valueAsNumber * 60,
        requests_per_minute: rpm.valueAsNumber,
        ...(audience.value === 'mcp'
          ? { mcp_concurrency: concurrency.valueAsNumber, mcp_utc_hours: split(hours).map(Number) }
          : {}),
        upload_bytes: quota.valueAsNumber,
        networks: split(network),
      };
      const data = JSON.stringify(policy);
      error.text = '';
      submit.props.disabled = true;
      try {
        if (reviewed !== data) {
          const checkRevision = revision;
          const rows = await api('/delegations/preview', policy);
          if (!form.active || revision !== checkRevision) return;
          const area =
            [...policy.prefixes, ...policy.packages].join(', ') || t('Whole repository', '저장소 전체');
          output.set(
            div(
              'callout stack',
              el(
                'strong',
                {},
                policy.name +
                  ' · ' +
                  policy.audience.toUpperCase() +
                  ' · ' +
                  ttl.value +
                  t(' min', '분'),
              ),
              small([policy.team, policy.service, area].filter(Boolean).join(' · ')),
              policy.tools.length && policy.audience === 'mcp'
                ? small('MCP · ' + policy.tools.join(', '))
                : '',
              policy.publish_packages.length
                ? small(t('Publish only · ', '게시 제한 · ') + policy.publish_packages.join(', '))
                : '',
              policy.networks.length ? small('CIDR · ' + policy.networks.join(', ')) : '',
            ),
            ...decisions(rows),
          );
          if (rows.length && !rows.some((r) => !r.allowed && r.reason !== 'token')) {
            reviewed = data;
            submit.text = t('Issue scoped token', '범위 지정 토큰 발급');
          }
          output.scrollIntoView({ block: 'nearest' });
        } else {
          const issued = await api('/delegations', policy);
          reviewed = '';
          content.set();
          if (content.active) showIssuedToken(issued);
        }
      } catch (err) {
        error.text = explain(err);
      } finally {
        submit.props.disabled = false;
      }
    };
    content.set(form);
    name.focus();
  }
  const create = btn(t('New scoped token', '범위 지정 토큰 만들기'), draft, 'primary', 'plus');
  return div(
    'stack',
    div(
      'row spread wrap',
      el('h2', {}, t('Scoped tokens', '범위 지정 토큰')),
      repos.length ? create : null,
    ),
    small(
      t(
        'Set permissions per task, repository and client. Review before issuing.',
        '작업·저장소·클라이언트별로 권한을 선택하고 발급 전 결과를 확인합니다.',
      ),
    ),
    content,
    items.map(row),
  );
}

export {
  accountPages,
  accountUrl,
  check,
  option,
  alertBox,
  who,
  select,
  visiblePages,
  selectDestination,
  showSession,
  login,
  editor,
  repositoryStatus,
  accountView,
  grantSummary,
  grantNotice,
  accessView,
};
