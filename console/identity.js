// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

// Account screens use a reserved non-repository route. Authentication stays in
// the same-origin browser session. Only user-selected display preferences persist.
function oidcConfig() {
  return fetch('/api/v1/auth/oidc/config',{cache:'no-store',signal:AbortSignal.timeout(4000)})
    .then(res => res.ok ? res.json() : null).catch(() => null);
}

const accountPages = {server:localized("Server settings","서버 설정"),guide:localized("Getting started","시작 안내"),search:tr("Search all"),releases:tr("Releases"),operations:tr("Operations"),projects:tr("Projects"),github:'GitHub App',users:tr("Users"),teams:tr("Teams"),services:tr("Service accounts"),groups:tr("Repository groups"),templates:tr("Repository templates"),trash:tr("Trash"),sources:tr("Mirrors and proxies"),keys:tr("Signing keys"),distributions:tr("Public distribution"),tokens:tr("My tokens"),passkeys:tr("My passkeys")};
const roleNames = {
  reader:tr("Read"), publisher:tr("Publish"), maintainer:tr("Publish and delete"),
  release_manager:tr("Rollback"), approver:tr("Approve"), repository_admin:tr("Repository admin"),
  unprotect:tr("Remove protection"), permanent_delete:tr("Permanent deletion permission (action unavailable)")
};
const accountUrl = key => '#/@/'+key;
const check = (label,input) => el('label',{class:'row choice'},input,label);
const option = (value,label) => el('option',{value},label);
const alertBox = () => el('div',{role:'alert',class:'error'});
const actionName = role => roleNames[role]+' · '+role;
const who = name => el('strong',{class:'mono'},name);
function select(label,choices) {
  return el('select',{'aria-label':label,required:true},choices.map(([key,value]) => option(key,value)));
}

function visiblePages(session) {
  if (!session) return [];
  if (session.dev) return ['server','guide','search','releases','operations','projects','github','groups','templates','trash','sources','keys','distributions'];
  const pages = session.admin ? Object.keys(accountPages) : ['search','guide','tokens','passkeys'];
  return pages.filter(page => page !== 'passkeys' || session.passkeys);
}
function showSession(session) {
  if (!session) podNavigation.reset();
  const account = $('#account');
  const admin = $('#management');
  const pages = visiblePages(session);
  const destination = key => link(accountPages[key],accountUrl(key),'');
  document.body.classList.toggle('signed-out',!session);
  $('#add').hidden = !session?.admin;
  account.hidden = !session;
  account.setAttribute('aria-label',session?.dev ? tr("Management") : tr("My account"));
  if (!session) {
    account.onclick = null;
    account.replaceChildren();
    account.removeAttribute('title');
  }
  admin.replaceChildren();
  const sections = [
    ['', ['search','guide','server']],
    [localized('Repositories','저장소 관리'),['sources','groups','templates','trash']],
    [localized('Delivery','배포'),['distributions','keys','releases','projects','github']],
    [localized('Administration','운영 및 권한'),['operations','users','teams','services']]
  ];
  for (const [label,keys] of sections) {
    const items = keys.filter(k => pages.includes(k)).map(destination);
    if (!items.length) continue;
    if (label) admin.append(div('section',label));
    admin.append(...items);
  }
  $('footer').textContent = session?.dev ? tr("pkgpod · Local development · Authentication disabled") : 'pkgpod';
  if (!session) {
    $('#count').textContent = '';
    $('#toast').replaceChildren();
    return;
  }
  const label = session.dev ? tr("Management") : session.name;
  account.replaceChildren(icon(session.dev ? 'server' : 'person'),el('span',{},label));
  account.title = session.dev ? label : tr("Account · ")+label;
  account.onclick = () => {
    const error = alertBox();
    const logout = btn(tr("Sign out"),async () => {
      busy(true);
      try {
        await api('/auth/logout',{});
        dialog.close();
        history.replaceState(null,'','#/');
        navigate();
      } catch (err) { error.textContent = explain(err); }
      finally { busy(false); }
    });
    const shortcuts = pages.filter(key => session.dev ? ['server','guide'].includes(key) : ['tokens','passkeys'].includes(key)).map(destination);
    shortcuts.forEach(a => { a.className = 'btn'; a.onclick = () => dialog.close(); });
    if (session.dev) modal(tr("Management"),div('stack',...shortcuts));
    else {
      const roles = div('row wrap',who(session.name));
      const external = div('stack');
      external.hidden = true;
      modal(tr("My account"),div('stack personal',roles,external,...shortcuts,error,logout));
      oidcConfig().then(async config => {
        if (!config?.issuer || !external.isConnected) return;
        const [account] = await api('/auth/oidc/account');
        if (!external.isConnected) return;
        external.append(small(tr("External login · ")+config.issuer),account ?
          small(account.subject+tr(" · Last login ")+(account.last_login ? when(account.last_login) : tr("No record"))) :
          small(tr("No accounts linked. Contact your administrator.")));
        external.hidden = false;
      }).catch(err => { error.textContent = explain(err); });
      const label = role => ({administrator:tr("Server admin"),user:tr(" User"),ci:tr("Short-lived CI"),service:tr("Service accounts"),
        path_reader:tr("Read by path"),path_publisher:tr("Publish by path"),path_maintainer:tr("Publish and delete by path"),none:tr("No access")}[role] || roleNames[role]);
      api('/auth/context').then(ctx => {
        if (ctx.name !== session.name || !roles.isConnected) return;
        roles.append(badge(tr("Account role · ")+label(ctx.account_role)),badge(tr("Current request · ")+label(ctx.request_role)));
        if (ctx.repo) roles.append(small(ctx.repo+tr(" · Token limit ")+label(ctx.token_role)));
      }).catch(err => { error.textContent = explain(err); });
    }
  };
}

function login() {
  showSession(null);
  $('#location').textContent = tr("Sign in");
  document.title = tr("Sign in · pkgpod");
  const name = el('input',{name:'name',required:true,autocomplete:'username',autocapitalize:'none'});
  const password = el('input',{type:'password',name:'password',required:true,autocomplete:'current-password'});
  const error = alertBox();
  const submit = el('button',{class:'primary'},tr("Sign in"));
  const result = new URLSearchParams(location.search).get('oidc');
  if (result === 'failed' || result === 'unavailable') {
    error.textContent = result === 'failed' ? tr("External sign-in failed. Check account linking or sign in locally.") :
      tr("Identity provider unavailable. Sign in locally or retry later.");
    history.replaceState(null,'',location.pathname+location.hash);
  }
  const passkey = btn(tr("Sign in with a passkey"),() => authenticate(true));
  const alternative = div('stack',passkey,div('divider',tr("or")));
  alternative.hidden = true;
  passkeysAvailable.then(enabled => { alternative.hidden = !enabled; });
  const form = el('form',{class:'card login',method:'post'},
    div('row',icon('box'),el('h1',{},'pkgpod')),small(location.host),
    field(tr("Username"),name),alternative,field(tr("Password"),password),error,submit);
  oidcConfig().then(config => {
    if (!config?.issuer || !form.isConnected) return;
    if (config.origin === location.origin) {
      form.append(div('divider',tr("or")),btn(tr("Sign in with external account"),() => location.assign('/api/v1/auth/oidc/start')),
        small(config.issuer));
    } else form.append(small(tr("External sign-in available at ")+config.origin+localized(".","에서 사용할 수 있습니다.")));
  });
  form.onsubmit = event => {
    event.preventDefault();
    authenticate(false);
  };
  async function authenticate(withPasskey) {
    if (submit.disabled || !name.reportValidity()) return;
    submit.disabled = passkey.disabled = name.disabled = password.disabled = true;
    error.textContent = '';
    try {
      if (withPasskey) {
        password.value = '';
        passkey.textContent = tr("Verify on your device…");
        await signInWithPasskey(name.value,form);
      } else await api('/auth/login',{name:name.value,password:password.value});
      if (form.isConnected) navigate();
    } catch (err) {
      error.textContent = withPasskey ?
        err.status === 401 ? tr("Check the username and registered passkey.") : passkeyError(err) :
        err.status === 401 ? tr("Check your username and password.") : explain(err);
    } finally {
      password.value = '';
      submit.disabled = passkey.disabled = name.disabled = password.disabled = false;
      passkey.textContent = tr("Sign in with a passkey");
      if (error.textContent) (withPasskey ? name : password).focus();
    }
  }
  main.replaceChildren(form);
  name.focus();
}

function editor(heading,fields,action,submit,afterSave) {
  const error = alertBox();
  const form = el('form',{class:'stack',method:'post'},...fields,error,
    actions(el('button',{class:'primary'},action)));
  form.onsubmit = async event => {
    event.preventDefault();
    error.textContent = '';
    busy(true);
    try {
      const data = await submit();
      if (afterSave) afterSave(data);
      else {
        dialog.close();
        notice(tr("Changes saved."));
        navigate();
      }
    } catch (err) { error.textContent = explain(err); }
    finally { busy(false); }
  };
  modal(heading,form);
}
function addUser() {
  const name = el('input',{required:true,autocomplete:'off',autofocus:true});
  const password = el('input',{type:'password',required:true,autocomplete:'new-password'});
  const admin = el('input',{type:'checkbox'});
  editor(tr("Create user"),[field(tr("Username"),name),field(tr(" Initial password"),password),
    small(tr("Use 12–1,024 bytes in UTF-8.")),check(tr("Grant server administrator access"),admin)],
    tr("Create"),() => api('/users',{name:name.value,password:password.value,admin:admin.checked}));
}
function roleDescription(detail) {
  const labels = [actionName(detail.grant.role)];
  if (detail.rights.manage) labels.push(tr("Can edit settings and archive status"));
  if (detail.rights.maintain) labels.push(tr("Can delete in a new version"));
  if (!detail.permanent_delete) labels.push(tr("Cannot permanently delete history"));
  labels.push(detail.change_approval ? tr("Can remove rollback approval requirement") : tr("Cannot change approval policy"));
  return labels.join(' · ');
}

function repositoryStatus(item) {
  if (item.archived) return tr("Archived · Direct publication disabled");
  if (item.kind === 'group' && item.write_target) {
    const status = {
      ready:tr("Server admins can route group uploads"),
      repin:tr("Pin the latest target version to enable forwarding"),
      archived:tr("Target archived. Forwarding disabled"),
      approval_required:tr("Member requires approval. Forwarding disabled")
    }[item.group_upload] || tr("Check forwarding status again");
    return tr("Group · Write target ")+item.write_target+' · '+status;
  }
  if (item.kind === 'group') return tr("Group · Pinned versions only");
  if (item.kind === 'mirror' || item.kind === 'proxy') return tr("Synced source · Read only");
  return item.direct_upload ? tr("Direct uploads require publish access") : tr("Read only");
}

function repositoryList(items) {
  return el('details',{class:'box'},el('summary',{},tr("Publishing methods · ")+items.length+localized("","개")),
    items.map(item => div('row wrap account-row',
      link(item.repo,route(item.repo,item.kind === 'group' ? '' : '/access')),small(repositoryStatus(item)))));
}

// The same grant details drive the team list, account review and repository.
function rolesFor(repositories,match) {
  return repositories.flatMap(item => item.grants.filter(d => match(d.grant)).map(detail =>
    ({repo:item.repo,status:repositoryStatus(item),detail})));
}

function accountImpact(user,people) {
  const teams = people.teams.filter(t => t.members.includes(user.name)).map(t => t.name);
  const grants = rolesFor(people.repositories,g =>
    g.subject === 'team' ? teams.includes(g.name) : g.name === user.name);
  const remaining = new Set(people.users.filter(u => u.enabled && u.name !== user.name).map(u => u.name));
  const suspended = people.services.filter(({state,config:c}) => state === 'active' &&
    (c.owner_type === 'admin' ? c.owner === user.name : teams.includes(c.owner) &&
      !people.teams.find(t => t.name === c.owner).members.some(m => remaining.has(m))));
  return {teams,grants,suspended};
}

function reviewRoles(rows,links=true) {
  if (!rows.length) return small(tr("No repository roles linked."));
  return div('stack',rows.map(({repo,status,detail}) =>
    div('',div('row wrap',links ? link(repo,route(repo,'/access')) : who(repo),
      badge(detail.grant.subject === 'team' ? tr("Team · ")+detail.grant.name : tr("Direct grant")),small(status)),
      small(roleDescription(detail)))));
}

function changeUser(user,people) {
  const action = user.enabled ? tr("Deactivate") : tr("Activate");
  const impact = accountImpact(user,people);
  const linked = list => list.filter(item => item.user === user.name);
  const sources = linked(people.links);
  const fields = [el('p',{},who(user.name),tr(" Account action ")+action+localized(".","합니다.")),
    user.admin && badge(tr("Server admin")),
    user.enabled && !!impact.suspended.length && small(tr("Service accounts to suspend and tokens to revoke · ")+
      impact.suspended.map(s => s.name).join(', ')),
    small(user.enabled ? tr("Sign-in will be blocked. Current sessions and issued tokens will end.") :
      tr("Memberships and roles below apply at next sign-in. Previous sessions and tokens remain revoked.")),
    div('box stack',small(tr("Retained teams · ")+(impact.teams.join(', ') || tr("None"))),reviewRoles(impact.grants,false)),
    small(tr("Passkeys and account roles remain. Review team memberships and direct roles separately.")),
    small(tr("External account links and synced teams survive deactivation and reactivation.")),
    sources.length > 0 && small(tr("Review and apply unlinking on the Teams page. Remaining links work again on return.")),
    ...sources.map(item => small(item.provider+' · '+item.subject+' → '+teamNames(item.teams)))];
  editor(tr("User ")+action,fields,action,async () => {
    const [latest,links] = await Promise.all([servicePeople(),api('/directory')]);
    const now = latest.users.find(u => u.name === user.name);
    if (!now || now.enabled !== user.enabled || now.admin !== user.admin ||
        JSON.stringify(linked(links)) !== JSON.stringify(sources) ||
        JSON.stringify(accountImpact(now,latest)) !== JSON.stringify(impact)) {
      throw new Error(tr("Account or permissions changed. Refresh and review."));
    }
    return api('/users/'+encodeURIComponent(user.name),{enabled:!user.enabled},'PUT');
  });
}

function usersView(people,session) {
  const rows = people.users.map(u => {
    const impact = accountImpact(u,people);
    return div('row spread wrap account-row',
      div('flex',div('row wrap',who(u.name),u.admin && badge(tr("Admin")),!u.enabled && badge(tr("Inactive"),'delete')),
        el('details',{},el('summary',{},tr("Teams ")+impact.teams.length+tr(" · Roles ")+impact.grants.length+localized("","개")),
          small(impact.teams.join(', ') || tr("No teams")),reviewRoles(impact.grants))),
      u.name === session.name ? small(tr("My account")) :
        btn(u.enabled ? tr("Deactivate") : tr("Activate"),() => changeUser(u,people),u.enabled ? 'danger' : ''));
  });
  return [title(tr("Users"),btn(tr("Create user"),addUser,'primary','plus')),
    el('details',{class:'box'},el('summary',{},tr("Offboarding and return")),
      small(tr("Transfer duties and deactivate the account. Team memberships and direct roles remain.")),
      small(tr("External links and synced teams remain. To disconnect, review and apply unlinking in Teams before reactivation. Other links and manual memberships stay intact.")),
      small(tr("Remaining rights and memberships return on reactivation. Revoke direct roles in repository permissions.")),
      link(tr("Manage team memberships"),accountUrl('teams'))),div('panel',rows),repositoryList(people.repositories)];
}

function teamNames(teams) {
  return teams.join(', ') || tr("None");
}

function directoryPanel(links) {
  const file = el('input',{type:'file',accept:'.json,application/json'});
  const error = alertBox();
  async function review(unlink) {
    error.textContent = '';
    try {
      let input;
      if (unlink) {
        const {user,provider,subject} = unlink;
        input = {action:'unlink',user,provider,subject,groups:[],rules:[]};
      } else {
        const snapshot = file.files[0];
        if (!snapshot || snapshot.size > 2097152) throw new Error(tr("Choose a JSON file up to 2 MiB."));
        input = JSON.parse(await snapshot.text());
      }
      const plan = await api('/directory/preview',input);
      const action = plan.input.action === 'unlink' ? tr("Unlink") : tr("Sync memberships");
      editor(tr("Review external memberships"),[
        div('row wrap',badge(action),who(plan.input.user),plan.admin && badge(tr("Admin")),
          !plan.enabled && badge(tr("Inactive"),'delete')),
        small(plan.input.provider+' · '+plan.input.subject),
        plan.input.action === 'unlink' && small(tr("Apply to remove this link and its memberships and end sessions using this link. Manual memberships, other links and local sessions remain.")),
        small(tr("Manual membership · ")+teamNames(plan.manual)),
        !!plan.suspended.length && small(tr("Service accounts to suspend and tokens to revoke · ")+teamNames(plan.suspended)),
        small(tr("Managed by this link · ")+teamNames(plan.previous?.teams || [])+' → '+teamNames(plan.managed)),
        div('box stack',small(tr("Add · ")+teamNames(plan.added)),small(tr("Remove · ")+teamNames(plan.removed)),
          small(tr("Keep · ")+teamNames(plan.retained))),
        el('details',{},el('summary',{},tr("Directory groups and mappings")),
          small(tr("Directory group · ")+teamNames(plan.input.groups)),
          plan.input.rules.map(rule => div('',rule.group+' → '+rule.team))),
        small(tr("Roles shown for active accounts. Admin rights and account status are unchanged.")),
        ...plan.scopes.map(scope => div('',who(scope.repo),' · '+teamNames(scope.before)+' → '+teamNames(scope.after)))
      ],tr("Apply changes"),() => api('/directory/apply',plan));
    } catch (err) { error.textContent = explain(err); }
  }
  return div('box stack',el('h3',{},tr("Link external memberships")),
    small(tr("Review the full list of directory groups and mappings for one user. Manual memberships and other links remain.")),
    field(tr("External memberships JSON"),file),btn(tr("Preview memberships"),() => review()),error,
    links.map(item => div('row spread wrap account-row',
      div('flex',who(item.user),small(item.provider+' · '+item.subject+' → '+teamNames(item.teams)),
        small(tr("Last applied · ")+when(item.synced_at))),
      btn(tr("Review unlinking"),() => review(item)))));
}

function teamsView({teams,users,repositories,manual,links}) {
  function create() {
    const name = el('input',{required:true,autofocus:true});
    editor(tr("Create team"),[field(tr("Team name"),name)],tr("Create"),() => api('/teams',{name:name.value}));
  }
  function edit(team) {
    if (!team) return notice(tr("Team changed. Refresh and check again."));
    const members = new Set(team.members);
    const options = users.map(user => check(user.name,el('input',{type:'checkbox',checked:members.has(user.name),
      change:event => event.target.checked ? members.add(user.name) : members.delete(user.name)})));
    editor(tr("Edit team members"),[who(team.name),small(tr("Only manual memberships change here. Manage external memberships via their links.")),div('box',options)],tr("Save members"),
      async () => {
        const current = (await api('/teams')).find(item => item.name === team.name);
        if (JSON.stringify(current?.members) !== JSON.stringify(team.members)) {
          throw new Error(tr("Team changed. Refresh and check again."));
        }
        return api('/teams/'+encodeURIComponent(team.name),{members:[...members]},'PUT');
      });
  }
  const disabled = new Set(users.filter(u => !u.enabled).map(u => u.name));
  const rows = teams.map(team => div('row spread wrap account-row',
    div('flex',who(team.name),small(team.members.map(name => name+(disabled.has(name) ? tr(" (inactive)") : '')).join(', ') || tr("No members.")),
      reviewRoles(rolesFor(repositories,g => g.subject === 'team' && g.name === team.name))),
    btn(tr("Edit members"),() => edit(manual.find(item => item.name === team.name)))));
  return [title(tr("Teams"),btn(tr("Create team"),create,'primary','plus'),tr("Each entry shows the permissions from this team role. Direct grants and other teams also apply.")),
    rows.length ? div('panel',rows) : empty('person',tr("No teams yet"),tr("Create a team and add users.")),
    directoryPanel(links),repositoryList(repositories)];
}
async function accountView(key,session,repos,current,action) {
  if (!visiblePages(session).includes(key)) {
    throw new Error(tr("You cannot view this page."));
  }
  document.title = accountPages[key]+' · pkgpod';
  $('#location').textContent = accountPages[key];
  $('#management a[href="'+accountUrl(key)+'"]')?.setAttribute('aria-current','page');
  let page;
  if (key === 'server') page = [title(accountPages.server),await startupView()];
  if (key === 'guide') page = gettingStarted(session);
  if (key === 'search') page = globalSearch(repos);
  if (key === 'github') page = await githubAppsView(repos);
  if (key === 'projects') page = await projectsView();
  if (key === 'operations') page = await operationsView(session,action);
  if (key === 'releases') page = await releasesView(repos,action);
  if (key === 'services') page = servicesView(await servicePeople());
  if (key === 'users' || key === 'teams') {
    const [people,links] = await Promise.all([servicePeople(),api('/directory')]);
    people.links = links;
    page = key === 'users' ? usersView(people,session) : teamsView({...people,manual:await api('/teams')});
  }
  if (key === 'groups') page = action === 'new' ? await groupEditor(repos,null,creationChoice()) : await groupsView();
  if (key === 'sources') page = action === 'new' ? sourceEditor(repos,await api('/project-catalog'),creationChoice()) : await sourcesView();
  if (key === 'templates') page = await templatesView();
  if (key === 'trash') page = await trashView();
  if (key === 'keys') page = await keysView();
  if (key === 'distributions') page = distributionsView(await api('/distributions'));
  if (key === 'passkeys') page = await passkeysView(session);
  if (key === 'tokens') page = tokensView(await api('/tokens'),repos);
  if (generation === current) main.replaceChildren(...page);
}

async function servicePeople() {
  const [people,services] = await Promise.all([api('/people'),api('/service-accounts')]);
  return {...people,services};
}

function servicesView(people) {
  const endpoint = name => '/service-accounts/'+encodeURIComponent(name);
  const enabled = new Set(people.users.filter(u => u.enabled).map(u => u.name));
  const owners = [
    ...people.users.filter(u => u.enabled && u.admin).map(u => ['admin/'+u.name,tr("Admin · ")+u.name]),
    ...people.teams.filter(t => t.members.some(n => enabled.has(n))).map(t => ['team/'+t.name,tr("Team · ")+t.name])
  ];
  const targets = people.repositories.filter(r => r.kind !== 'group');
  const status = {active:tr("Active"),disabled:tr("Suspended"),expired:tr("Expired"),owner_inactive:tr("Owner inactive")};
  function edit(item) {
    const c = item?.config;
    const name = el('input',{required:true,pattern:'[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}',value:item?.name,disabled:!!item});
    const kind = select(tr("Account type"),[['service',tr("Service")],['ci',tr("Short-lived CI")]]);
    const owner = select(tr("Owner"),[['',tr("Choose owner")],...owners]);
    const repo = select(tr("Target repository"),[['',tr("Choose repository")],...targets.map(r => [r.repo,r.repo])]);
    const role = select(tr("Token role"),['reader','publisher','maintainer','release_manager'].map(r => [r,actionName(r)]));
    const date = new Date(c ? c.expires_at*1000 : Date.now()+30*86400000);
    const local = new Date(date.getTime()-date.getTimezoneOffset()*60000).toISOString().slice(0,19);
    const expires = el('input',{type:'datetime-local',required:true,value:local,step:1});
    const active = el('input',{type:'checkbox',checked:!item || item.state === 'active'});
    if (c) {
      kind.value = c.kind;
      kind.disabled = true;
      owner.value = c.owner_type+'/'+c.owner;
      repo.value = c.repo;
      role.value = c.role;
    }
    repo.onchange = () => {
      const selected = targets.find(r => r.repo === repo.value);
      const readOnly = selected && selected.kind !== 'hosted';
      for (const option of role.options) option.disabled = readOnly && option.value !== 'reader';
      if (readOnly) role.value = 'reader';
    };
    repo.onchange();
    editor(item ? tr("Edit service account") : tr("Create service account"),[
      field(tr("Service account name"),name),field(tr("Account type"),kind),field(tr("Owner"),owner),
      field(tr("Target repository"),repo),field(tr("Token role"),role),field(tr("Account expiry (local time)"),expires),
      check(tr("Activate account"),active),item && small(tr("Changes revoke all existing tokens."))
    ],tr("Save account"),() => {
      const [owner_type,principal] = owner.value.split('/');
      const expires_at = Math.floor(new Date(expires.value).getTime()/1000);
      if (!(expires_at > Date.now()/1000)) throw new Error(tr("Select a future time."));
      return api(endpoint(name.value),{kind:kind.value,owner_type,owner:principal,repo:repo.value,
        role:role.value,enabled:active.checked,expires_at,revision:c?.revision || 0},'PUT');
    });
  }
  function issue(item) {
    const c = item.config;
    const max = Math.min(c.kind === 'ci' ? 60 : 43200,Math.floor((c.expires_at-Date.now()/1000)/60));
    if (max < 1) return notice(tr("Account expires in under a minute. Check expiry first."));
    const minutes = el('input',{type:'number',min:1,max,required:true,value:Math.min(15,max)});
    editor(tr("Issue service token"),[who(item.name),small(c.repo+' · '+actionName(c.role)),
      small(tr("Account expires · ")+when(c.expires_at)),field(tr("Lifetime (minutes)"),minutes)],
      tr("Issue"),() => api(endpoint(item.name)+'/tokens',{revision:c.revision,ttl_seconds:minutes.valueAsNumber*60}),
      showIssuedToken);
  }
  async function tokens(item) {
    const url = endpoint(item.name)+'/tokens';
    try {
      const rows = (await api(url)).map(token => div('row wrap spread account-row',
        div('flex',who(token.id),small(tr("Expires · ")+when(token.expires_at))),
        btn(tr("Revoke"),() => editor(tr("Revoke service token"),[who(item.name),small(token.id)],tr("Revoke"),
          () => api(url+'/'+encodeURIComponent(token.id),undefined,'DELETE')),'danger')));
      modal(tr("Service tokens"),who(item.name),rows.length ? div('stack',rows) : small(tr("No tokens issued.")));
    } catch (err) { notice(explain(err)); }
  }
  function disable(item) {
    editor(tr("Suspend service account"),[who(item.name),small(tr("All issued tokens will be revoked."))],tr("Suspended"),
      () => api(endpoint(item.name)+'/disable',{revision:item.config.revision}));
  }
  const rows = people.services.map(item => {
    const c = item.config;
    return div('row wrap spread account-row',div('flex',
      div('row wrap',who(item.name),badge(c.kind === 'ci' ? 'CI' : tr("Service")),badge(status[item.state])),
      div('',small((c.owner_type === 'admin' ? tr("Admin owner · ") : tr("Team owner · "))+c.owner)),
      div('',small(c.repo+' · '+actionName(c.role)+localized(" · Revision "," · 리비전 ")+c.revision)),
      small(tr("Expires · ")+when(c.expires_at))),div('row wrap',
        btn(tr("Changed"),() => edit(item)),btn(tr("Tokens"),() => tokens(item)),
        item.state === 'active' && el('button',{type:'button',id:'issue-service-'+item.name,click:()=>issue(item)},tr("Issue token")),
        c.enabled && btn(tr("Suspended"),() => disable(item),'danger')));
  });
  return [title(tr("Service accounts"),btn(tr("Create service account"),() => edit(),'primary','plus'),
    tr("Service tokens last up to 30 days and CI tokens up to one hour.")),
    small(tr("An inactive admin owner or a team with no active users suspends the account and revokes existing tokens.")),
    rows.length ? div('panel',rows) : empty('person',tr("No service accounts"),tr("Choose a repository and an automation owner."))];
}

function showIssuedToken(issued) {
  // Show the value once and drop its DOM references when the modal closes.
  modal(tr("Issued token"),div('stack',small(tr("Shown once. Store it securely.")),
    div('box row',div('flex',mono(issued.token)),copy(tr("Copy token"),issued.token)),
    small(tr("Expires · ")+when(issued.expires_at)),btn(tr("Confirm"),() => dialog.close(),'primary')));
  refreshAfterDialog();
  dialog.querySelector('button').focus();
}

function tokensView(tokens,repos) {
  function issue() {
    const repo = select(tr("Repository"),repos.map(r => [r.name,r.name]));
    const role = select(tr("Role"),[]);
    const minutes = el('input',{type:'number',min:1,max:43200,required:true,value:60});
    const status = el('div',{role:'status',class:'muted'});
    async function roles() {
      const selected = repo.value;
      role.replaceChildren();
      status.textContent = tr("Checking available roles…");
      try {
        const access = await api(endpoint(selected)+'/access');
        if (repo.value !== selected) return;
        const permissions = {reader:access.read,publisher:access.publish,
          maintainer:access.maintain,release_manager:access.release};
        for (const [key,allowed] of Object.entries(permissions)) {
          if (allowed) role.append(option(key,actionName(key)));
        }
        status.textContent = tr("Only valid for the selected repository.");
      } catch (err) { status.textContent = explain(err); }
    }
    repo.onchange = roles;
    editor(tr("Issue token"),[field(tr("Repository"),repo),field(tr("Role"),role),status,field(tr("Lifetime (minutes)"),minutes)],
      tr("Issue"),() => api('/tokens',{repo:repo.value,role:role.value,ttl_seconds:minutes.valueAsNumber*60}),
      showIssuedToken);
    roles();
  }
  function revoke(token) {
    editor(tr("Revoke token"),[el('p',{},who(token.id),tr(" will be revoked."))],tr("Revoke"),
      () => api('/tokens/'+encodeURIComponent(token.id),undefined,'DELETE'));
  }
  const rows = tokens.map(t => div('row spread wrap account-row',
    div('flex',div('row wrap',who(t.repo),badge(roleNames[t.role])),
      small('ID · '+t.id),small(tr("Expires · ")+when(t.expires_at))),btn(tr("Revoke"),() => revoke(t),'danger')));
  const create = btn(tr("Issue token"),issue,'primary','plus');
  create.id = 'issue-token';
  return [title(tr("My tokens"),repos.length ? create : null),
    rows.length ? div('panel',rows) : empty('person',tr("No tokens issued"),
      repos.length ? tr("Choose a repository and role to issue an expiring token.") : tr("You need an accessible repository."))];
}

const grantFormats = {
  files:['Files',tr("Directory"),'reports/daily',tr("Omit the trailing slash. Includes subdirectories.")],
  oci:['OCI',tr("OCI image name"),'tools/base',tr("Omit the repository name and tag. Applies to all tags of this image only.")],
  npm:['npm',tr("npm scope or package"),'@acme, @acme/widget, widget',tr("A scope alone includes all its packages.")],
  maven:['Maven','Maven groupId','com.example',tr("Includes all artifacts in this groupId. Excludes nested groupIds.")]
};

function grantPrefix(repo,format,value) {
  if (format === 'oci') {
    if (ociComponent(repo) && repo.length+1+value.length <= 255 && value.split('/').every(ociComponent))
      return 'oci/'+value+'/@';
  } else if (format === 'npm') {
    const parts = value.startsWith('@') ? value.slice(1).split('/') : [value];
    if (value !== '-' && value.length <= 214 && parts.length <= 2 &&
        parts.every(s => /^[a-z0-9~-][a-z0-9._~-]*$/.test(s)))
      return 'private/npm/'+value;
  } else {
    let prefix = value;
    if (format === 'maven') {
      if (!value.split('.').every(s => /^[A-Za-z0-9_-]+$/.test(s))) return null;
      prefix = 'private/maven/'+value.replaceAll('.','/')+'/@';
    }
    if (validPath(prefix) && new TextEncoder().encode(prefix).length <= 4094) return prefix;
  }
  return null;
}

// No format is persisted. Only interpret a prefix if it round-trips exactly.
function grantTarget(repo,prefix) {
  for (const [format,pattern] of [['oci',/^oci\/(.+)\/@$/],['npm',/^private\/npm\/(.+)$/],
    ['maven',/^private\/maven\/(.+)\/@$/]]) {
    const match = prefix.match(pattern);
    if (!match) continue;
    const value = format === 'maven' ? match[1].replaceAll('/','.') : match[1];
    if (grantPrefix(repo,format,value) === prefix) return {format,value};
  }
  return {format:'files',value:prefix};
}

function grantSupport(repo,format,role) {
  const files = 'Files · '+({reader:tr("Read"),publisher:tr("Read and publish"),maintainer:tr("Read, publish and delete")}[role]);
  if (format === 'files') return small(files);
  if (format === 'oci') return small(files+' / OCI · '+(role === 'reader' ? 'pull' : 'pull·push'));
  return div('',small(files+' / '+grantFormats[format][0]+tr(" · Read only")),
    mono('/_packages/'+repo+'/'+format+'/'),small(tr("Private read URL. Publish through Files paths only.")));
}

function grantSummary(repo,grant) {
  const {format,value} = grantTarget(repo,grant.prefix);
  return div('grant-summary',format !== 'files' && div('row wrap',badge(grantFormats[format][0]),who(value)),
    mono(grant.prefix),grantSupport(repo,format,grant.role));
}

const grantNotice = tr("Also covers Files operations on this path. Public distribution access is separate.");

async function directoryRoles(repo,users,teams) {
  const url = endpoint(repo)+'/paths';
  const saved = await api(url);
  const subjects = [...users.map(u => ['user',u.name]),...teams.map(t => ['team',t.name])];
  const subject = select(tr("Path target"),subjects.map(([type,name],index) => [index,(type === 'team' ? tr("Team · ") : tr("User · "))+name]));
  const role = select(tr("Path role"),['reader','publisher','maintainer'].map(k => [k,actionName(k)]));
  const format = select(tr("Scope type"),Object.entries(grantFormats).map(([key,[label]]) => [key,label]));
  format.querySelector('[value=oci]').disabled = !ociComponent(repo);
  const input = el('input',{autocomplete:'off',spellcheck:'false',maxlength:4094,'aria-describedby':'scope-hint scope-error'});
  const target = field('',input);
  const hint = el('small',{id:'scope-hint'});
  const error = el('div',{id:'scope-error',role:'alert',class:'error'});
  const prefix = el('code',{'aria-label':tr("Storage path"),role:'status'});
  const support = div('');
  const list = div('grant-list');
  const add = btn(tr("Add to list"),stage);
  const cancel = btn(tr("Cancel edit"),() => reset());
  let editing = null;
  let currentPath;

  function update() {
    const [,label,example,help] = grantFormats[format.value];
    target.firstChild.textContent = label;
    input.placeholder = example;
    hint.textContent = help+(format.value === 'files' && !ociComponent(repo) ? tr(" This repository name cannot be used for OCI.") : '');
    currentPath = grantPrefix(repo,format.value,input.value);
    prefix.textContent = currentPath || '—';
    support.replaceChildren(grantSupport(repo,format.value,role.value));
    error.textContent = input.value && !currentPath ? tr("Check format. Example · ")+example : '';
    input.setAttribute('aria-invalid',String(Boolean(error.textContent)));
    cancel.hidden = !editing && !input.value;
    cancel.textContent = editing ? tr("Cancel edit") : tr("Clear input");
  }
  function reset() {
    editing = null;
    input.value = '';
    add.textContent = tr("Add to list");
    update();
    render();
  }
  function edit(grant) {
    if (input.value) {
      error.textContent = tr("Add the pending scope or clear it first.");
      input.focus();
      return;
    }
    editing = grant;
    subject.selectedIndex = subjects.findIndex(([type,name]) => type === grant.subject && name === grant.name);
    role.value = grant.role;
    const selected = grantTarget(repo,grant.prefix);
    format.value = selected.format;
    input.value = selected.value;
    add.textContent = tr("Update list");
    update();
    render();
    input.focus();
  }
  function stage() {
    const path = grantPrefix(repo,format.value,input.value);
    if (!path || !subject.value) {
      update();
      if (!error.textContent) error.textContent = tr("Enter a target and scope.");
      input.focus();
      return;
    }
    const [type,name] = subjects[subject.value];
    if (saved.grants.some(g => g !== editing && g.subject === type && g.name === name && g.prefix === path)) {
      error.textContent = tr("Path already listed for this target. Edit that entry.");
      input.focus();
      return;
    }
    if (!editing && saved.grants.length >= 256) {
      error.textContent = tr("Up to 256 per repository.");
      return;
    }
    const next = {subject:type,name,role:role.value,prefix:path};
    if (editing) saved.grants[saved.grants.indexOf(editing)] = next;
    else saved.grants.push(next);
    reset();
    input.focus();
  }
  function render() {
    list.replaceChildren(...saved.grants.map((g,i) => {
      const change = btn(tr("Modified"),() => edit(g));
      const remove = btn(tr("Remove from list"),() => {saved.grants.splice(i,1);render();},'danger');
      change.disabled = remove.disabled = Boolean(editing);
      return div('grant-item',div('row spread wrap',div('',who(g.name),
        small((g.subject === 'team' ? tr("Teams") : tr("Users"))+' · '+actionName(g.role))),
        g === editing ? badge(tr("Editing")) : div('row',change,remove)),grantSummary(repo,g));
    }));
  }
  format.onchange = () => {
    const selected = currentPath && grantTarget(repo,currentPath);
    input.value = format.value === 'files' ? currentPath || '' : selected?.format === format.value ? selected.value : '';
    update();
  };
  input.oninput = role.onchange = subject.onchange = update;
  input.onkeydown = event => {
    if (event.key === 'Enter' && !event.isComposing) { event.preventDefault(); stage(); }
  };
  reset();
  editor(tr("Files path permissions"),[small(tr("Grants are additive. Broader roles still apply. ")+grantNotice),
    div('grant-fields',field(tr("Path target"),subject),field(tr("Path role"),role)),
    div('grant-selector',field(tr("Scope type"),format),target),
    div('grant-summary',hint,error),div('box grant-summary',small(tr("Storage path")),prefix,support),
    div('row wrap end',cancel,add),list],tr("Save path permissions"),() => {
      if (input.value || editing) throw new Error(tr("Apply your pending scope to the list first."));
      return api(url,saved,'PUT');
    });
}

async function accessView(repo,access,session,container,source) {
  const root = endpoint(repo);
  const summary = {read:tr("Read"),publish:tr("Publish"),maintain:tr("Delete"),release:tr("Rollback"),approve:tr("Approve"),manage:tr("Manage"),unprotect:tr("Remove protection"),permanent_delete:tr("Permanent deletion permission (action unavailable)")};
  const rights = Object.entries(summary).filter(([key]) => access[key]).map(([,label]) => badge(label));
  const info = div('card',el('h3',{},tr("My permissions")),div('row wrap',rights),
    small(source ? tr("Mirrors and proxies support read roles only.") : access.approval_required ? tr("Another reviewer must approve rollbacks.") : tr("No additional rollback approval required.")));
  container.replaceChildren(info);
  if (!session.admin && !source && access.unprotect && access.approval_required) {
    info.append(btn(tr("Remove rollback approval requirement"),() =>
      editor(tr("Remove rollback approval requirement"),[who(repo),
        small(tr("Rollbacks will no longer need review. Only a server administrator can restore the requirement."))],
        tr("Remove requirement"),() => api(root+'/policy',{approval_required:false},'PUT')),'danger'));
  }
  if (!session.admin || session.dev) return;
  const {users,teams,repositories} = await api('/people');
  const current = repositories.find(item => item.repo === repo);
  if (!current) throw new Error(tr("Check the repository again."));
  info.append(small(repositoryStatus(current)));
  const grants = current.grants.map(d => d.grant);
  if (!source && !current.kind.includes('group')) info.append(btn(tr("Files path permissions"),() =>
    directoryRoles(repo,users,teams).catch(err => notice(explain(err)))));
  function policy() {
    const required = el('input',{type:'checkbox',checked:access.approval_required});
    editor(tr("Rollback policy"),[check(tr("Require one other reviewer"),required),
      small(tr("Reviewers cannot approve their own plans."))],tr("Save policy"),
      () => api(root+'/policy',{approval_required:required.checked},'PUT'));
  }
  async function save(next) {
    const current = await api(root+'/grants');
    if (JSON.stringify(current) !== JSON.stringify(grants)) {
      throw new Error(tr("Roles changed. Refresh and check again."));
    }
    return api(root+'/grants',{grants:next},'PUT');
  }
  function grant() {
    const subjects = [...users.map(u => ['user',u.name]),...teams.map(t => ['team',t.name])];
    const subject = select(tr("Target"),subjects.map(([type,name],index) => [index,(type === 'team' ? tr("Team · ") : tr("User · "))+name]));
    const allowed = source ? ['reader'] : Object.keys(roleNames);
    const role = select(tr("Role"),allowed.map(k => [k,actionName(k)]));
    const hint = small('');
    role.onchange = () => {
      hint.textContent = ({
        unprotect:tr("Can remove rollback approval requirements. With settings access, can also remove file overwrite and deletion restrictions."),
        permanent_delete:tr("Records permission only. Permanent history deletion is unavailable.")
      })[role.value] || '';
    };
    editor(tr("Grant role"),[field(tr("Target"),subject),field(tr("Role"),role),small(tr("All roles include read access.")),hint],tr("Grant"),() => {
      const [type,name] = subjects[subject.value];
      return save([...grants,{subject:type,name,role:role.value}]);
    });
  }
  function remove(g) {
    editor(tr("Revoke role"),[el('p',{},g.subject === 'user' ? tr("User ") : tr("Teams "),who(g.name),localized(" · ","의 "),roleNames[g.role],tr(" role will be revoked."))],
      tr("Remove"),() => save(grants.filter(item => item !== g)));
  }
  const rows = grants.map((g,index) => div('row spread wrap account-row',
    div('row wrap',badge(g.subject === 'user' ? tr("Users") : tr("Teams"),'subtle'),who(g.name),small(roleDescription(current.grants[index]))),
    btn(tr("Remove"),() => remove(g),'danger')));
  if (!source) info.append(div('row',btn(tr("Rollback policy"),policy)));
  container.replaceChildren(div('stack',info,
    div('row spread',el('h3',{},tr("User and team roles")),btn(tr("Grant role"),grant,'primary','plus')),
    rows.length ? div('panel',rows) : small(tr("No roles granted directly on this repository."))));
}
