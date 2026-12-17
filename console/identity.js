// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

// Account screens use a reserved non-repository route. Authentication stays in
// the same-origin browser session. Only user-selected display preferences persist.
const accountPages = {search:'통합 검색',releases:'릴리스',users:'사용자',teams:'팀',groups:'저장소 그룹',templates:'저장소 템플릿',sources:'미러와 프록시',keys:'서명 키',distributions:'공개 배포',tokens:'내 토큰',passkeys:'내 패스키'};
const roleNames = {
  reader:'읽기', publisher:'게시', maintainer:'게시·삭제',
  release_manager:'롤백', approver:'승인', repository_admin:'저장소 관리자'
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
  if (session.dev) return ['search','releases','groups','templates','sources','keys','distributions'];
  const pages = session.admin ? Object.keys(accountPages) : ['search','tokens','passkeys'];
  return pages.filter(page => page !== 'passkeys' || session.passkeys);
}
function showSession(session) {
  const account = $('#account');
  const admin = $('#management');
  const pages = visiblePages(session);
  const links = () => pages.map(key => link(accountPages[key],accountUrl(key),''));
  document.body.classList.toggle('signed-out',!session);
  $('#add').hidden = !session?.admin;
  account.hidden = !session;
  account.setAttribute('aria-label',session?.dev ? '관리 메뉴' : '내 계정');
  if (!session) {
    account.onclick = null;
    account.replaceChildren();
    account.removeAttribute('title');
  }
  admin.replaceChildren(...links());
  $('footer').textContent = session?.dev ? 'pkgpod · 로컬 개발용 · 인증 없이 실행 중' : 'pkgpod';
  if (!session) {
    $('#shortcuts').replaceChildren();
    $('#count').textContent = '';
    $('#toast').replaceChildren();
    return;
  }
  const label = session.dev ? '관리 메뉴' : session.name;
  account.replaceChildren(icon(session.dev ? 'server' : 'person'),el('span',{},label));
  account.title = session.dev ? label : '계정 · '+label;
  account.onclick = () => {
    const error = alertBox();
    const logout = btn('로그아웃',async () => {
      busy(true);
      try {
        await api('/auth/logout',{});
        dialog.close();
        history.replaceState(null,'','#/');
        navigate();
      } catch (err) { error.textContent = explain(err); }
      finally { busy(false); }
    });
    const shortcuts = links();
    shortcuts.forEach(a => { a.className = 'btn'; a.onclick = () => dialog.close(); });
    if (session.dev) modal('관리 메뉴',div('stack',...shortcuts));
    else modal('내 계정',div('stack',div('row wrap',who(session.name),badge(session.admin ? '관리자' : '사용자')),
      ...shortcuts,error,logout));
  };
}

function login() {
  showSession(null);
  $('#location').textContent = '로그인';
  document.title = '로그인 · pkgpod';
  const name = el('input',{name:'name',required:true,autocomplete:'username',autocapitalize:'none'});
  const password = el('input',{type:'password',name:'password',required:true,autocomplete:'current-password'});
  const error = alertBox();
  const submit = el('button',{class:'primary'},'로그인');
  const passkey = btn('패스키로 로그인',() => authenticate(true));
  const alternative = div('stack',passkey,div('divider','또는'));
  alternative.hidden = true;
  passkeysAvailable.then(enabled => { alternative.hidden = !enabled; });
  const form = el('form',{class:'card login',method:'post'},
    div('row',icon('box'),el('h1',{},'pkgpod')),small(location.host),
    field('사용자 이름',name),alternative,field('비밀번호',password),error,submit);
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
        passkey.textContent = '기기에서 인증하세요…';
        await signInWithPasskey(name.value,form);
      } else await api('/auth/login',{name:name.value,password:password.value});
      if (form.isConnected) navigate();
    } catch (err) {
      error.textContent = withPasskey ?
        err.status === 401 ? '사용자 이름과 등록한 패스키를 확인하세요.' : passkeyError(err) :
        err.status === 401 ? '사용자 이름과 비밀번호를 확인하세요.' : explain(err);
    } finally {
      password.value = '';
      submit.disabled = passkey.disabled = name.disabled = password.disabled = false;
      passkey.textContent = '패스키로 로그인';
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
        notice('변경 사항을 저장했습니다.');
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
  editor('사용자 만들기',[field('사용자 이름',name),field('초기 비밀번호',password),
    small('비밀번호는 UTF-8 기준 12~1,024바이트입니다.'),check('서버 관리자 권한 부여',admin)],
    '만들기',() => api('/users',{name:name.value,password:password.value,admin:admin.checked}));
}
function changeUser(user) {
  const action = user.enabled ? '비활성화' : '활성화';
  editor('사용자 '+action,[el('p',{},who(user.name),' 계정을 '+action+'합니다.')],action,
    () => api('/users/'+encodeURIComponent(user.name),{enabled:!user.enabled},'PUT'));
}
function usersView(users,session) {
  const rows = users.map(u => div('row spread wrap account-row',
    div('row wrap',who(u.name),u.admin && badge('관리자'),!u.enabled && badge('비활성','delete')),
    u.name === session.name ? small('내 계정') :
      btn(u.enabled ? '비활성화' : '활성화',() => changeUser(u),u.enabled ? 'danger' : '')));
  return [title('사용자',btn('사용자 만들기',addUser,'primary','plus')),div('panel',rows)];
}
function teamsView(teams,users) {
  function create() {
    const name = el('input',{required:true,autofocus:true});
    editor('팀 만들기',[field('팀 이름',name)],'만들기',() => api('/teams',{name:name.value}));
  }
  function edit(team) {
    const members = new Set(team.members);
    const options = users.map(user => check(user.name,el('input',{type:'checkbox',checked:members.has(user.name),
      change:event => event.target.checked ? members.add(user.name) : members.delete(user.name)})));
    editor('팀 구성원 변경',[who(team.name),div('box',options)],'구성원 저장',
      async () => {
        const current = (await api('/teams')).find(item => item.name === team.name);
        if (JSON.stringify(current?.members) !== JSON.stringify(team.members)) {
          throw new Error('팀 구성이 바뀌었습니다. 새로 고침 후 다시 확인하세요.');
        }
        return api('/teams/'+encodeURIComponent(team.name),{members:[...members]},'PUT');
      });
  }
  const rows = teams.map(team => div('row spread wrap account-row',
    div('flex',who(team.name),small(team.members.join(', ') || '구성원이 없습니다.')),
    btn('구성원 변경',() => edit(team))));
  return [title('팀',btn('팀 만들기',create,'primary','plus'),'여러 사용자에게 저장소 역할을 함께 부여할 수 있습니다.'),
    rows.length ? div('panel',rows) : empty('person','아직 팀이 없습니다','팀을 만든 뒤 사용자들을 추가하세요.')];
}
async function accountView(key,session,repos,current,action) {
  if (!visiblePages(session).includes(key)) {
    throw new Error('이 화면을 볼 수 있는 권한이 없습니다.');
  }
  document.title = accountPages[key]+' · pkgpod';
  $('#location').textContent = accountPages[key];
  $('#management a[href="'+accountUrl(key)+'"]').setAttribute('aria-current','page');
  let page;
  if (key === 'search') page = globalSearch(repos);
  if (key === 'releases') page = await releasesView(repos,action);
  if (key === 'users') page = usersView(await api('/users'),session);
  if (key === 'teams') page = teamsView(...await Promise.all([api('/teams'),api('/users')]));
  if (key === 'groups') page = action === 'new' ? await groupEditor(repos) : await groupsView();
  if (key === 'sources') page = action === 'new' ? sourceEditor(repos) : await sourcesView();
  if (key === 'templates') page = await templatesView();
  if (key === 'keys') page = await keysView();
  if (key === 'distributions') page = distributionsView(await api('/distributions'));
  if (key === 'passkeys') page = await passkeysView(session);
  if (key === 'tokens') page = tokensView(await api('/tokens'),repos);
  if (generation === current) main.replaceChildren(...page);
}

function tokensView(tokens,repos) {
  function issue() {
    const repo = select('저장소',repos.map(r => [r.name,r.name]));
    const role = select('역할',[]);
    const minutes = el('input',{type:'number',min:1,max:43200,required:true,value:60});
    const status = el('div',{role:'status',class:'muted'});
    async function roles() {
      const selected = repo.value;
      role.replaceChildren();
      status.textContent = '사용 가능한 역할 확인 중…';
      try {
        const access = await api(endpoint(selected)+'/access');
        if (repo.value !== selected) return;
        const permissions = {reader:access.read,publisher:access.publish,
          maintainer:access.maintain,release_manager:access.release};
        for (const [key,allowed] of Object.entries(permissions)) {
          if (allowed) role.append(option(key,actionName(key)));
        }
        status.textContent = '선택한 저장소에서만 사용할 수 있습니다.';
      } catch (err) { status.textContent = explain(err); }
    }
    repo.onchange = roles;
    editor('토큰 발급',[field('저장소',repo),field('역할',role),status,field('유효 기간(분)',minutes)],
      '발급',() => api('/tokens',{repo:repo.value,role:role.value,ttl_seconds:minutes.valueAsNumber*60}),
      issued => {
        // Show the value once and drop its DOM references when the modal closes.
        modal('발급한 토큰',div('stack',small('지금만 표시됩니다. 안전한 곳에 보관하세요.'),
          div('box row',div('flex',mono(issued.token)),copy('토큰 복사',issued.token)),
          small('만료 · '+when(issued.expires_at)),btn('확인',() => dialog.close(),'primary')));
        dialog.addEventListener('close',() => { dialog.replaceChildren(); navigate(); },{once:true});
        dialog.querySelector('button').focus();
      });
    roles();
  }
  function revoke(token) {
    editor('토큰 폐기',[el('p',{},who(token.id),' 사용을 중단합니다.')],'폐기',
      () => api('/tokens/'+encodeURIComponent(token.id),undefined,'DELETE'));
  }
  const rows = tokens.map(t => div('row spread wrap account-row',
    div('flex',div('row wrap',who(t.repo),badge(roleNames[t.role])),
      small('ID · '+t.id),small('만료 · '+when(t.expires_at))),btn('폐기',() => revoke(t),'danger')));
  return [title('내 토큰',repos.length && btn('토큰 발급',issue,'primary','plus') || null),
    rows.length ? div('panel',rows) : empty('person','발급한 토큰이 없습니다',
      repos.length ? '저장소와 역할을 선택해 기간이 정해진 토큰을 발급하세요.' : '접근 가능한 저장소가 필요합니다.')];
}

async function accessView(repo,access,session,container,source) {
  const root = endpoint(repo);
  const summary = {read:'읽기',publish:'게시',maintain:'삭제',release:'롤백',approve:'승인',manage:'관리'};
  const rights = Object.entries(summary).filter(([key]) => access[key]).map(([,label]) => badge(label));
  const info = div('card',el('h3',{},'내 권한'),div('row wrap',rights),
    small(source ? '미러와 프록시에는 읽기 역할만 부여할 수 있습니다.' : access.approval_required ? '롤백은 다른 승인자 한 명의 승인이 필요합니다.' : '롤백에 별도 승인이 필요하지 않습니다.'));
  container.replaceChildren(info);
  if (!session.admin || session.dev) return;
  const [users,teams,grants] = await Promise.all([api('/users'),api('/teams'),api(root+'/grants')]);
  function policy() {
    const required = el('input',{type:'checkbox',checked:access.approval_required});
    editor('롤백 정책',[check('다른 승인자 한 명의 승인 필요',required),
      small('승인자는 자신이 요청한 계획을 직접 승인할 수 없습니다.')],'정책 저장',
      () => api(root+'/policy',{approval_required:required.checked},'PUT'));
  }
  async function save(next) {
    const current = await api(root+'/grants');
    if (JSON.stringify(current) !== JSON.stringify(grants)) {
      throw new Error('역할이 바뀌었습니다. 새로 고침 후 다시 확인하세요.');
    }
    return api(root+'/grants',{grants:next},'PUT');
  }
  function grant() {
    const subjects = [...users.map(u => ['user',u.name]),...teams.map(t => ['team',t.name])];
    const subject = select('대상',subjects.map(([type,name],index) => [index,(type === 'team' ? '팀 · ' : '사용자 · ')+name]));
    const allowed = source ? ['reader'] : Object.keys(roleNames);
    const role = select('역할',allowed.map(k => [k,actionName(k)]));
    editor('역할 부여',[field('대상',subject),field('역할',role)],'부여',() => {
      const [type,name] = subjects[subject.value];
      return save([...grants,{subject:type,name,role:role.value}]);
    });
  }
  function remove(g) {
    editor('역할 해제',[el('p',{},g.subject === 'user' ? '사용자 ' : '팀 ',who(g.name),'의 ',roleNames[g.role],' 역할을 해제합니다.')],
      '해제',() => save(grants.filter(item => item !== g)));
  }
  const rows = grants.map(g => div('row spread wrap account-row',
    div('row wrap',badge(g.subject === 'user' ? '사용자' : '팀','subtle'),who(g.name),small(actionName(g.role))),
    btn('해제',() => remove(g),'danger')));
  if (!source) info.append(div('row',btn('롤백 정책',policy)));
  container.replaceChildren(div('stack',info,
    div('row spread',el('h3',{},'사용자와 팀의 역할'),btn('역할 부여',grant,'primary','plus')),
    rows.length ? div('panel',rows) : small('저장소에 따로 부여한 역할이 없습니다.')));
}
