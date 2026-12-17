// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const groupsUrl = accountUrl('groups');
const groupPathHint = '우선 출처는 입력 경로가 정확히 일치하는 항목에만 적용됩니다.';
const groupApi = name => '/groups/'+encodeURIComponent(name);
const memberLinks = members => div('row wrap',members.map(m =>
  link(m.repo+' · v'+m.version,snapshotUrl(m.repo,m.version),'btn')));

async function groupsView() {
  const groups = await api('/groups');
  const cards = groups.map(({preview,distribution}) => {
    const {repo,config} = distribution;
    return div('row wrap spread account-row',div('flex',
      div('row wrap',link(repo,route(repo)),badge(formats[config.format]),mono('v'+config.version)),
      small('멤버 '+preview.input.members.length+'개 · 합성 항목 '+preview.choices.length+'개'),
      mono(publicBase(config))),link('설치 안내',distributionRoute(repo),'btn'));
  });
  return [title('저장소 그룹',link('그룹 만들기',groupsUrl+'/new','btn primary'),
    '여러 저장소의 고정 버전을 하나의 읽기 전용 주소로 제공합니다.'),
    groups.length ? div('panel',cards) :
      empty('box','아직 그룹이 없습니다','같은 형식의 저장소 두 개 이상을 선택해 합성하세요.')];
}

function choiceRows(choices,changePreference) {
  const rows = div('panel');
  const more = btn('항목 더 보기',next);
  let index = 0;
  // Unresolved choices must remain discoverable even for large package sets.
  const ordered = [...choices].sort((a,b) => Boolean(a.selected)-Boolean(b.selected));
  function next() {
    const end = Math.min(index+30,ordered.length);
    for (;index<end;index++) {
      const item = ordered[index];
      const conflict = new Set(item.candidates.map(c => c.file.sha256)).size > 1;
      const origins = item.candidates.map(origin => div('row spread wrap origin',
        div('flex',link(origin.repo+' · v'+origin.version,snapshotUrl(origin.repo,origin.version)),
          div('mono',origin.file.path),small(bytes(origin.file.size)),mono(origin.file.sha256))));
      const note = !item.selected ? badge('출처 선택 필요','delete') :
        conflict ? badge('우선 출처 · '+item.selected.repo,'edit') :
        item.candidates.length > 1 ? badge('동일 내용 합침') : badge(item.selected.repo,'subtle');
      const identity = [item.package,item.version,item.architecture].filter(Boolean).join(' · ');
      const row = div('stack account-row',div('row wrap spread',who(identity),note),
        item.path && item.path !== item.package && mono(item.path));
      if (changePreference && conflict) {
        const repos = [...new Set(item.candidates.map(c => c.repo))];
        const pick = select('우선 출처 '+identity,[['','출처 선택'],...repos.map(name => [name,name])]);
        pick.value = item.preferred || '';
        pick.onchange = () => changePreference(item.package,pick.value);
        row.append(field('우선 출처 '+identity,pick));
      }
      row.append(el('details',{open:!item.selected},el('summary',{},'원본 '+origins.length+'개 · 경로와 SHA-256'),origins));
      rows.append(row);
    }
    if (index === ordered.length) more.remove();
  }
  const result = div('stack',rows,more);
  next();
  return result;
}

function publishGroup(preview) {
  const {name,config,members,preferred} = preview.input;
  const agree = el('input',{type:'checkbox',required:true});
  const fields = [
    div('row wrap',who(name),badge(formats[config.format]),mono('v'+(config.version+1))),
    div('box',small('공개 주소'),mono(publicBase(config))),
    small('합성 항목 '+preview.choices.length+'개 · 우선 출처 '+preferred.length+'건'),
    div('row wrap',members.map(m => badge(m.repo+' · v'+m.version,'subtle'))),
    registryInfo[config.format] && small('선택한 입력 경로의 원본 파일과 새 색인을 공개합니다. '+groupPathHint),
    registryInfo[config.format] && preferred.length > 0 && div('box',el('h3',{},'우선 출처'),
      preferred.map(rule => div('mono',rule.package+' → '+rule.repo))),
    config.key && div('',small('서명 키'),mono(config.key)),
    ...keyAddresses(config).map(([label,value]) => div('',small(label),mono(value))),
    check('그룹을 로그인 없이 읽을 수 있도록 공개합니다.',agree)
  ];
  editor('저장소 그룹 공개',fields,'그룹 게시',() => api('/groups',preview.input),group => {
    dialog.close();
    location.hash = route(group.distribution.repo);
    notice('그룹 v'+group.distribution.config.version+' 게시 완료');
  });
}

function pinControls(available,pins = [],onChange = () => {}) {
  return available.map(r => {
    const pinned = pins.find(m => m.repo === r.name);
    const use = el('input',{type:'checkbox',checked:Boolean(pinned)});
    const version = el('input',{type:'number',min:1,max:r.head,value:pinned?.version ?? r.head,
      required:true,disabled:!pinned,'aria-label':r.name+' 멤버 버전'});
    use.onchange = () => { version.disabled = !use.checked; onChange(); };
    const row = div('row spread account-row',div('flex',check(r.name,use),small('현재 v'+r.head)),version);
    return {repo:r.name,use,version,row};
  });
}
const selectedPins = members => members.filter(m => m.use.checked)
  .map(m => ({repo:m.repo,version:m.version.valueAsNumber}));

async function groupEditor(repos,current) {
  const prior = current?.preview.input;
  const base = current?.distribution.config.version || 0;
  const heading = title(prior ? prior.name+' · 새 버전' : '그룹 만들기',
    link('그룹 목록',groupsUrl,'btn'),'멤버의 고정 버전을 합성합니다. 원본이 변경돼도 게시한 그룹 버전은 유지됩니다.');
  const available = repos.filter(r => !r.group && r.head > 0);
  if (available.length < 2) return [heading,empty('box','멤버 저장소가 부족합니다',
    '파일을 게시한 일반 저장소가 두 개 이상 필요합니다.',link('전체 저장소','#/','btn'))];
  const name = el('input',{value:prior?.name || '',readonly:Boolean(prior),required:true,placeholder:'release-all',maxlength:64});
  const members = pinControls(available,prior?.members,updatePreferred);
  const preferred = new Map((prior?.preferred || []).map(p => [p.package,p.repo]));
  const policies = div('stack');
  const controls = div('stack',field('그룹 이름',name),el('h3',{},'멤버 저장소와 버전'),
    small('멤버를 2~32개 선택하세요. 승인이 필요한 저장소와 다른 그룹은 포함할 수 없습니다.'),
    div('panel members',members.map(m => m.row)),policies);
  const output = div('stack');
  let epoch = 0;
  let form;
  function invalidate() {
    epoch++;
    output.replaceChildren();
  }
  function updatePreferred() {
    const items = [...preferred].map(([pkg,repo]) => div('row wrap spread',
      mono(pkg+' → '+repo),btn('우선 출처 해제',() => {
        preferred.delete(pkg);
        updatePreferred();
        invalidate();
      })));
    policies.replaceChildren(...(items.length ? [el('h3',{},'우선 출처'),...items] : []));
  }
  function bind(prefix,node) {
    form = node;
    let custom = Boolean(prior);
    prefix.oninput = () => { custom = true; };
    name.oninput = () => { if (!custom) prefix.value = name.value; };
  }
  function changePreference(pkg,repo) {
    if (repo) preferred.set(pkg,repo);
    else preferred.delete(pkg);
    invalidate();
    updatePreferred();
    form.requestSubmit();
  }
  async function review(config) {
    invalidate();
    const request = epoch;
    const selected = selectedPins(members);
    if (selected.length < 2 || selected.length > 32) throw new Error('멤버를 2~32개 선택하세요.');
    if (!prior && repos.some(r => r.name === name.value)) throw new Error('이미 사용 중인 저장소 이름입니다.');
    const rules = Array.from(preferred,([pkg,repo]) => ({package:pkg,repo}));
    if (rules.some(rule => !selected.some(m => m.repo === rule.repo))) {
      throw new Error('제외한 멤버에 연결된 우선 출처를 해제하세요.');
    }
    const input = {name:name.value,members:selected,preferred:rules,config};
    const preview = await api('/groups/preview',input);
    if (!form.isConnected || epoch !== request) return;
    const missingKey = config.format === 'terraform' && !config.key &&
      preview.choices.some(choice => choice.package.startsWith('providers/'));
    const message = preview.conflicts ?
      '충돌 '+preview.conflicts+'건 · 각 항목에서 우선 출처를 선택하면 다시 비교합니다.' :
      '충돌 없음 · '+preview.choices.length+'개 항목';
    const summary = el('h3',{tabindex:'-1',role:'status'},message);
    output.replaceChildren(div('row spread wrap',summary,
      !preview.conflicts && !missingKey && btn('그룹 공개 검토',() => publishGroup(preview),'primary')),
      missingKey && div('error','Terraform 공급자 파일이 있습니다. 서명 키를 선택한 뒤 다시 미리 보세요.'),
      small(registryInfo[config.format] ? groupPathHint : '우선 출처는 같은 패키지 이름 또는 파일 경로 전체에 적용됩니다.'),
      choiceRows(preview.choices,changePreference));
    summary.focus();
  }
  updatePreferred();
  const keys = await api('/keys');
  const config = distributionForm(prior?.name || '',base,prior?.config,keys,{controls,bind,invalidate,review});
  return [heading,div('stack',config,output)];
}

async function groupView({name,head},[page='files',number],repos) {
  const version = number == null ? head : Number(number);
  const body = div('stack');
  const tabs = div('tabs');
  const pages = {files:'구성 이력',distribution:'설치 안내',edit:'새 버전 게시'};
  for (const [key,label] of Object.entries(pages)) {
    tabs.append(el('a',{href:route(name,'/'+key),'aria-current':page === key ? 'page' : null},label));
  }
  const fork = btn('포크',() => forkRepo({name,head},version,false));
  main.replaceChildren(title(name,div('row',badge('공개 v'+head),fork),'Group · 읽기 전용'),tabs,body);
  if (!Number.isSafeInteger(version) || version < 1 || version > head) throw new Error('그룹 버전을 확인하세요.');
  const current = await api(groupApi(name)+query({version}));
  if (page === 'edit' && version === head) {
    body.append(...await groupEditor(repos,current));
    return;
  }
  const {preview,distribution} = current;
  if (page === 'distribution' && version === head) {
    const guide = await api(endpoint(name)+'/install');
    if (guide.distribution.generation !== distribution.generation) throw new Error('그룹이 변경됐습니다. 새로 고침하세요.');
    const entries = preview.choices.map(item => ({...item.selected.file,path:item.path}));
    body.append(div('card distribution',await distributionGuide(guide,head,entries)));
    return;
  }
  const input = el('input',{type:'number',min:1,max:head,value:version,required:true});
  const history = el('form',{class:'row wrap controls'},field('그룹 버전',input),el('button',{},'조회'),
    version > 1 && link('이전 버전',snapshotUrl(name,version-1),'btn'),
    version < head && link('현재 버전',route(name),'btn'));
  history.onsubmit = event => {
    event.preventDefault();
    location.hash = snapshotUrl(name,input.valueAsNumber);
  };
  body.append(history,div('card',
    div('row wrap spread',el('h3',{},formats[distribution.config.format]+' · 그룹 v'+version),small(when(distribution.created_at))),
    version === head ? addressRow('공개 주소',publicBase(distribution.config)) : small('과거 버전의 구성입니다. 공개 주소는 현재 버전을 제공합니다.'),
    registryInfo[distribution.config.format] && small('입력 경로 기준 합성 · '+groupPathHint),
    memberLinks(preview.input.members)),
    el('h3',{},'합성 결과 '+preview.choices.length+'개'),choiceRows(preview.choices));
}
