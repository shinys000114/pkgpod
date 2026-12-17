// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const templatesUrl = accountUrl('templates');

const settingsUrl = repo => route(repo,'/settings');
const templateName = t => t.name+' · v'+t.version;

function rulesSummary(rules) {
  const required = rules.required_paths;
  return div('stack',div('row wrap',
    badge(rules.immutable ? '교체·삭제 금지' : '교체·삭제 허용','subtle'),
    badge(rules.max_file_bytes ? '파일당 '+bytes(rules.max_file_bytes) : '추가 용량 제한 없음','subtle'),
    badge('필수 경로 '+required.length+'개','subtle')),
    required.length > 0 && div('box',required.map(p => div('mono',p))));
}

function rulesEditor(rules) {
  const max = el('input',{type:'number',required:true,min:0,max:Number.MAX_SAFE_INTEGER,value:rules?.max_file_bytes ?? 0});
  const immutable = el('input',{type:'checkbox',checked:rules?.immutable});
  const paths = el('textarea',{rows:4,class:'mono',placeholder:'README.md\nreleases/index.json',spellcheck:'false'},
    rules?.required_paths.join('\n'));
  const controls = div('stack',field('파일당 최대 크기(바이트)',max),
    small('0이면 서버의 기본 한도만 적용합니다.'),
    check('기존 파일 교체와 삭제 금지',immutable),
    field('필수 경로',paths),small('저장소에 항상 남아 있어야 하는 파일 경로를 한 줄에 하나씩, 최대 32개까지 입력하세요.'));
  function value() {
    const required = paths.value.split('\n').filter(Boolean);
    if (required.length > 32) throw new Error('필수 경로는 32개까지 지정할 수 있습니다.');
    if (new Set(required).size !== required.length) throw new Error('중복된 필수 경로가 있습니다.');
    for (const path of required) {
      if (!validPath(path)) throw new Error('필수 경로를 확인하세요. '+path);
    }
    return {max_file_bytes:max.valueAsNumber,immutable:immutable.checked,required_paths:required};
  }
  return {controls,value};
}

function defineTemplate(previous) {
  const name = el('input',{value:previous?.name || '',readonly:Boolean(previous),required:true,
    maxlength:64,placeholder:'stable-releases',autofocus:!previous});
  const description = el('textarea',{required:true,rows:2,maxlength:512,autofocus:Boolean(previous)},previous?.description);
  const remaining = small('');
  description.oninput = () => {
    remaining.textContent = 'UTF-8 '+new TextEncoder().encode(description.value).length+' / 512바이트';
  };
  description.oninput();
  const rules = rulesEditor(previous?.rules);
  const base = previous?.version || 0;
  editor(previous ? '템플릿 새 버전' : '템플릿 만들기',[
    div('row wrap',badge('v'+(base+1)),small('새 버전은 기존 저장소의 설정을 바꾸지 않습니다.')),
    field('템플릿 이름',name),div('',field('설명',description),remaining),rules.controls
  ],'템플릿 저장',() => {
    const text = description.value.trim();
    if (!text || new TextEncoder().encode(text).length > 512) throw new Error('설명을 1~512바이트로 입력하세요.');
    return api('/templates',{name:name.value,base,description:text,rules:rules.value()});
  });
}

function retireTemplate(template) {
  editor('템플릿 버전 사용 중지',[who(templateName(template)),
    small('이 버전으로 새 저장소를 만들 수 없게 됩니다. 이미 만든 저장소와 다른 버전은 유지됩니다.')],
    '사용 중지',() => api('/templates/'+encodeURIComponent(template.name)+'/'+template.version,undefined,'DELETE'));
}

function createFromTemplate(template) {
  const name = el('input',{required:true,maxlength:64,autofocus:true,placeholder:'release-files'});
  editor('템플릿으로 저장소 만들기',[who(templateName(template)),small(template.description),rulesSummary(template.rules),
    field('저장소 이름',name),
    small('게시 규칙을 복사한 빈 저장소를 만듭니다. 권한, 비밀값, 롤백 승인 정책은 따로 설정하세요.')],
    '저장소 생성',() => api('/templates/create',{name:name.value,template:template.name,version:template.version}),
    repo => {
      dialog.close();
      location.hash = settingsUrl(repo.name);
      notice(repo.name+' 저장소를 만들었습니다.');
    });
}

async function templatesView() {
  const templates = await api('/templates');
  const groups = new Map();
  for (const t of templates) {
    if (!groups.has(t.name)) groups.set(t.name,[]);
    groups.get(t.name).push(t);
  }
  function card(template,latest) {
    return div('card distribution',
      div('row wrap spread',div('row wrap',who(template.name),badge('v'+template.version),
        template.retired && badge('사용 중지됨','delete')),small('생성한 저장소 '+template.uses+'개')),
      div('',template.description),rulesSummary(template.rules),
      (latest || !template.retired) && div('row wrap',
        !template.retired && btn('저장소 만들기',() => createFromTemplate(template),'primary'),
        latest && btn('새 버전',() => defineTemplate(template)),
        !template.retired && btn('사용 중지',() => retireTemplate(template),'danger')));
  }
  const items = Array.from(groups.values(),versions => {
    const [latest,...older] = versions.sort((a,b) => b.version-a.version);
    return div('stack',card(latest,true),older.length > 0 && el('details',{},
      el('summary',{},latest.name+' 이전 버전 '+older.length+'개'),div('stack',older.map(t => card(t,false)))));
  });
  return [title('저장소 템플릿',btn('템플릿 만들기',() => defineTemplate(),'primary','plus'),
    '새 저장소에 적용할 게시 규칙을 버전별로 관리합니다. 기존 저장소는 생성할 때 복사한 규칙을 유지합니다.'),
    items.length ? div('stack',items) : empty('box','아직 템플릿이 없습니다','파일 크기와 교체·삭제 제한, 필수 경로를 정해 보세요.')];
}

function settingsView(repo,settings,canManage,section) {
  const {revision,template,template_version,rules,archived} = settings;
  function update(nextRules,nextArchived) {
    if (!Number.isSafeInteger(nextRules.max_file_bytes)) {
      throw new Error('현재 파일 크기 한도가 브라우저의 정확한 정수 범위를 넘습니다. CLI에서 변경하세요.');
    }
    return api(endpoint(repo)+'/settings',{base:revision,archived:nextArchived,rules:nextRules},'PUT');
  }
  function edit() {
    const next = rulesEditor(rules);
    editor('게시 규칙 편집',[who(repo),next.controls,
      small('이 저장소만 변경합니다. 이미 게시된 파일에는 소급 적용하지 않습니다.')],
      '규칙 저장',() => update(next.value(),archived));
  }
  function changeState() {
    const action = archived ? '보관 해제' : '저장소 보관';
    editor(action,[who(repo),small(archived ?
      '보관을 해제하면 기존 권한과 게시 규칙에 따라 다시 변경할 수 있습니다.' :
      '읽기 전용으로 전환합니다. 기존 파일과 버전 이력은 유지되며 나중에 보관을 해제할 수 있습니다.')],
      action,() => update(rules,!archived));
  }
  section.replaceChildren(div('stack',div('card distribution',
    div('row wrap spread',el('h3',{},'게시 규칙'),badge('설정 리비전 '+revision,'subtle')),
    template ? div('row wrap',small('생성 템플릿'),who(template+' · v'+template_version)) : small('이 저장소에서 직접 관리합니다.'),
    rulesSummary(rules),small('게시, 병합, 롤백으로 새 버전을 만들 때 검사합니다. 기존 파일과 롤백 승인 정책은 유지됩니다.'),
    canManage && div('row',btn('규칙 편집',edit))),
    div('card distribution',div('row wrap spread',el('h3',{},'저장소 상태'),badge(archived ? '보관 중' : '활성')),
      small(archived ? '보관 중인 저장소는 읽기 전용입니다.' : '보관하면 저장소가 읽기 전용으로 전환됩니다.'),
      canManage && div('row',btn(archived ? '보관 해제' : '저장소 보관',changeState,archived ? '' : 'danger')))));
}
