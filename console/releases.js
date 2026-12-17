// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const releasesUrl = accountUrl('releases');
const channelsUrl = releasesUrl+'/channels';
const channelHint = '채널은 번들을 가리키는 이름입니다. 채널을 변경해도 공개 배포와 다운로드 주소는 바뀌지 않습니다.';
const mayShare = access => access?.maintain && !access.approval_required;
const sharesApi = repo => endpoint(repo)+'/shares';

function shareFile(repo,version,file) {
  const minutes = el('input',{type:'number',required:true,min:1,max:10080,value:60});
  const agree = el('input',{type:'checkbox',required:true});
  editor('공유 링크 만들기',[
    div('row wrap',who(repo),badge('v'+version),small(bytes(file.size))),mono(file.path),
    field('유효 기간(분)',minutes),small('최소 1분, 최대 7일입니다. 이 버전의 파일 하나만 공유합니다.'),
    check('링크를 가진 사람이 로그인 없이 파일을 받을 수 있습니다.',agree)
  ],'링크 발급',() => api(sharesApi(repo),{version,path:file.path,ttl:minutes.valueAsNumber*60}),result => {
    // The server returns the public URL only on issuance. Keep it out of navigation history.
    const url = new URL(result.path,location.origin).href;
    const address = el('input',{value:url,readonly:true,'aria-label':'공유 주소'});
    address.onfocus = () => address.select();
    modal('공유 링크 발급 완료',div('stack',mono(file.path),small('만료 · '+when(result.share.expires_at)),
      div('row',address,copy('공유 주소 복사',url)),
      small('이 화면을 닫으면 주소를 다시 볼 수 없습니다. 공유 링크 목록에서 언제든지 폐기할 수 있습니다.'),
      div('row wrap end',link('공유 링크 목록',route(repo,'/shares'),'btn'),btn('완료',() => dialog.close(),'primary'))));
    address.focus();
  });
}

async function sharesView(repo,section,access) {
  const shares = await api(sharesApi(repo));
  function revoke(share) {
    editor('공유 링크 폐기',[div('row wrap',who(repo),badge('v'+share.version)),mono(share.file.path),
      small('링크 ID · '+share.id),small('이 주소로는 더 이상 파일을 받을 수 없습니다.')],
      '링크 폐기',() => api(sharesApi(repo)+'/'+share.id,undefined,'DELETE'));
  }
  const rows = shares.map(share => div('row wrap spread account-row',div('flex',
    div('row wrap',link('v'+share.version,snapshotUrl(repo,share.version)),who(share.file.path)),
    small(share.owner+' · 만료 '+when(share.expires_at)),small('링크 ID · '+share.id)),
    btn('폐기',() => revoke(share),'danger')));
  section.replaceChildren(div('stack',div('row spread wrap',el('h3',{},'공유 링크 '+rows.length+'개'),
    mayShare(access) && link('파일 선택',route(repo),'btn')),
    small(mayShare(access) ? '파일 이름을 눌러 상세 화면에서 공유 링크를 만드세요. 공유 주소는 발급할 때만 표시됩니다.' :
      '승인이 필요한 동안 공유 링크 사용과 신규 발급이 중지됩니다. 기존 링크는 폐기할 수 있습니다.'),
    rows.length ? div('panel',rows) : empty('file','공유 링크가 없습니다','만료되거나 폐기된 링크는 목록에서 제외됩니다.')));
}

function globalSearch(repos) {
  const term = el('input',{type:'search',id:'filter',required:true,placeholder:'파일 경로 또는 SHA-256 앞부분'});
  const repo = select('검색 저장소',[['','전체 저장소'],...repos.map(r => [r.name,r.name])]);
  repo.required = false;
  const version = el('input',{type:'number',min:1,placeholder:'현재 버전',disabled:true});
  const limit = el('input',{type:'number',min:1,max:500,value:100,required:true});
  const submit = el('button',{class:'primary'},icon('search'),'검색');
  const error = alertBox();
  const output = div('stack');
  const form = el('form',{class:'card distribution'},div('row',term,submit),
    div('dist-fields',field('검색 저장소',repo),field('검색 버전',version),field('최대 결과 수',limit)),error);
  term.setAttribute('aria-label','검색어');
  repo.onchange = () => {
    const selected = repos.find(r => r.name === repo.value);
    version.value = '';
    version.disabled = !selected?.head;
    version.max = selected?.head ?? 0;
    version.placeholder = selected ? '현재 v'+selected.head : '저장소를 먼저 선택하세요';
  };
  let request = 0;
  form.oninput = () => { request++; error.textContent = ''; output.replaceChildren(); };
  form.onsubmit = async event => {
    event.preventDefault();
    const seq = ++request;
    const params = {q:term.value.trim(),limit:limit.valueAsNumber};
    if (!params.q) { error.textContent = '검색어를 입력하세요.'; return; }
    if (repo.value) params.repo = repo.value;
    if (params.repo && version.value) params.version = version.valueAsNumber;
    output.replaceChildren(small('검색 중…'));
    error.textContent = '';
    submit.disabled = true;
    try {
      const hits = await api('/search'+query(params));
      if (seq !== request || !form.isConnected) return;
      const rows = hits.map(hit => {
        const {repo,version,file} = hit;
        const details = btn(file.path,() => fileInfo(repo,file,version),'text mono');
        details.dataset.entry = '';
        return div('row account-row',div('flex',
          div('row wrap',link(repo+' · v'+version,snapshotUrl(repo,version)),small(bytes(file.size))),
          details,mono(file.sha256)),download(repo,file.path,version));
      });
      const count = '검색 결과 '+hits.length+'건'+(hits.length === params.limit ? ' · 최대 표시 수 도달' : '');
      output.replaceChildren(el('h3',{role:'status'},count),hits.length ? div('panel',rows) :
        empty('search','일치하는 파일이 없습니다','검색어나 저장소, 버전을 변경해 보세요.'));
    } catch (err) {
      if (seq === request) { error.textContent = explain(err); output.replaceChildren(); }
    } finally { submit.disabled = false; }
  };
  return [title('통합 검색',null,'읽을 수 있는 저장소에서 경로나 SHA-256 앞부분을 검색합니다.'),div('stack',form,output)];
}

function bundleInfo(bundle) {
  return div('stack',div('row wrap',who(bundle.name),badge('저장소 '+bundle.pins.length+'개'),
    small(bundle.author+' · '+when(bundle.created_at))),memberLinks(bundle.pins),
    div('row',div('flex',small('번들 SHA-256'),mono(bundle.digest)),copy('번들 해시 복사',bundle.digest)));
}

function bundleForm(repos) {
  const available = repos.filter(r => r.head > 0);
  if (!available.length) return empty('box','고정할 버전이 없습니다','먼저 저장소에 파일을 게시하세요.',link('전체 저장소','#/','btn'));
  const name = el('input',{required:true,maxlength:64,placeholder:'release-1.0'});
  const members = pinControls(available);
  const error = alertBox();
  const form = el('form',{class:'card distribution'},field('번들 이름',name),
    el('h3',{},'저장소와 고정 버전'),
    small('저장소를 1~32개 선택하세요. 그룹과 업스트림을 포함할 수 있습니다. 승인이 필요한 저장소는 제외하세요.'),
    div('panel members',members.map(m => m.row)),error,div('row end',el('button',{class:'primary'},'번들 검토')));
  form.onsubmit = event => {
    event.preventDefault();
    const pins = selectedPins(members);
    if (!pins.length || pins.length > 32) { error.textContent = '저장소를 1~32개 선택하세요.'; return; }
    error.textContent = '';
    const data = {name:name.value,pins};
    const state = el('div',{role:'status',class:'muted'});
    editor('번들 만들기',[who(data.name),memberLinks(pins),
      small('만든 번들의 이름과 구성은 변경할 수 없습니다. 프록시 파일을 포함하면 원본을 내려받습니다.'),state],
      '번들 생성',async () => {
        state.textContent = '파일을 확인하고 번들 해시를 계산하고 있습니다.';
        try { return await api('/bundles',data); }
        finally { state.textContent = ''; }
      },created => {
        dialog.close();
        location.hash = releasesUrl;
        notice(created.name+' 번들을 만들었습니다.');
      });
  };
  return form;
}

function assignChannel(bundle,channels) {
  const target = select('변경할 채널',[['','새 채널'],...channels.map(c => [c.name,c.name])]);
  target.required = false;
  const name = el('input',{required:true,maxlength:64,placeholder:'stable'});
  const fieldName = field('새 채널 이름',name);
  const summary = div('box');
  function update() {
    const current = channels.find(c => c.name === target.value);
    fieldName.hidden = Boolean(current);
    name.disabled = Boolean(current);
    summary.replaceChildren(current ?
      '세대 '+current.generation+' → '+(current.generation+1)+' · '+current.bundle.name+' → '+bundle.name :
      '첫 세대 · '+bundle.name);
  }
  target.onchange = update;
  update();
  editor('채널 지정',[field('변경할 채널',target),fieldName,summary,memberLinks(bundle.pins),small(channelHint)],
    '채널 저장',() => {
      const current = channels.find(c => c.name === target.value);
      const next = current?.name || name.value;
      if (!current && channels.some(c => c.name === next)) throw new Error('기존 채널을 목록에서 선택하세요.');
      return api('/channels/'+encodeURIComponent(next),{base:current?.generation ?? 0,bundle:bundle.name},'PUT');
    },result => {
      dialog.close();
      location.hash = channelsUrl;
      notice(result.name+' · 세대 '+result.generation+' 저장 완료. 공개 배포는 유지됩니다.');
    });
}

function channelCard(channel) {
  const {name,generation} = channel;
  const number = el('input',{type:'number',min:1,max:generation,value:generation,required:true,'aria-label':name+' 세대'});
  const error = alertBox();
  const info = div('stack');
  const button = el('button',{},'조회');
  const form = el('form',{class:'row wrap controls'},field('세대',number),button,
    link('번들에서 변경',releasesUrl,'btn'));
  function show(value) {
    info.replaceChildren(div('row wrap',badge(value.generation === generation ? '현재 세대 '+generation : '과거 세대 '+value.generation,'edit'),
      small(value.author+' · '+when(value.created_at))),bundleInfo(value.bundle));
  }
  form.onsubmit = async event => {
    event.preventDefault();
    button.disabled = true;
    error.textContent = '';
    try { show(await api('/channels/'+encodeURIComponent(name)+query({generation:number.valueAsNumber}))); }
    catch (err) { error.textContent = explain(err); }
    finally { button.disabled = false; }
  };
  show(channel);
  return div('card distribution',el('h3',{},name),form,error,info);
}

async function releasesView(repos,action) {
  const tabs = div('tabs',el('a',{href:releasesUrl,'aria-current':!action ? 'page' : null},'번들'),
    el('a',{href:channelsUrl,'aria-current':action === 'channels' ? 'page' : null},'채널'));
  const heading = title('릴리스',action !== 'new' && link('번들 만들기',releasesUrl+'/new','btn primary'),channelHint);
  if (action === 'new') return [heading,tabs,bundleForm(repos)];
  const channels = await api('/channels');
  if (action === 'channels') return [heading,tabs,channels.length ? div('stack',channels.map(channelCard)) :
    empty('box','아직 채널이 없습니다','번들에서 채널을 지정하세요.',link('번들 보기',releasesUrl,'btn'))];
  const bundles = await api('/bundles');
  const cards = bundles.map(bundle => div('card distribution',bundleInfo(bundle),
    div('row wrap spread',div('row wrap',channels.filter(c => c.bundle.name === bundle.name).map(c => badge(c.name))),
      btn('채널 지정',() => assignChannel(bundle,channels)))));
  return [heading,tabs,bundles.length ? div('stack',cards) :
    empty('box','아직 번들이 없습니다','여러 저장소의 고정 버전을 하나의 번들로 보관하세요.')];
}
