// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const $ = selector => document.querySelector(selector);
const main = $('#content');
const dialog = $('dialog');
const paths = {
  person: 'M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21v-2a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v2z',
  box: 'M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5',
  server: 'M2 14l3-10h14l3 10v6H2z M2 14h20m-5 3h1m-5 0h1',
  plus: 'M12 5v14M5 12h14',
  close: 'M6 6l12 12M6 18L18 6',
  refresh: 'M20 10a8 8 0 1 0-2 7M20 4v6h-6',
  sun: 'M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
  monitor: 'M2 4h20v13H2z M8 21h8m-4-4v4',
  moon: 'M20 15a9 9 0 0 1-11-11A9 9 0 1 0 20 15Z',
  help: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 5 2l-2 2v1m0 3v.1',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6',
  download: 'M12 3v12m5-5-5 5-5-5M4 15v5h16v-5',
  upload: 'M12 15V3m5 5-5-5-5 5M4 15v5h16v-5',
  copy: 'M9 9h12v12H9zM6 15H3V3h12v3',
  rows: 'M4 5h1m4 0h11M4 12h1m4 0h11M4 19h1m4 0h11',
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  file: 'M5 2h9l5 5v15H5zM14 2v5h5M9 12h6m-6 4h6',
  compare: 'M4 8h16l-4-4m4 12H4l4 4',
  undo: 'M9 4 3 10l6 6M3 10h11a6 6 0 0 1 6 6v3',
  delete: 'M3 6h18m-12 0V3h6v3M5 6l1 15h12l1-15m-9 4v7m4-7v7',
};
function icon(name) {
  const node = document.createElementNS('http://www.w3.org/2000/svg','svg');
  const path = document.createElementNS(node.namespaceURI,'path');
  path.setAttribute('d',paths[name]);
  node.append(path);
  const attrs = { width:17, height:17, viewBox:'0 0 24 24', fill:'none', stroke:'currentColor',
    'stroke-width':1.7, 'stroke-linecap':'round', 'stroke-linejoin':'round', 'aria-hidden':true };
  for (const [key,value] of Object.entries(attrs)) node.setAttribute(key,value);
  return node;
}
function el(tag, attrs, ...content) {
  const node = document.createElement(tag);
  for (const [key,val] of Object.entries(attrs)) {
    if (typeof val === 'function') node.addEventListener(key,val);
    else if (val != null && val !== false) node.setAttribute(key,val);
  }
  node.append(...content.flat().filter(child => child != null && child !== false));
  return node;
}
const div = (cls,...c) => el('div',{class:cls},...c);
const small = text => el('small',{},text);
const mono = text => el('code',{},text);
const badge = (text,cls='') => el('span',{class:'badge '+cls},text);
const btn = (text,click,cls='',glyph) => el('button',{type:'button',class:cls,click},glyph && icon(glyph),text);
const tool = (text,glyph,click) => el('button',{type:'button',class:'icon',title:text,'aria-label':text,click},icon(glyph));
const link = (text,href,cls='text') => el('a',{class:cls,href},text);
const title = (text,action,hint) => div('heading title',div('',el('h1',{},text),hint && div('muted',hint)),action);
const empty = (glyph,name,hint,action) => div('panel empty',icon(glyph),el('h3',{},name),small(hint),action);
const route = (repo,rest='') => '#/'+repo+rest;
const endpoint = repo => '/repos/'+repo;
const query = params => '?'+new URLSearchParams(params);
const bytes = n => n.toLocaleString('en-US')+' B';
const when = seconds => new Date(seconds*1000).toLocaleString('ko-KR',{timeZoneName:'short'});
const table = (name,columns,body) => div('panel',el('table',{class:'table','aria-label':name},
  el('thead',{},el('tr',{},columns.map(([col,width,cls]) => el('th',{scope:'col',width,class:cls},col)))),body));
const td = (content,cls='') => el('td',{class:cls},content);
const field = (label,input) => el('label',{class:'field'},el('span',{class:'label'},label),input);

async function api(path,body,method='POST') {
  const options = body instanceof Blob
    ? {method:'PUT',headers:{'Content-Type':'application/octet-stream'},body}
    : body === null ? {method:'POST'}
    : body ? {method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}
    : method === 'DELETE' ? {method} : {};
  const res = await fetch('/api/v1'+path,{cache:'no-store',...options});
  const result = await res.json().catch(() => null);
  if (!res.ok || !result) {
    if (res.status === 401 && path !== '/auth/login' && path !== '/auth/me' && !path.startsWith('/passkeys/')) {
      if (dialog.open) dialog.close();
      login();
    }
    const msg = result?.code === 'approval_required' ? '계획을 저장하고 다른 사용자의 승인을 받으세요.' :
      res.status === 403 ? '이 작업에 필요한 권한이 없습니다.' :
      res.status === 410 ? '계획이 만료됐습니다. 다시 검토하세요.' :
      res.status === 409 ? '상태가 바뀌었습니다. 새로 고침 후 다시 확인하세요.' :
      res.status === 404 ? '요청한 항목을 찾지 못했습니다.' : '요청을 처리하지 못했습니다.';
    throw Object.assign(new Error(msg+' '+(result?.message || res.status)),{status:res.status});
  }
  return result;
}
const explain = err => err instanceof TypeError ? '서버 연결을 확인한 뒤 다시 시도하세요.' : err.message;
let toastTimer;
function notice(...content) {
  clearTimeout(toastTimer);
  $('#toast').replaceChildren(...content);
  toastTimer = setTimeout(() => $('#toast').replaceChildren(),8000);
}
function copy(label,value) {
  const button = tool(label,'copy',async () => {
    try {
      await navigator.clipboard.writeText(value);
      button.replaceChildren('✓');
      setTimeout(() => button.replaceChildren(icon('copy')),1800);
    } catch {
      const input = el('input',{readonly:true,value,'aria-label':label});
      button.after(input);
      input.focus();
      input.select();
      input.onblur = () => input.remove();
    }
  });
  return button;
}
function modal(name,...content) {
  const close = tool('닫기','close',() => dialog.close());
  dialog.replaceChildren(div('title',el('h2',{id:'dialog-title'},name),close),...content);
  if (!dialog.open) dialog.showModal();
}
// Native dialogs isolate background content. Keep Tab within the current dialog even at its edges.
dialog.onkeydown = event => {
  if (event.key !== 'Tab') return;
  const nodes = [...dialog.querySelectorAll('a[href],input:enabled,button:enabled,select:enabled,textarea:enabled')]
    .filter(n => n.getClientRects().length);
  if (!nodes.length) return event.preventDefault();
  const edge = event.shiftKey ? nodes[0] : nodes.at(-1);
  if (edge === document.activeElement) {
    event.preventDefault();
    (event.shiftKey ? nodes.at(-1) : nodes[0]).focus();
  }
};
dialog.addEventListener('close',() => {
  if (!dialog.open) dialog.replaceChildren();
});
dialog.oncancel = event => { if (dialog.hasAttribute('aria-busy')) event.preventDefault(); };
function busy(flag) {
  if (flag) {
    dialog.setAttribute('aria-busy','true');
    dialog.querySelectorAll(':enabled').forEach(n => {
      n.disabled = true;
      n.dataset.busy = 'true';
    });
  } else {
    dialog.removeAttribute('aria-busy');
    dialog.querySelectorAll('[data-busy]').forEach(n => {
      n.disabled = false;
      delete n.dataset.busy;
    });
  }
}
function actions(...buttons) {
  return div('dialog-actions',btn('취소',() => dialog.close()),...buttons);
}
function createRepo() {
  const name = el('input',{placeholder:'release-files',autocomplete:'off',required:true,
    'aria-describedby':'repo-hint repo-error',autofocus:true});
  const error = el('div',{id:'repo-error',role:'alert',class:'error'});
  const submit = el('button',{class:'primary'},'만들기');
  const form = el('form',{class:'stack'},field('저장소 이름',name),
    el('small',{id:'repo-hint'},'영문이나 숫자로 시작하고 영문, 숫자, 점, 밑줄, 하이픈을 포함해 64자까지 입력하세요.'),
    el('a',{class:'text',href:templatesUrl,click:() => dialog.close()},'템플릿에서 만들기'),error,actions(submit));
  modal('Files 저장소 만들기',form);
  name.oninput = () => { error.textContent = ''; name.removeAttribute('aria-invalid'); };
  form.onsubmit = async event => {
    event.preventDefault();
    busy(true);
    try {
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name.value)) throw new Error('이름 형식을 확인하세요. 예시 release-files');
      const repo = await api('/repos',{name:name.value});
      dialog.close();
      location.hash = route(repo.name);
      notice(repo.name+' 저장소를 만들었습니다.');
    } catch (err) {
      error.textContent = err.status === 409 ? '이미 있는 이름입니다. 다른 이름을 입력하세요.' : explain(err);
      name.setAttribute('aria-invalid','true');
    } finally {
      busy(false);
      if (dialog.open) name.focus();
    }
  };
}
function search(label,render) {
  const input = el('input',{type:'search',id:'filter','aria-label':label,placeholder:label});
  input.oninput = () => render(input.value.toLowerCase());
  return el('label',{class:'search'},icon('search'),input,el('kbd',{},'/'));
}
function noMatches() {
  return empty('search','검색 결과가 없습니다','다른 검색어를 입력하세요.',btn('검색 지우기',() => {
    const input = $('#filter');
    input.value = '';
    input.oninput();
    input.focus();
  }));
}
function home(repos,session,sources) {
  const add = session.admin && btn('저장소 만들기',createRepo,'primary','plus');
  const heading = title('전체 저장소',div('row',link('통합 검색',accountUrl('search'),'btn'),add));
  heading.querySelector('h1').append(' ',el('span',{class:'counter'},repos.length));
  if (!repos.length && !session.admin) {
    main.replaceChildren(heading,empty('box','접근 가능한 저장소가 없습니다','관리자에게 저장소 역할을 요청하세요.'));
    return;
  }
  if (!repos.length) {
    main.replaceChildren(title('전체 저장소'),empty('box','첫 저장소를 만들어 보세요',
      'Files 저장소에 파일을 함께 게시하고 이전 버전을 비교하거나 복원할 수 있습니다.',add));
    return;
  }
  const result = div('');
  const rows = btn('표',() => change('rows'),'','rows');
  const cards = btn('카드',() => change('cards'),'','grid');
  const filter = search('저장소 이름 검색',render);
  main.replaceChildren(heading,div('row spread toolbar',filter,div('row toggle',rows,cards)),result);
  change(localStorage.getItem('layout') || 'rows');
  function change(layout) {
    localStorage.setItem('layout',layout);
    rows.setAttribute('aria-pressed',layout !== 'cards');
    cards.setAttribute('aria-pressed',layout === 'cards');
    render($('#filter').value.toLowerCase());
  }
  function render(value) {
    const filtered = repos.filter(r => r.name.toLowerCase().includes(value));
    if (!filtered.length) return result.replaceChildren(noMatches());
    const grid = localStorage.getItem('layout') === 'cards';
    const body = grid ? div('cards') : el('tbody',{});
    for (const {name,head,group} of filtered) {
      const source = sources.get(name);
      const kind = group ? 'Group' : source ? sourceModes[source.mode] : session.admin ? 'Hosted' : '저장소';
      const url = route(name);
      const label = el('a',{class:'row',href:url,'data-entry':''},div('type',group ? 'Group' : source ? formats[source.config.format] : 'Files'),div('name',name));
      const version = mono('v'+head);
      const controls = div('row end',copy(name+' 콘솔 주소 복사',new URL(url,location).href),
        link('열기',url,'btn'));
      body.append(grid ? div('card',label,div('row spread',badge(kind,'subtle'),version),controls) :
        el('tr',{},td(label),td(kind,'medium'),td(version),td(controls)));
    }
    result.replaceChildren(grid ? body : table('전체 저장소',[
      ['저장소 이름'],['유형','20%','medium'],['버전','22%'],['','112']],body));
  }
}

const snapshotUrl = (repo,version) => route(repo,'/files/'+version);
const jobUrl = (repo,id) => route(repo,'/jobs/'+id);
const diffUrl = (repo,from,to) => route(repo,'/diff/'+from+'/'+to);
const downloadUrl = (repo,path,version) => '/api/v1'+endpoint(repo)+'/download'+query({path,version});
function download(repo,path,version) {
  const label = path+' v'+version+' 다운로드';
  return el('a',{class:'btn icon',href:downloadUrl(repo,path,version),download:path.split('/').at(-1),
    title:label,'aria-label':label},icon('download'));
}
function fileInfo(repo,file,version,access) {
  const {path,sha256,size} = file;
  const history = div('history');
  const more = btn('이전 변경 더 보기',load);
  const url = downloadUrl(repo,path,version);
  modal('파일 상세',div('stack',
    div('',mono(path),small('v'+version+' · '+bytes(size))),
    div('box',small('SHA-256'),div('row',div('flex',mono(sha256)),copy('SHA-256 복사',sha256))),
    div('row spread',small('v'+version+' 고정 주소'),
      div('row',copy('고정 다운로드 주소 복사',new URL(url,location).href),download(repo,path,version))),
    mayShare(access) && btn('공유 링크 만들기',() => shareFile(repo,version,file)),
    div('',el('h3',{},'파일 이력'),history),more));
  let before;
  async function load() {
    more.disabled = true;
    try {
      const params = before == null ? {path} : {path,before};
      const revisions = await api(endpoint(repo)+'/history'+query(params));
      for (const {version,entry} of revisions) {
        before = version;
        history.append(div('row spread',link('v'+version,snapshotUrl(repo,version)),entry ?
          div('row',small(bytes(entry.size)),mono(entry.sha256.slice(0,10)),download(repo,path,version)) :
          badge('삭제','delete')));
      }
      if (revisions.length < 50) more.remove();
    } catch (err) {
      more.textContent = explain(err)+' 재시도';
    } finally { more.disabled = false; }
  }
  load();
}

function saved(repo,version) {
  dialog.close();
  const href = route(repo);
  if (location.hash === href) navigate();
  else location.hash = href;
  notice('v'+version.version+' 게시 완료',link('작업 결과',jobUrl(repo,version.request_id),''));
}
function validPath(path) {
  const encoder = new TextEncoder();
  return encoder.encode(path).length <= 4096 &&
    !/[\p{Cc}\\]/u.test(path) &&
    path.split('/').every(seg => seg && seg !== '.' && seg !== '..' && encoder.encode(seg).length <= 255);
}
function publish(repo,snapshot,rules,deletions = []) {
  const staged = [];
  const pending = div('');
  const existing = new Set(snapshot.files.map(f => f.path));
  const removed = new Set(deletions);
  const input = el('input',{type:'file',hidden:true,multiple:true,'aria-label':'파일 선택'});
  const drop = div('drop',input,btn('파일 선택',() => input.click(),'','plus'),
    small('파일을 여기로 끌어 놓으세요. 파일당 최대 256 MiB'));
  const status = el('div',{role:'status',class:'muted'});
  const error = el('div',{role:'alert',class:'error'});
  const submit = btn('새 버전 게시',save,'primary','upload');
  const base = snapshot.version;
  const progress = el('progress',{'aria-label':'파일 전송 진행률',class:'flex'});
  const pause = btn('일시 정지',() => {
    paused = true;
    pause.disabled = true;
    status.textContent = '현재 단계가 끝나면 전송을 멈춥니다.';
  });
  pause.disabled = true;
  const meter = div('row',progress,pause);
  const hint = small('8 MiB 이상은 나눠 올립니다. 중단되면 같은 저장소에서 같은 파일을 다시 선택해 이어 올릴 수 있습니다.');
  hint.hidden = meter.hidden = true;
  let requestId;
  let paused = false;
  const invalidate = () => {
    requestId = null;
    error.textContent = status.textContent = '';
    meter.hidden = true;
    hint.hidden = !staged.some(item => item.file.size >= uploadChunkSize);
    submit.replaceChildren(icon('upload'),'새 버전 게시');
  };
  function add(files) {
    if (dialog.hasAttribute('aria-busy')) return;
    invalidate();
    for (const file of files) {
      const target = el('input',{'aria-label':file.name+' 대상 경로',value:file.name,required:true});
      const label = small('');
      const update = () => {
        invalidate();
        const replace = existing.has(target.value);
        label.textContent = replace ? '기존 파일 교체' : '새 파일';
      };
      update();
      target.oninput = update;
      const item = {file,target};
      const row = div('pending',div('row spread',small(file.name+' · '+bytes(file.size)),label),
        div('row',target,tool(file.name+' 제외','close',() => {
          staged.splice(staged.indexOf(item),1);
          row.remove();
          invalidate();
          submit.disabled = !staged.length && !deletions.length;
        })));
      pending.append(row);
      staged.push(item);
      if (file.size >= uploadChunkSize) hint.hidden = false;
    }
    submit.disabled = !staged.length && !deletions.length;
  }
  input.onchange = () => { add(input.files); input.value = ''; };
  drop.ondragover = event => { event.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = event => {
    event.preventDefault();
    drop.classList.remove('over');
    add(event.dataTransfer.files);
  };
  async function save() {
    const put = [];
    const seen = new Set(removed);
    paused = false;
    busy(true);
    error.textContent = '';
    try {
      if (staged.length + removed.size > 1000) throw new Error('한 번에 1,000개까지 변경할 수 있습니다.');
      for (const {file,target} of staged) {
        if (file.size > 256*1024**2) throw new Error(file.name+' 크기가 256 MiB를 초과합니다.');
        if (rules?.max_file_bytes && file.size > rules.max_file_bytes) {
          throw new Error(file.name+' 크기가 저장소 제한('+bytes(rules.max_file_bytes)+')을 초과합니다.');
        }
        if (!validPath(target.value)) {
          throw new Error('대상 경로를 확인하세요. 예시 releases/'+file.name);
        }
        if (seen.has(target.value)) throw new Error('대상 경로가 중복됩니다. '+target.value);
        seen.add(target.value);
      }
      for (const path of rules?.required_paths || []) {
        if (removed.has(path) || (!existing.has(path) && !seen.has(path))) {
          throw new Error('필수 파일이 빠졌습니다. '+path);
        }
      }
      requestId ??= crypto.randomUUID();
      for (const item of staged) {
        const count = (put.length+1)+' / '+staged.length;
        status.textContent = '파일 전송 '+count;
        item.blob ??= await stageFile(repo,item,(phase,offset,finishing=false) => {
          const size = item.file.size;
          progress.max = size;
          progress.value = offset;
          meter.hidden = false;
          pause.disabled = finishing;
          status.textContent = item.file.name+' ('+count+') · '+phase+' '+Math.floor(offset/size*100)+
            '% · '+bytes(offset)+' / '+bytes(size);
          if (paused) throw Object.assign(new Error('전송을 일시 정지했습니다.'),{paused:true});
        });
        meter.hidden = true;
        pause.disabled = true;
        put.push({path:item.target.value,...item.blob});
      }
      status.textContent = '변경 사항을 게시하는 중입니다.';
      const result = await api(endpoint(repo)+'/publish',{request_id:requestId,base,put,delete:deletions});
      saved(repo,result);
    } catch (err) {
      if (!meter.hidden) {
        pause.disabled = true;
        submit.replaceChildren(icon('upload'),err.paused ? '전송 계속' : '전송 재시도');
        status.textContent += err.paused ? ' · '+err.message : ' · 재시도하면 서버에 저장된 위치에서 이어 올립니다.';
      } else status.textContent = '';
      error.textContent = err.paused ? '' : explain(err);
    } finally { busy(false); }
  }
  submit.disabled = !deletions.length;
  modal(deletions.length ? '선택한 파일 삭제' : '파일 게시',div('stack',
    div('row wrap',badge('기준 v'+base),mono(repo)),
    rules && (rules.immutable || rules.max_file_bytes || rules.required_paths.length) ? rulesSummary(rules) : null,
    drop,
    deletions.length ? div('box',el('h3',{class:'danger'},'삭제 '+deletions.length+'개'),
      deletions.map(path => div('mono',path)),small('이전 버전에서는 계속 내려받을 수 있습니다.')) : null,
    pending,hint,status,meter,error,actions(submit)));
}

function filesView(repo,head,rawVersion,container,access,settings) {
  const rules = settings?.rules;
  const canDelete = rawVersion == null && access.maintain && !settings?.archived && !rules?.immutable;
  const pinned = rawVersion != null;
  const requested = pinned ? Number(rawVersion) : head;
  return api(endpoint(repo)+'/files'+query({version:requested})).then(snapshot => {
    const {files,version} = snapshot;
    const selected = new Set();
    const add = access.publish && btn('파일 게시',() => publish(repo,snapshot,rules),'primary','upload');
    const remove = btn('삭제',() => publish(repo,snapshot,rules,[...selected]),'danger','delete');
    const all = el('input',{type:'checkbox','aria-label':'검색된 파일 전체 선택'});
    const result = div('');
    const totals = div('row spread totals');
    const filter = search('경로 또는 해시 검색',render);
    const selection = div('row');
    const instructions = pinned ? div('row spread wrap callout',
      div('', '고정 v'+version+' · 읽기 전용'),
      div('row',link('현재 버전',route(repo),'btn'),
        access.release && version !== head && link('롤백 검토',diffUrl(repo,head,version),'btn'))) : null;
    if (!files.length) {
      const prompt = pinned ? link('현재 버전',route(repo),'btn') : add;
      container.replaceChildren(...[instructions,empty('file','파일이 없습니다',
        pinned || !access.publish ? '이 버전에 파일이 없습니다.' : '여러 파일을 하나의 버전으로 게시할 수 있습니다.',prompt)].filter(Boolean));
      return;
    }
    const fold = canDelete && !access.approval_required && foldDatesButton(repo,snapshot);
    const toolbar = div('row spread toolbar',filter,!pinned && div('row wrap',selection,fold,add));
    container.replaceChildren(...[instructions,toolbar,result,totals].filter(Boolean));
    function render(value) {
      const filtered = files.filter(file => file.path.toLowerCase().includes(value) || file.sha256.includes(value));
      const body = el('tbody',{});
      const columns = [['파일 경로'],['크기','22%','size'],['SHA-256',155,'wide'],['','97','actions']];
      if (canDelete) columns.unshift([all,36]);
      const update = () => {
        const count = filtered.filter(file => selected.has(file.path)).length;
        all.checked = count > 0 && count === filtered.length;
        all.indeterminate = count > 0 && count < filtered.length;
        remove.textContent = selected.size+'개 삭제';
        if (fold) fold.hidden = selected.size > 0;
        selection.replaceChildren(...(selected.size ? [remove] : []));
      };
      all.onchange = () => {
        const checked = all.checked;
        for (const {path} of filtered) checked ? selected.add(path) : selected.delete(path);
        render(value);
        all.focus();
      };
      for (const file of filtered) {
        const {path,sha256,size} = file;
        const checkbox = el('input',{type:'checkbox','aria-label':path+' 선택',checked:selected.has(path)});
        checkbox.onchange = () => {
          checkbox.checked ? selected.add(path) : selected.delete(path);
          update();
        };
        const dir = path.slice(0,path.lastIndexOf('/')+1);
        const details = btn(path.slice(dir.length),() => fileInfo(repo,file,version,access),'text path mono');
        if (dir) details.prepend(small(dir));
        details.setAttribute('aria-label',path);
        details.dataset.entry = '';
        const controls = div('row end',copy(path+' 고정 주소 복사',
          new URL(downloadUrl(repo,path,version),location).href),download(repo,path,version));
        body.append(el('tr',{},canDelete && td(checkbox),td(details),td(mono(bytes(size)),'size'),
          td(mono(sha256.slice(0,12)),'wide'),td(controls,'actions')));
      }
      update();
      result.replaceChildren(filtered.length ? table('파일',columns,body) : noMatches());
      totals.replaceChildren('파일 '+filtered.length+'개 · '+bytes(filtered.reduce((sum,f) => sum+f.size,0)),mono('v'+version));
    }
    render('');
  });
}

function versionsView(repo,head,container,access) {
  const body = el('tbody',{});
  const more = btn('이전 버전 더 보기',load);
  const grid = table('버전 이력',[['버전','20%'],['작업'],['게시 시각','30%','wide'],['','112']],body);
  const layout = div('stack',grid,more);
  let before;
  async function load() {
    more.disabled = true;
    try {
      const versions = await api(endpoint(repo)+'/versions'+(before == null ? '' : query({before})));
      for (const {version,request_id,created_at,rollback_from} of versions) {
        const label = link('v'+version,snapshotUrl(repo,version));
        label.dataset.entry = '';
        const action = rollback_from == null ? '게시' : 'v'+rollback_from+' 롤백';
        const controls = div('row end',
          link('비교',diffUrl(repo,Math.max(version-1,0),version),'btn'),
          access.release && version < head && link('복구',diffUrl(repo,head,version),'btn'));
        body.append(el('tr',{},td(div('row wrap',label,version === head && badge('현재'))),
          td(div('jobs',link(action,jobUrl(repo,request_id)),small(request_id))),
          td(when(created_at),'wide'),td(controls)));
        before = version;
      }
      if (!body.children.length) container.replaceChildren(empty('rows','게시 이력이 없습니다','파일을 게시하면 버전이 만들어집니다.',link('파일 보기',route(repo),'btn')));
      if (versions.length < 50) more.remove();
    } catch (err) {
      more.textContent = explain(err)+' 다시 시도';
    } finally { more.disabled = false; }
  }
  container.replaceChildren(layout);
  return load();
}
function changesPanel(changes) {
  if (!changes.length) return empty('compare','차이가 없습니다','두 버전에 같은 파일이 들어 있습니다.');
  return div('panel',changes.map(({path,before,after}) => {
    const state = before && after ? badge('수정','edit') : after ? badge('추가') : badge('삭제','delete');
    const info = file => file ? bytes(file.size)+' · '+file.sha256.slice(0,12) : '없음';
    return div('change',state,div('',mono(path),small(info(before)+' → '+info(after))));
  }));
}
const planUrl = (repo,id) => route(repo,'/plans/'+encodeURIComponent(id));
const planEndpoint = id => '/plans/'+encodeURIComponent(id);
const applyPlan = id => api(planEndpoint(id)+'/apply',null);

function planSummary({repo,base,target,changes}) {
  return el('p',{},mono(repo),'의 기준 v'+base+'에서 '+changes.length+'개 경로가 변경됩니다. v'+target+
    '의 내용을 새 버전으로 게시하며 기존 이력은 유지됩니다.');
}

async function rollback(repo,base,target,protectedRepo) {
  const request = {repo,base,target,request_id:crypto.randomUUID()};
  const review = div('stack',small('서버에서 변경 사항을 확인하고 있습니다.'));
  modal('저장소 전체 롤백',review);
  let preview;
  try {
    preview = await api('/previews',request);
  } catch (err) {
    review.replaceChildren(div('error',explain(err)),btn('비교 새로 고침',navigate));
    return;
  }
  if (!review.isConnected || !dialog.open) return;
  let plan;
  const error = el('div',{role:'alert',class:'error'});
  async function submit(apply) {
    busy(true);
    error.replaceChildren();
    try {
      // Reuse the saved plan after a transport error. Do not generate a new request ID.
      plan ??= await api('/plans',request);
      if (apply) {
        saved(repo,plan.result || await applyPlan(plan.plan_id));
      } else {
        dialog.close();
        location.hash = planUrl(repo,plan.plan_id);
        notice('롤백 계획을 저장했습니다.');
      }
    } catch (err) {
      error.append(explain(err));
      if (plan) error.append(link('저장된 계획 확인',planUrl(repo,plan.plan_id)));
      else if (err.status === 409) error.append(btn('비교 새로 고침',navigate));
    } finally { busy(false); }
  }
  review.replaceChildren(planSummary(preview),changesPanel(preview.changes),error,
    small(protectedRepo ? '저장 후 다른 승인자 한 명의 승인이 필요합니다.' : '계획만 저장하면 현재 버전은 바뀌지 않습니다.'),
    actions(btn('계획 저장',() => submit(false),protectedRepo ? 'primary' : ''),!protectedRepo && btn('롤백 게시',() => submit(true),'primary','undo')));
}

let expiryTimer;
async function plansView(repo,head,id,container,access,session) {
  const input = el('input',{placeholder:'저장한 계획 ID',required:true,value:id,autocomplete:'off'});
  const lookup = el('form',{class:'row controls'},div('flex',field('계획 ID',input)),el('button',{},'조회'));
  lookup.onsubmit = event => {
    event.preventDefault();
    const href = planUrl(repo,input.value.trim());
    if (location.hash === href) navigate();
    else location.hash = href;
  };
  const result = div('stack');
  input.oninput = () => { result.hidden = input.value.trim() !== id; };
  container.replaceChildren(div('stack',lookup,result));
  if (!id) {
    result.append(small(access.release ? '버전 이력에서 복구할 버전을 고르고 변경 사항을 검토한 뒤 계획을 저장하세요.' : '전달받은 계획 ID를 입력해 변경 사항을 검토하세요.'),
      div('row',link('버전 이력 보기',route(repo,'/versions'),'btn')));
    return;
  }
  if (!/^[a-f0-9]+$/.test(id)) {
    result.append(div('error','계획 ID의 형식을 확인하세요.'));
    return;
  }
  let plan,review;
  try {
    [plan,review] = await Promise.all([api(planEndpoint(id)),api(planEndpoint(id)+'/review')]);
  } catch (err) {
    result.append(div('error',explain(err)));
    return;
  }
  if (!container.isConnected) return;
  const {preview,expires_at,plan_id} = plan;
  if (preview.repo !== repo || plan_id !== id) {
    result.append(div('error','계획과 현재 저장소가 일치하지 않습니다.'));
    return;
  }
  const state = div('stack');
  const currentLink = new URL(planUrl(repo,id),location).href;
  result.append(div('card',
    div('row spread',el('h3',{},'롤백 계획'),copy('계획 주소 복사',currentLink)),
    div('',small('계획 ID'),mono(plan_id)),div('',small('요청 ID'),mono(preview.request_id)),
    small('적용 기한 · '+when(expires_at)),planSummary(preview),
    div('box',div('row wrap',small('요청자'),who(review.requester || '개발 모드')),
      small(review.required ? '승인자 · '+(review.approvers.join(', ') || '승인 대기 중') : '별도 승인 없이 적용 가능')),
    state),changesPanel(preview.changes));
  function render() {
    if (!state.isConnected) return;
    if (plan.result) {
      state.replaceChildren(div('row wrap',badge('적용 완료'),
        link('게시된 v'+plan.result.version,snapshotUrl(repo,plan.result.version)),
        link('작업 결과',jobUrl(repo,plan.result.request_id))));
      return;
    }
    const remaining = expires_at*1000-Date.now();
    if (remaining <= 0 || head !== preview.base) {
      state.replaceChildren(div('error',remaining <= 0 ? '계획이 만료됐습니다.' :
        '기준 버전이 바뀌었습니다. 현재 v'+head+'에서 다시 검토하세요.'),
        link('현재 버전과 비교',diffUrl(repo,head,preview.target)));
      return;
    }
    const error = el('div',{role:'alert',class:'error'});
    const apply = btn('계획 적용',async () => {
      apply.disabled = true;
      error.replaceChildren();
      clearTimeout(expiryTimer);
      try {
        plan.result = await applyPlan(plan_id);
        if (result.isConnected) navigate();
        notice('v'+plan.result.version+' 게시 완료',link('작업 결과',jobUrl(repo,plan.result.request_id),''));
      } catch (err) {
        error.append(explain(err),btn('계획 새로 고침',navigate));
        if (err.status !== 409 && err.status !== 410) apply.disabled = false;
      }
    },'primary','undo');
    const pending = review.required && !review.approved;
    const self = session.dev ? !review.requester : review.requester === session.name;
    const approve = btn('계획 승인',async () => {
      approve.disabled = true;
      try {
        await api(planEndpoint(id)+'/approve',{});
        if (result.isConnected) navigate();
        notice('롤백 계획을 승인했습니다.');
      } catch (err) {
        error.replaceChildren(explain(err),btn('계획 새로 고침',navigate));
        approve.disabled = false;
      }
    },'primary');
    const action = pending ? (access.approve && !self && approve) : self && access.release && apply;
    const status = pending ? '승인 대기' : review.required ? '승인 완료' : '적용 대기';
    state.replaceChildren(div('row spread wrap',badge(status,'edit'),action),error);
    if (self && pending) state.append(small('다른 승인자에게 계획 주소를 전달하세요.'));
    if (!pending && (!self || !access.release)) state.append(small('롤백 권한이 있는 요청자만 적용할 수 있습니다.'));
    expiryTimer = setTimeout(render,Math.min(remaining,2147483647));
  }
  render();
}

async function diffView(repo,head,from,to,container,access) {
  const number = n => el('input',{type:'number',min:0,max:head,required:true,value:n});
  const source = number(from);
  const target = number(to);
  const form = el('form',{class:'row controls wrap'},field('기준 버전',source),field('비교 버전',target),
    el('button',{},icon('compare'),'비교'));
  form.onsubmit = event => {
    event.preventDefault();
    location.hash = diffUrl(repo,source.valueAsNumber,target.valueAsNumber);
  };
  container.replaceChildren(form);
  const changes = await api(endpoint(repo)+'/diff'+query({from,to}));
  const action = access.release && from === head && to < head && changes.length ?
    btn('v'+to+' 롤백 검토',() => rollback(repo,head,to,access.approval_required),'','undo') : null;
  const review = div('stack',div('row spread wrap',el('h3',{},'v'+from+' → v'+to+' · 변경 '+changes.length+'개'),action),
    changesPanel(changes));
  form.oninput = () => { review.hidden = source.valueAsNumber !== from || target.valueAsNumber !== to; };
  form.oninput();
  container.append(review);
}
async function jobsView(repo,id,container) {
  const input = el('input',{value:id,placeholder:'작업 ID 입력',required:true,pattern:'[A-Za-z0-9_\\-]{1,80}'});
  const form = el('form',{class:'row'},div('flex',field('작업 ID',input)),el('button',{},'조회'));
  form.onsubmit = event => {
    event.preventDefault();
    location.hash = jobUrl(repo,input.value);
  };
  const result = div('stack');
  container.replaceChildren(div('stack',form,result));
  if (!id) {
    result.append(small('버전 이력에서 게시 작업을 선택하거나 작업 ID를 입력하세요.'));
    return;
  }
  try {
    const job = await api(endpoint(repo)+'/jobs/'+encodeURIComponent(id));
    result.append(div('card',div('row',badge('완료'),el('h3',{},job.rollback_from == null ?
      '파일 게시' : 'v'+job.rollback_from+' 롤백')),mono(job.request_id),small(when(job.created_at)),
      div('row',link('게시된 v'+job.version,snapshotUrl(repo,job.version),'btn'),
        copy('작업 주소 복사',location.href))));
  } catch (err) {
    result.append(div('error',explain(err)));
  }
}

function repository(repo,[page='files',a,b],rights,session,source,candidates,settings) {
  const archived = Boolean(settings?.archived);
  const access = archived ? {...rights,publish:false,release:false,approve:false} : rights;
  const {name,head} = repo;
  const section = div('');
  const tabs = div('tabs');
  const pinned = (page === 'files' || page === 'oci') && a != null;
  const version = pinned ? Number(a) : head;
  const pages = {files:'파일'};
  if (!source && ociComponent(name)) pages.oci = 'OCI';
  pages.versions = '버전 이력';
  pages.diff = '비교';
  if (!archived && access.maintain && !access.approval_required && head > 0) pages.merge = '포크 병합';
  if (rights.release || rights.approve) pages.plans = '계획';
  if (source) pages.sync = '동기화';
  else pages.jobs = '작업';
  if (access.maintain) pages.shares = '공유 링크';
  if (session.admin) pages.distribution = source ? '설치 안내' : '공개 배포';
  pages.access = '권한';
  if (settings) pages.settings = '설정';
  for (const [key,label] of Object.entries(pages)) {
    const href = key === 'files' ? (pinned ? snapshotUrl(name,version) : route(name)) :
      key === 'oci' ? ociRoute(name,pinned ? version : null) : route(name,'/'+key);
    tabs.append(el('a',{href,'aria-current':key === page ? 'page' : null},label));
  }
  const fork = session.admin && !access.approval_required && version > 0 &&
    btn('포크',() => forkRepo(repo,version,source?.mode === 'proxy'));
  const format = page === 'oci' ? 'OCI' : 'Files';
  const kind = source ? formats[source.config.format]+' · '+sourceModes[source.mode]+' · 읽기 전용' :
    session.admin ? format+' · Hosted' : format;
  main.replaceChildren(title(name,div('row wrap',archived && badge('보관 중 · 읽기 전용','subtle'),badge('현재 v'+head),fork),kind),tabs,section);
  if (page === 'oci' && pages.oci) return ociView(repo,a,section,access,session);
  if (page === 'merge' && pages.merge) return mergeView(repo,candidates,section);
  if (page === 'sync' && source) return syncView(name,section);
  if (page === 'files') return filesView(name,head,a,section,access,settings);
  if (page === 'versions') return versionsView(name,head,section,access);
  if (page === 'diff') return diffView(name,head,Number(a ?? Math.max(head-1,0)),Number(b ?? head),section,access);
  if (page === 'plans' && pages.plans) return plansView(name,head,decodeURIComponent(a || ''),section,access,session);
  if (page === 'shares' && pages.shares) return sharesView(name,section,access);
  if (page === 'distribution' && session.admin) return distributionView(name,head,access,section,source,archived);
  if (page === 'settings' && settings) return settingsView(name,settings,rights.manage,section);
  if (page === 'access') return accessView(name,rights,session,section,source);
  if (page === 'jobs') return jobsView(name,a || '',section);
  throw new Error('주소를 확인하세요.');
}

let generation = 0;
async function navigate() {
  if (dialog.hasAttribute('aria-busy')) {
    dialog.addEventListener('close',navigate,{once:true});
    return;
  }
  clearTimeout(expiryTimer);
  const current = ++generation;
  if (dialog.open) dialog.close();
  const [name,...parts] = location.hash.slice(2).split('/');
  main.setAttribute('aria-busy','true');
  main.replaceChildren(small('불러오는 중…'));
  document.title = (name || '저장소')+' · pkgpod';
  $('#location').textContent = name || '전체';
  try {
    const session = await api('/auth/me');
    session.passkeys = !session.dev && await passkeysAvailable;
    if (current !== generation) return;
    showSession(session);
    // The upstream settings endpoint is admin-only. Non-admin views rely on
    // the effective access flags for all operations.
    const [repos,sources] = await Promise.all([api('/repos'),
      session.admin && name !== '@' ? api('/sources') : []]);
    if (current !== generation) return;
    $('#count').textContent = repos.length;
    $('#home').setAttribute('aria-current',name ? 'false' : 'page');
    $('#shortcuts').replaceChildren(...repos.map(r => el('a',{
      href:route(r.name),'aria-current':r.name === name ? 'page' : null,title:r.name
    },icon(r.group ? 'box' : 'file'),div('flex',r.name))));
    const repo = repos.find(r => r.name === name);
    if (repo?.group && session.admin) {
      await groupView(repo,parts,repos);
    } else if (repo) {
      const source = sources.find(item => item.input.name === name)?.input;
      const [access,settings] = await Promise.all([api(endpoint(name)+'/access'),
        source || repo.group ? null : api(endpoint(name)+'/settings').catch(err => {
          // Only instance admins know which repositories are managed sources.
          if (!session.admin && err.status === 403) return null;
          throw err;
        })]);
      const upstream = new Set(sources.map(item => item.input.name));
      const candidates = parts[0] === 'merge' ? repos.filter(r => !upstream.has(r.name)) : [];
      if (current === generation) await repository(repo,parts,access,session,source,candidates,settings);
    } else if (name === '@') await accountView(parts[0],session,repos,current,parts[1]);
    else if (name) throw new Error('저장소를 찾지 못했습니다.');
    else home(repos,session,new Map(sources.map(s => [s.input.name,s.input])));
  } catch (err) {
    if (current !== generation) return;
    if (err.status === 401) return login();
    main.replaceChildren(empty('help','화면을 불러오지 못했습니다',explain(err),
      div('row',btn('다시 시도',navigate),link('전체 저장소','#/','btn'))));
  } finally {
    if (current === generation) main.removeAttribute('aria-busy');
  }
}
const media = matchMedia('(prefers-color-scheme: dark)');
function theme() {
  const value = localStorage.getItem('theme') || 'auto';
  document.documentElement.dataset.theme = value === 'auto' ? media.matches ? 'dark' : 'light' : value;
  const next = {auto:'light',light:'dark',dark:'auto'}[value];
  const label = {auto:'시스템',light:'밝게',dark:'어둡게'};
  const button = $('#theme');
  button.replaceChildren(icon(value === 'dark' ? 'moon' : value === 'auto' ? 'monitor' : 'sun'));
  button.title = '테마 '+label[value]+' → '+label[next];
  button.setAttribute('aria-label',button.title);
  button.onclick = () => { localStorage.setItem('theme',next); theme(); notice('테마 · '+label[next]); };
}
function help() {
  const shortcuts = [['/','목록 검색'],['↑ ↓','목록 이동'],['Enter','선택 항목 열기'],['Esc','대화상자 닫기 또는 검색 해제'],['?','단축키 보기']];
  modal('단축키',div('stack',shortcuts.map(([key,hint]) => div('row spread',hint,el('kbd',{},key)))));
}
document.addEventListener('keydown',event => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing || dialog.open) return;
  const filter = $('#filter');
  if (event.key === 'Escape' && filter && document.activeElement === filter) {
    filter.value = '';
    filter.dispatchEvent(new Event('input',{bubbles:true}));
    filter.blur();
    return;
  }
  const typing = event.target.matches('input,select,textarea,[contenteditable]');
  if (typing && event.target !== filter) return;
  if (event.key === '/' && filter && !typing) {
    event.preventDefault();
    filter.focus();
    filter.select();
  } else if (event.key === '?' && !typing) help();
  else if (['ArrowDown','ArrowUp'].includes(event.key)) {
    const entries = [...main.querySelectorAll('[data-entry]')];
    if (!entries.length) return;
    const index = entries.indexOf(document.activeElement);
    const direction = event.key === 'ArrowDown' ? 1 : -1;
    const next = index < 0 ? (direction > 0 ? 0 : entries.length-1) : index + direction;
    event.preventDefault();
    entries[Math.max(0,Math.min(next,entries.length-1))].focus();
  }
});
document.querySelectorAll('[data-icon]').forEach(n => n.replaceWith(icon(n.dataset.icon)));
$('.skip').onclick = event => { event.preventDefault(); main.focus(); };
$('#hostname').textContent = location.host;
$('#add').onclick = createRepo;
$('#refresh').onclick = navigate;
$('#help').onclick = help;
media.addEventListener('change',theme);
theme();
window.addEventListener('hashchange',navigate);
window.addEventListener('DOMContentLoaded',navigate);
