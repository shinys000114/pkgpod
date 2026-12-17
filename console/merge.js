// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

// A fork may advance during review. Pin the incoming version and the parent's
// expected head together, and reuse the reviewed request on an apply retry.
function mergeView({name,head},candidates,section) {
  const branches = candidates.filter(r => r.name !== name && r.head > 0 && !r.group);
  if (!branches.length) {
    section.replaceChildren(empty('compare','비교할 저장소가 없습니다','이 저장소에서 만든 포크에 대한 읽기 권한이 필요합니다.'));
    return;
  }
  const branch = select('포크 저장소',[['','저장소 선택'],...branches.map(r => [r.name,r.name+' · v'+r.head])]);
  const version = el('input',{type:'number',min:1,required:true,disabled:true});
  const error = alertBox();
  const button = el('button',{class:'primary'},'병합 미리보기');
  const form = el('form',{class:'card distribution'},
    div('row wrap spread',el('h3',{},'원본 저장소'),link(name+' · 현재 v'+head,snapshotUrl(name,head))),
    small('이 저장소에서 직접 만든 포크를 선택하세요. 처음 포크한 시점 또는 마지막으로 병합한 버전부터 양쪽의 변경 사항을 비교합니다. 승인이 필요한 저장소는 병합할 수 없습니다.'),
    div('dist-fields',field('포크 저장소',branch),field('포크 버전',version)),error,div('row end',button));
  const output = div('stack');
  let revision = 0;
  form.oninput = () => { revision++; error.replaceChildren(); output.replaceChildren(); };
  branch.onchange = () => {
    const selected = branches.find(r => r.name === branch.value);
    version.value = version.max = selected?.head ?? '';
    version.disabled = !selected;
  };
  form.onsubmit = async event => {
    event.preventDefault();
    const input = {branch:branch.value,version:version.valueAsNumber,base:head,
      request_id:crypto.randomUUID(),resolutions:[]};
    const seq = ++revision;
    button.disabled = true;
    error.replaceChildren();
    output.replaceChildren();
    try {
      const preview = await api(endpoint(name)+'/merge/preview',input);
      if (seq !== revision || !form.isConnected) return;
      output.replaceChildren(mergeComparison(name,input,preview));
      output.querySelector('h3').focus();
    } catch (err) {
      if (seq === revision) error.textContent = explain(err);
    } finally { button.disabled = false; }
  };
  section.replaceChildren(div('stack',form,output));
}

function mergeVersion(label,repo,version,file) {
  const link = file && repo && download(repo,file.path,version);
  if (link) link.setAttribute('aria-label',label+' '+repo+' '+file.path+' v'+version+' 다운로드');
  const size = file ? bytes(file.size) : '파일 없음';
  const box = div('box stack merge-version',div('row wrap spread',small(label+' · v'+version+' · '+size),link));
  if (file) box.append(mono(file.sha256));
  return box;
}

function mergeComparison(repo,input,preview) {
  const {entries,conflicts,ancestor} = preview;
  const choices = new Map();
  const state = el('h3',{role:'status',tabindex:'-1'});
  const confirm = btn('병합 검토',() => {
    const resolutions = Array.from(choices,([path,side]) => ({path,side}));
    confirmMerge(repo,{...input,resolutions});
  },'primary');
  const summary = div('row wrap spread',state,confirm);
  const context = div('row wrap',badge('공통 기준 · v'+ancestor,'subtle'),
    link('원본 '+repo+' · v'+input.base,snapshotUrl(repo,input.base),'btn'),
    link('포크 '+input.branch+' · v'+input.version,snapshotUrl(input.branch,input.version),'btn'));
  const changes = entry => entry.current?.sha256 !== entry.incoming?.sha256;
  function render() {
    const unresolved = conflicts - choices.size;
    const total = entries.filter(item => changes(item) &&
      (choices.get(item.path) || item.side) === 'incoming').length;
    state.textContent = unresolved ? '미해결 충돌 '+unresolved+'건' :
      total ? '충돌 없음 · 원본 변경 '+total+'건' : entries.length ?
        '파일 변경 없이 병합 이력만 저장합니다.' : '새로 병합할 변경 사항이 없습니다.';
    confirm.disabled = Boolean(unresolved) || !entries.length;
  }
  const list = div('stack');
  const more = btn('경로 더 보기',next);
  const ordered = [...entries].sort((a,b) => Number(b.side === 'conflict')-Number(a.side === 'conflict'));
  let offset = 0;
  function next() {
    const end = Math.min(offset+24,ordered.length);
    for (;offset<end;offset++) {
      const item = ordered[offset];
      const conflict = item.side === 'conflict';
      const note = conflict ? badge('충돌','delete') :
        badge(item.side === 'incoming' ? '포크 반영' : '원본 유지','subtle');
      const row = div('card distribution',div('row wrap spread',who(item.path),note),
        div('dist-fields',mergeVersion('공통 기준',null,ancestor,item.ancestor),
          mergeVersion('원본',repo,input.base,item.current),
          mergeVersion('포크',input.branch,input.version,item.incoming)));
      if (conflict) {
        const pick = select('충돌 해결 '+item.path,[
          ['','저장할 내용 선택'],['current',item.current ? '원본 파일 유지' : '원본 삭제 유지'],
          ['incoming',item.incoming ? '포크 파일 반영' : '포크의 삭제 반영']]);
        pick.onchange = () => {
          if (pick.value) choices.set(item.path,pick.value);
          else choices.delete(item.path);
          note.textContent = pick.value ? '해결' : '충돌';
          note.className = pick.value ? 'badge edit' : 'badge delete';
          render();
        };
        row.append(field('충돌 해결 '+item.path,pick));
      }
      list.append(row);
    }
    if (offset === ordered.length) more.remove();
  }
  const view = div('stack',summary,context,list,more,
    entries.length > 1 && btn('변경 요약으로 이동',() => state.focus()));
  render();
  next();
  return view;
}

async function confirmMerge(repo,input) {
  const path = endpoint(repo)+'/merge';
  const content = div('stack',small('선택한 내용을 확인하는 중입니다.'));
  modal('병합 확인',content);
  try {
    const final = await api(path+'/preview',input);
    if (!content.isConnected) return;
    if (final.conflicts) throw new Error('해결되지 않은 충돌이 있습니다. 다시 비교하세요.');
    const changes = final.entries.filter(item => item.side === 'incoming' &&
      item.incoming?.sha256 !== item.current?.sha256)
      .map(item => ({path:item.path,before:item.current,after:item.incoming}));
    if (!final.entries.length) throw new Error('새로 병합할 변경 사항이 없습니다.');
    const error = alertBox();
    const apply = btn('병합 게시',async () => {
      busy(true);
      error.replaceChildren();
      try { saved(repo,await api(path,input)); }
      catch (err) {
        error.append(explain(err));
        if (err.status === 409) error.append(btn('원본 새로 고침',navigate));
      } finally { busy(false); }
    },'primary');
    content.replaceChildren(div('row wrap',who(input.branch+' · v'+input.version),'→',who(repo+' · v'+input.base)),
      small('포크와 기존 공개 배포는 유지됩니다.'),
      changes.length ? div('stack',small('원본에 변경 '+changes.length+'건을 새 버전으로 게시합니다.'),changesPanel(changes)) :
        div('box','원본 파일의 내용은 유지하고 포크의 이 버전까지 병합했다는 기록을 새 버전으로 저장합니다.'),
      error,actions(apply));
  } catch (err) {
    content.replaceChildren(div('error',explain(err)),actions(btn('원본 새로 고침',navigate)));
  }
}
