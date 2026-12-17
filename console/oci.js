// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const ociRoute = (repo,version) => route(repo,'/oci'+(version == null ? '' : '/'+version));
const ociComponent = value => /^[a-z0-9]+(?:(?:__?|[.]|-+)[a-z0-9]+)*$/.test(value);

// The registry protocol addresses the current head. Read a versioned snapshot
// through the console session instead, including its then-current tag links.
function ociInventory(repo,files) {
  const images = new Map();
  for (const file of files) {
    if (!file.path.startsWith('oci/')) continue;
    const match = /^oci\/(.+)\/@\/(manifests|tags|blobs)\/([^/]+)$/.exec(file.path);
    if (!match || !/^[a-f0-9]{64}$/.test(file.sha256)) continue;
    const [,name,kind,value] = match;
    if (repo.length+1+name.length > 255 || !name.split('/').every(ociComponent)) continue;
    if (kind === 'tags' ? !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(value) : value !== file.sha256) continue;
    if (!images.has(name)) images.set(name,{name,manifests:new Map(),blobs:0,blobSize:0});
    const image = images.get(name);
    if (kind === 'blobs') {
      image.blobs++;
      image.blobSize += file.size;
      continue;
    }
    const digest = 'sha256:'+file.sha256;
    if (!image.manifests.has(digest)) image.manifests.set(digest,{digest,tags:[]});
    const entry = image.manifests.get(digest);
    if (kind === 'tags') entry.tags.push(value);
    else entry.file = file;
  }
  return images;
}

function ociCommand(label,command) {
  return div('stack',div('row spread',el('h3',{},label),copy(label+' 복사',command)),
    el('pre',{class:'box instructions mono'},command));
}
function ociLogin(session) {
  if (session.dev) return small('개발 모드에서는 로그인 없이 사용할 수 있습니다.');
  return div('stack',ociCommand('레지스트리 로그인','docker login '+location.host),
    div('',small('사용자 이름과 이 저장소의 API 토큰을 입력하세요. 토큰은 비밀번호 입력 단계에서 사용합니다.'),
      link('내 토큰',accountUrl('tokens'))));
}
function ociPull(repo,image,entry,historical,session) {
  const base = location.host+'/'+repo+'/'+image.name;
  const fixed = base+'@'+entry.digest;
  const body = div('stack',ociLogin(session),
    ociCommand('컨테이너 이미지 · 다이제스트로 받기','docker pull '+fixed));
  if (historical) {
    body.append(small('과거 버전의 태그가 가리키던 대상은 바뀔 수 있어 다이제스트만 사용합니다.'));
  } else if (entry.tags.length) {
    const tag = select('태그',entry.tags.map(t => [t,t]));
    const output = div('');
    tag.onchange = () => output.replaceChildren(ociCommand('태그로 받기','docker pull '+base+':'+tag.value));
    tag.onchange();
    if (entry.tags.length > 1) body.append(field('태그',tag));
    body.append(output);
  }
  const http = location.protocol === 'http:' ? '--plain-http ' : '';
  body.append(ociCommand('OCI 아티팩트 · ORAS','oras pull '+http+fixed));
  modal('OCI 다운로드',body);
}

async function ociView({name,head},rawVersion,section,access,session) {
  const version = rawVersion == null ? head : Number(rawVersion);
  if (!Number.isSafeInteger(version) || version < 0 || version > head) throw new Error('저장소 버전을 확인하세요.');
  const historical = version !== head;
  const inventory = async n => ociInventory(name,(await api(endpoint(name)+'/files'+query({version:n}))).files);
  const [images,latest] = await Promise.all([inventory(version),historical && inventory(head)]);
  const number = el('input',{type:'number',min:0,max:head,value:version,required:true});
  const controls = el('form',{class:'row wrap controls'},field('저장소 버전',number),el('button',{},'조회'),
    rawVersion != null && link('현재 버전',ociRoute(name),'btn'));
  controls.onsubmit = event => {
    event.preventDefault();
    location.hash = ociRoute(name,number.valueAsNumber);
  };
  const items = [];
  let tags = 0;
  for (const image of images.values()) {
    for (const entry of image.manifests.values()) {
      items.push({image,entry});
      tags += entry.tags.length;
    }
  }
  items.sort((a,b) => a.image.name.localeCompare(b.image.name) || b.entry.tags.length-a.entry.tags.length);
  const result = div('stack');
  const body = div('stack',controls,
    historical && div('callout','v'+version+'의 태그와 다이제스트입니다. 현재 v'+head+'에도 남은 매니페스트만 레지스트리에서 받을 수 있습니다.'),
    div('row spread wrap',el('h3',{},'OCI · v'+version),small('매니페스트 '+items.length+'개 · 태그 '+tags+'개')),
    result);
  if (items.length) {
    result.before(search('이미지, 태그 또는 다이제스트 검색',render));
    render('');
  } else {
    result.append(empty('box','OCI 매니페스트가 없습니다',
      historical ? '다른 버전을 선택해 보세요.' : '이 저장소에 게시된 이미지와 아티팩트가 여기에 표시됩니다.'));
  }
  if (!historical && access.publish) {
    const sample = location.host+'/'+name+'/demo/app:latest';
    body.append(el('details',{open:!items.length,class:'card distribution'},el('summary',{},'Docker 이미지 게시 방법'),
      div('stack',ociLogin(session),small('예시의 local-app:latest를 로컬 이미지 이름으로 바꾸세요.'),
        ociCommand('이미지 게시','docker tag local-app:latest '+sample+'\ndocker push '+sample))));
  }
  section.replaceChildren(body);

  function render(query) {
    const matching = items.filter(({image,entry}) => !query || image.name.includes(query) ||
      entry.digest.includes(query) || entry.tags.some(tag => tag.toLowerCase().includes(query)));
    result.replaceChildren();
    if (!matching.length) return result.append(noMatches());
    const more = btn('매니페스트 더 보기',next);
    result.append(more);
    let offset = 0;
    function next() {
      const end = Math.min(offset+30,matching.length);
      for (;offset<end;offset++) {
        const {image,entry} = matching[offset];
        const {digest,tags,file} = entry;
        const present = !historical || latest.get(image.name)?.manifests.get(digest)?.file;
        const action = file && present ? btn('받기',() => ociPull(name,image,entry,historical,session),'primary','download') :
          badge(file ? '현재 버전에 없음' : '매니페스트 없음','delete');
        if (action.tagName === 'BUTTON') action.dataset.entry = '';
        more.before(div('card distribution',
          div('row spread wrap',who(image.name),action),
          div('row wrap',tags.length ? tags.map(tag => badge(tag)) : badge('태그 없음','subtle')),
          div('row',div('flex',mono(digest)),copy('다이제스트 복사',digest)),
          div('row wrap spread',small('이미지 경로 전체 · 블롭 '+image.blobs+'개 · '+bytes(image.blobSize)),
            file && btn('매니페스트 상세',() => fileInfo(name,file,version),'text'))));
      }
      if (offset === matching.length) more.remove();
    }
    next();
  }
}
