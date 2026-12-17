// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const uploadChunkSize = 8 * 1024 ** 2;

// Web Crypto's digest API needs a contiguous copy of the whole file. Stream
// SHA-256 (FIPS 180-4, section 6.2) in block-aligned slices to keep the
// browser's working set independent of file size. The server verifies it again.
const uploadDigest = (() => {
  const constants = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  const rotate = (x,n) => (x >>> n) | (x << (32-n));
  function compress(buffer,state,w) {
    const view = new DataView(buffer);
    for (let pos=0;pos+64<=view.byteLength;pos+=64) {
      for (let i=0;i<16;i++) w[i] = view.getUint32(pos+4*i);
      for (let i=16;i<64;i++) {
        const x = w[i-15], y = w[i-2];
        const s0 = rotate(x,7) ^ rotate(x,18) ^ (x >>> 3);
        const s1 = rotate(y,17) ^ rotate(y,19) ^ (y >>> 10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
      }
      let a=state[0], b=state[1], c=state[2], d=state[3];
      let e=state[4], f=state[5], g=state[6], h=state[7];
      for (let i=0;i<64;i++) {
        const s1 = rotate(e,6) ^ rotate(e,11) ^ rotate(e,25);
        const t1 = h+s1+((e & f) ^ (~e & g))+constants[i]+w[i];
        const s0 = rotate(a,2) ^ rotate(a,13) ^ rotate(a,22);
        const t2 = s0+((a & b) ^ (a & c) ^ (b & c));
        h=g; g=f; f=e; e=(d+t1)|0;
        d=c; c=b; b=a; a=(t1+t2)|0;
      }
      state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
      state[4]+=e; state[5]+=f; state[6]+=g; state[7]+=h;
    }
  }
  return async function(file,onProgress) {
    const state = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
      0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    const words = new Uint32Array(64);
    const remainder = file.size % 64;
    const padding = new Uint8Array(remainder < 56 ? 64 : 128);
    const slice = 2 * 1024 ** 2;
    for (let offset=0;offset<file.size;offset+=slice) {
      const end = Math.min(offset+slice,file.size);
      const buffer = await file.slice(offset,end).arrayBuffer();
      compress(buffer,state,words);
      if (end === file.size && remainder) padding.set(new Uint8Array(buffer,buffer.byteLength-remainder));
      onProgress(end);
    }
    padding[remainder] = 0x80;
    new DataView(padding.buffer).setBigUint64(padding.byteLength-8,BigInt(file.size)*8n);
    compress(padding.buffer,state,words);
    return Array.from(state,word => word.toString(16).padStart(8,'0')).join('');
  };
})();

async function stageFile(repo,item,report) {
  const {file} = item;
  if (file.size < uploadChunkSize) return api('/blobs'+query({repo}),file);
  const root = endpoint(repo)+'/uploads';
  if (!item.sha256) {
    const hashing = offset => report('SHA-256 계산',offset);
    hashing(0);
    item.sha256 = await uploadDigest(file,hashing);
  }
  report('이전 전송 확인',0);
  const {sha256} = item;
  // Ask for the committed offset again after every interruption, including
  // when a previous PUT may have succeeded without a response reaching us.
  const start = await api(root,{sha256,size:file.size});
  const path = root+'/'+encodeURIComponent(start.id);
  const phase = start.offset ? '이어 올리기' : '파일 전송';
  let offset = start.offset;
  if (start.sha256 !== sha256 || start.size !== file.size || !Number.isSafeInteger(offset) ||
      offset < 0 || offset > file.size) throw new Error('서버의 전송 상태와 선택한 파일이 일치하지 않습니다.');
  report(phase,offset);
  while (offset < file.size) {
    const end = Math.min(offset+uploadChunkSize,file.size);
    const result = await api(path+query({offset}),file.slice(offset,end));
    if (result.id !== start.id || result.offset !== end) throw new Error('서버의 전송 위치를 확인할 수 없습니다.');
    offset = end;
    report(phase,offset);
  }
  report('서버에서 파일 확인',offset,true);
  const blob = await api(path+'/finish',{});
  if (blob.size !== file.size || blob.sha256 !== sha256) throw new Error('전송한 파일의 크기나 SHA-256이 다릅니다.');
  return blob;
}

// The browser chooses a directory. The server alone interprets dates and
// assigns the version numbers. Confirmation reuses the exact preview body.
function foldDatesButton(repo,{files,version}) {
  const directories = new Set();
  for (const {path} of files) {
    let split = path.lastIndexOf('/');
    if (!/\d{8}/.test(path.slice(split+1))) continue;
    directories.add('');
    while (split > 0) {
      const directory = path.slice(0,split);
      if (directories.has(directory)) break;
      directories.add(directory);
      split = path.lastIndexOf('/',split-1);
    }
  }
  if (!directories.size) return null;
  const endpointUrl = endpoint(repo)+'/fold-dates';
  const folderName = path => path ? path+'/' : '저장소 전체';
  function choose(previous) {
    const directory = select('대상 폴더',[...directories].sort().map(path => [path,folderName(path)]));
    directory.required = false; // The root directory has the empty value.
    if (previous != null) directory.value = previous;
    const context = div('row wrap',who(repo),badge('기준 v'+version));
    editor('날짜별 파일 통합',[context,
      small('파일명에 있는 날짜(YYYYMMDD)를 빼고 같은 경로의 파일을 오래된 순으로 이력에 쌓습니다.'),
      div('box',mono('hello-20261001.img → hello.img'),mono('hello-20261101.img → hello.img')),
      field('대상 폴더',directory),
      small('검색 필터와 관계없이 하위 폴더까지 검사합니다. 대상 경로가 이미 있으면 건너뜁니다. 한 번에 1,000개까지 통합할 수 있습니다.')],
      '미리보기',async () => {
        const input = {base:version,request_id:crypto.randomUUID(),directory:directory.value};
        return {input,preview:await api(endpointUrl+'/preview',input)};
      },review);
  }
  function review({input,preview:{moves,skipped}}) {
    const change = btn('폴더 변경',() => choose(input.directory));
    const heading = div('row wrap spread',div('flex',who(folderName(input.directory)),small(repo+' · 기준 v'+version)),change);
    const omitted = skipped.length > 0 && div('box',
      el('h3',{},'건너뜀 '+skipped.length+'개 · 기존 경로 유지'),skipped.map(path => div('mono',path)));
    if (!moves.length) {
      modal('통합 미리보기',div('stack',heading,
        small('통합할 파일이 없습니다. 대상 경로가 이미 있으면 건너뜁니다.'),omitted,
        div('row end',btn('확인',() => dialog.close(),'primary'))));
    } else {
      const rows = moves.map(({source,target,version}) => div('change',badge('v'+version),
        div('jobs',small('원본 경로'),mono(source.path),small('대상 경로'),who(target))));
      const confirm = el('input',{type:'checkbox',required:true});
      editor('통합 미리보기',[heading,
        div('box','원본 파일 하나마다 새 저장소 버전이 생깁니다. 원본 경로는 이동한 버전부터 사라지며 이전 버전에서 내려받을 수 있습니다.'),
        el('h3',{},'새 버전 '+moves.length+'개'),div('panel',rows),omitted,
        check('원본 경로와 대상 경로, 새 버전을 확인했습니다.',confirm)],
        '통합 적용',() => api(endpointUrl,input),result => saved(repo,result));
    }
    dialog.scrollTop = 0;
    change.focus({preventScroll:true});
  }
  return btn('날짜별 파일 통합',() => choose());
}
