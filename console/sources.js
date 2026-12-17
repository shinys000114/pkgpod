// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const sourcesUrl = accountUrl('sources');
const syncRoute = repo => route(repo,'/sync');
const apkWarning = '서명 없는 APK v2 색인입니다. 배포자의 서명을 확인할 수 없으므로 신뢰하는 원본만 사용하세요.';
const sourceModes = {mirror:'미러',proxy:'프록시'};
const sourceInterval = seconds => seconds ? seconds.toLocaleString('ko-KR')+'초마다' : '수동';
const sourceState = source => source.last_error ? badge('동기화 실패','delete') : badge('동기화 완료','edit');

async function sourcesView() {
  const sources = await api('/sources');
  const cards = sources.map(source => {
    const {input,version,checked_at} = source;
    return div('row wrap spread account-row',div('flex',
      div('row wrap',link(input.name,syncRoute(input.name)),badge(sourceModes[input.mode]),
        mono(formats[input.config.format]+' · v'+version),sourceState(source)),
      mono(input.url),small('최근 확인 '+when(checked_at)+' · '+sourceInterval(input.interval))),
      link('설치 안내',distributionRoute(input.name),'btn'));
  });
  return [title('미러와 프록시',link('업스트림 연결',sourcesUrl+'/new','btn primary'),
    '다른 서버의 파일을 검증한 후 읽기 전용 저장소로 공개합니다.'),
    cards.length ? div('panel',cards) : empty('server','연결한 업스트림이 없습니다',
      '미러는 모든 파일을 저장하고 프록시는 요청받은 파일을 저장합니다.')];
}

function sourceEditor(repos) {
  const name = el('input',{required:true,maxlength:64,placeholder:'upstream-stable'});
  const url = el('input',{type:'url',required:true,placeholder:'https://example.org/archive/'});
  const mode = select('동기화 방식',Object.entries(sourceModes));
  const interval = el('input',{type:'number',min:0,max:604800,required:true,value:0});
  const hint = small('');
  mode.onchange = () => {
    hint.textContent = mode.value === 'mirror' ? '동기화할 때 모든 파일을 내려받습니다.' :
      '목록을 먼저 동기화하고 요청받은 파일만 내려받습니다.';
  };
  mode.onchange();
  const controls = div('stack',field('새 저장소 이름',name),field('업스트림 주소',url),
    small('서버에서 --allow-upstream으로 허용한 HTTP 또는 HTTPS 기본 주소를 입력하세요. 끝에 /가 필요합니다.'),
    div('dist-fields',field('동기화 방식',mode),field('동기화 간격(초)',interval)),
    hint,small('수동은 0, 자동은 60~604,800초입니다.'));
  const label = el('input',{required:true,maxlength:64,placeholder:'upstream-archive'});
  const armor = el('textarea',{required:true,rows:6,spellcheck:'false',class:'mono',
    placeholder:'-----BEGIN PGP PUBLIC KEY BLOCK-----'});
  const fields = div('stack',field('공개키 ID',label),field('업스트림 공개키 (ASCII Armor)',armor),
    small('원본 메타데이터의 서명을 검증할 공개키를 붙여 넣으세요. 비밀키는 입력하지 마세요.'));
  const apkArch = el('input',{required:true,value:'x86_64',placeholder:'x86_64, aarch64'});
  const apkFields = div('stack',field('APK 아키텍처',apkArch),
    small('1~16개를 쉼표 또는 공백으로 나누세요. 예시 x86_64, aarch64'),
    small('전체 아키텍처의 패키지 용량 합계가 128 MiB 이하여야 합니다.'),div('box',apkWarning));
  function bind(prefix) {
    let custom = false;
    prefix.oninput = () => { custom = true; };
    name.oninput = () => { if (!custom) prefix.value = name.value; };
  }
  function review(config) {
    const base = new URL(url.value);
    if (!['http:','https:'].includes(base.protocol) || base.username || base.password ||
        /[?#]/.test(url.value) || !url.value.endsWith('/')) {
      throw new Error('업스트림 주소는 /로 끝나야 하며 계정 정보, 쿼리, 해시를 포함할 수 없습니다.');
    }
    if (repos.some(r => r.name === name.value)) throw new Error('이미 사용 중인 저장소 이름입니다.');
    const seconds = interval.valueAsNumber;
    if (seconds && seconds < 60) throw new Error('자동 동기화 간격은 최소 60초입니다.');
    if (config.format === 'apk') {
      const arches = config.architectures;
      if (mode.value !== 'mirror') throw new Error('APK는 미러만 지원합니다.');
      if (arches.length < 1 || arches.length > 16 || new Set(arches).size !== arches.length) {
        throw new Error('중복 없이 APK 아키텍처를 1~16개 입력하세요.');
      }
      if (arches.some(arch => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(arch))) {
        throw new Error('APK 아키텍처 이름을 확인하세요. 예시 x86_64, aarch64');
      }
    }
    const key = needsKey(config.format) ? armor.value.trim() : '';
    if (needsKey(config.format) && (!key.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----') ||
        !key.endsWith('-----END PGP PUBLIC KEY BLOCK-----') || key.includes('-----BEGIN PGP PRIVATE KEY BLOCK-----'))) {
      throw new Error('ASCII Armor 형식의 OpenPGP 공개키를 입력하세요.');
    }
    const input = {name:name.value,mode:mode.value,url:url.value,interval:seconds,key_armor:key,config};
    const agree = el('input',{type:'checkbox',required:true});
    const progress = el('div',{role:'status',class:'muted'});
    const summary = [
      div('row wrap',who(input.name),badge(formats[config.format]),badge(sourceModes[input.mode]),small(sourceInterval(seconds))),
      div('',small('업스트림 주소'),mono(input.url)),div('box',small('공개 주소'),mono(publicBase(config))),
      config.format === 'deb' && small(config.suite+' · '+config.components.join(', ')+' · '+config.architectures.join(', ')),
      config.format === 'apk' && div('box',who(config.architectures.join(', ')),div('',apkWarning)),
      config.key && mono('업스트림 공개키 · '+config.key),
      ...keyAddresses(config).map(([label,address]) => div('',small(label),mono(address))),
      check('처음 동기화한 내용과 이후 변경 사항을 로그인 없이 공개합니다.',agree),progress
    ];
    editor('업스트림 연결 확인',summary,'동기화 후 공개',async () => {
      progress.textContent = '업스트림에서 첫 버전을 동기화하고 있습니다.';
      try { return await api('/sources',input); }
      finally { progress.textContent = ''; }
    },source => {
      dialog.close();
      location.hash = syncRoute(source.input.name);
      notice('업스트림 연결 및 공개 완료');
    });
  }
  return [title('업스트림 연결',link('연결 목록',sourcesUrl,'btn'),'동기화할 때마다 공개 버전도 갱신됩니다.'),
    distributionForm('',0,null,[],{controls,bind,review,upstream:{label,armor,fields,mode,apkArch,apkFields}})];
}

async function syncView(name,container) {
  const path = '/sources/'+encodeURIComponent(name);
  const source = await api(path);
  const {input,version,files,bytes:size,checked_at,last_error} = source;
  const {config} = input;
  const error = alertBox();
  error.textContent = last_error;
  const state = sourceState(source);
  const sync = btn('지금 동기화',async () => {
    sync.disabled = true;
    sync.textContent = '동기화 중…';
    error.textContent = '';
    try {
      const result = await api(path+'/sync',{version});
      if (!container.isConnected) return;
      notice(result.version === version ? '변경 사항이 없습니다.' : 'v'+result.version+' 동기화 완료');
      navigate();
    } catch (err) {
      if (err.status === 502) {
        state.className = 'badge delete';
        state.textContent = '동기화 실패';
        error.textContent = explain(err)+' 기존 공개 버전은 유지됩니다.';
      } else error.textContent = explain(err);
    } finally {
      sync.disabled = false;
      sync.textContent = '지금 동기화';
    }
  },'primary');
  container.replaceChildren(div('stack',div('card',
    div('row wrap spread',div('row wrap',el('h3',{},'공개 v'+version),state),sync),
    small('최근 확인 '+when(checked_at)+' · '+sourceInterval(input.interval)),error,
    div('row wrap',badge(formats[config.format]),mono('파일 '+files+'개 · '+bytes(size))),
    input.mode === 'proxy' && small('파일 수와 크기는 전체 목록 기준입니다. 요청한 파일만 저장됩니다.'),
    config.format === 'deb' && small(config.suite+' · '+config.components.join(', ')+' · '+config.architectures.join(', ')),
    config.format === 'apk' && div('box',who(config.architectures.join(', ')),div('',apkWarning)),
    addressRow('업스트림 주소',input.url),addressRow('공개 주소',publicBase(config)),
    config.key && mono('업스트림 공개키 · '+config.key)),
    div('row wrap',link('연결 목록',sourcesUrl,'btn'))));
}

function forkRepo(repo,version,proxy) {
  const name = el('input',{required:true,maxlength:64,autofocus:true,placeholder:'local-builds'});
  const pin = el('input',{type:'number',min:1,max:repo.head,value:version,required:true});
  const progress = el('div',{role:'status',class:'muted'});
  editor('저장소 포크',[
    div('row wrap',who(repo.name),badge('현재 v'+repo.head)),field('원본 버전',pin),field('새 저장소 이름',name),
    small('선택한 버전의 파일로 편집 가능한 v1을 만듭니다. 원본을 추적하지 않으며 배포와 서명은 따로 설정합니다.'),
    proxy && small('저장하지 않은 파일도 업스트림에서 내려받으므로 시간이 걸릴 수 있습니다.'),progress
  ],'포크 만들기',async () => {
    progress.textContent = '선택한 버전의 파일을 복사하고 있습니다.';
    try { return await api(endpoint(repo.name)+'/fork',{name:name.value,version:pin.valueAsNumber}); }
    finally { progress.textContent = ''; }
  },result => {
    dialog.close();
    location.hash = route(result.name);
    notice(result.source+' v'+result.source_version+'에서 '+result.name+' v'+result.version+'을 만들었습니다.');
  });
}
