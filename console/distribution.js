// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

// Public distributions point to an immutable version, independently of the
// working repository. The server produces the final installation instructions.
const distributionRoute = repo => route(repo,'/distribution');
// Groups accept the hosted formats. Upstreams offer the common list plus APK mirrors.
const sharedFormats = {files:'Files',deb:'APT',rpm:'RPM'};
const registries = {
  '운영체제 패키지': {
    apk:['Alpine APK','Alpine v2 .apk 파일로 아키텍처별 APKINDEX를 만듭니다.'],
    arch:['Arch Linux','패키지 이름마다 .pkg.tar.zst, .pkg.tar.xz, .pkg.tar.gz 또는 .pkg.tar 한 개를 올리세요. 같은 파일명의 .sig도 함께 올릴 수 있습니다.'],
    ipk:['OpenWrt IPK','control.tar.gz가 들어 있는 .ipk 파일로 opkg용 Packages 목록을 만듭니다.']
  },
  '언어 패키지': {
    pypi:['PyPI','원본 파일명을 유지한 .whl 또는 .tar.gz로 simple/ 색인을 만듭니다.'],
    npm:['npm','npm pack으로 만든 .tgz를 올리세요. package/package.json에서 이름과 버전을 읽습니다.'],
    cargo:['Cargo','cargo package로 만든 .crate 파일에서 Cargo.toml을 읽어 sparse 색인을 만듭니다.'],
    maven:['Maven','Maven 2 경로를 유지하세요. 예시 com/example/app/1.0/app-1.0.jar 및 app-1.0.pom'],
    go:['Go 모듈','모듈 경로@버전/ 디렉터리와 go.mod가 포함된 Go 모듈 .zip을 올리세요.'],
    gems:['RubyGems','gem build로 만든 .gem 파일에서 metadata.gz를 읽습니다.'],
    nuget:['NuGet','루트에 .nuspec 파일이 있는 .nupkg로 NuGet v3 index.json을 만듭니다.'],
    composer:['Composer','composer.json에 name과 version을 지정한 .zip을 올리세요.'],
    pub:['Dart pub','루트에 이름과 버전이 적힌 pubspec.yaml이 있는 .tar.gz를 올리세요.'],
    cran:['CRAN','R CMD build로 만든 .tar.gz를 올리세요. 최신 버전은 src/contrib/에, 이전 버전은 Archive/에 배포합니다.'],
    conda:['Conda','info/index.json을 포함한 .conda 또는 .tar.bz2로 플랫폼별 repodata.json을 만듭니다.'],
    conan:['Conan 2','레시피 경로는 name/version/user/channel/rrev/입니다. 바이너리는 그 아래 packages/pid/prev/에 두고, 비어 있는 user와 channel은 _로 표시하세요.'],
    swift:['Swift','Package.swift를 포함한 소스 압축 파일을 scope/name/version.zip 경로에 올리세요.']
  },
  '인프라 패키지': {
    helm:['Helm','helm package로 만든 .tgz를 올리세요. 같은 이름의 .tgz.prov도 함께 올릴 수 있습니다.'],
    terraform:['Terraform','모듈 경로는 modules/NS/NAME/SYSTEM/VERSION.tar.gz입니다. 공급자는 providers/NS/TYPE/VERSION/terraform-provider-TYPE_VERSION_OS_ARCH.zip 경로에 올리고 서명 키를 지정하세요.'],
    galaxy:['Ansible Galaxy','ansible-galaxy collection build로 만든 .tar.gz에서 MANIFEST.json을 읽습니다.']
  }
};
const registryInfo = Object.assign({},...Object.values(registries));
const formats = {...sharedFormats,...Object.fromEntries(Object.entries(registryInfo).map(([id,[label]]) => [id,label]))};
const publicBase = c => location.protocol+'//'+c.host+'/'+(c.prefix ? c.prefix+'/' : '');
const needsKey = format => format === 'deb' || format === 'rpm';

function formatPicker(includeRegistries) {
  const picker = select('배포 형식',Object.entries(sharedFormats));
  if (includeRegistries) {
    for (const [label,items] of Object.entries(registries)) {
      picker.append(el('optgroup',{label},Object.keys(items).map(id => option(id,formats[id]))));
    }
  }
  return picker;
}
const publicObject = (config,path) => publicBase(config)+path.split('/').map(encodeURIComponent).join('/');
const fingerprint = value => div('row',div('flex',small('전체 지문'),mono(value)),copy('지문 복사',value));

function createKey(onCreated) {
  const id = el('input',{required:true,placeholder:'archive',maxlength:64,autofocus:true});
  const uid = el('input',{required:true,placeholder:'Example Archive <apt@example.test>'});
  const progress = el('div',{role:'status',class:'muted'});
  editor('서명 키 만들기',[field('키 ID',id),field('OpenPGP 사용자 ID',uid),progress,
    small('서버에서 새 키를 생성합니다. 공개키를 제공할 주소는 저장소별로 선택하세요.')],
    '키 생성',async () => {
      progress.textContent = '서명 키를 생성하고 있습니다. 잠시 기다려 주세요.';
      try { return await api('/keys',{id:id.value.trim(),uid:uid.value.trim()}); }
      finally { progress.textContent = ''; }
    },onCreated);
}

async function keysView() {
  const [keys,releases] = await Promise.all([api('/keys'),api('/distributions')]);
  const cards = keys.map(key => {
    const usages = releases.filter(item => item.config.key === key.id);
    return div('card',div('row spread wrap',who(key.id),badge('저장소 '+usages.length+'개')),
      div('',key.uid),fingerprint(key.fingerprint),
      usages.length ? div('row wrap',usages.map(item => link(item.repo,distributionRoute(item.repo)))) :
        small('아직 공개 배포에 사용하지 않았습니다.'));
  });
  return [title('서명 키',btn('서명 키 만들기',() => createKey(),'primary','plus'),
    'APT, RPM, Terraform 공급자 배포에 같은 키를 연결할 수 있습니다.'),
    keys.length ? div('stack',cards) : empty('box','아직 서명 키가 없습니다','서명 키를 만든 뒤 저장소의 공개 배포에서 선택하세요.')];
}

function distributionsView(releases) {
  const cards = releases.map(({repo,config,created_at}) => div('row spread wrap account-row',
    div('flex',div('row wrap',link(repo,distributionRoute(repo)),badge(formats[config.format]),mono('v'+config.version)),
      mono(publicBase(config)),small(when(created_at))),
    link('설치 안내',distributionRoute(repo),'btn')));
  return [title('공개 배포',link('저장소 보기','#/','btn'),'아래 주소는 로그인이 필요 없습니다.'),
    cards.length ? div('panel',cards) : empty('box','공개 배포가 없습니다','저장소에서 배포할 버전과 공개 주소를 지정하세요.')];
}

function addressRow(label,url) {
  return div('row',div('flex',small(label),mono(url)),copy(label+' 복사',url));
}
function keyAddresses(config) {
  const host = location.protocol+'//'+config.host;
  return [
    config.host_key && ['호스트 공용',host+'/_key.asc'],
    config.repo_key && ['저장소별',publicBase(config)+'key.asc'],
    config.central_key && ['중앙 배포',host+'/keys/'+config.key+'/key.asc']
  ].filter(Boolean);
}
async function distributionGuide({distribution,key_url,commands},head,groupFiles,source=false) {
  const {repo,config,fingerprint:hash,created_at} = distribution;
  const behind = config.version !== head;
  const body = div('stack',div('row spread wrap',div('row wrap',
    badge('공개','edit'),el('h3',{},formats[config.format]+' · v'+config.version)),small(when(created_at))),
    addressRow('공개 주소',publicBase(config)),
    div('row wrap',link('원본 v'+config.version,snapshotUrl(repo,config.version)),
      small(source ? '동기화로 새 버전이 생성되면 공개 배포가 자동으로 바뀝니다.' : groupFiles ? '고정된 멤버 버전으로 합성한 읽기 전용 배포입니다.' : behind ? '작업 저장소는 v'+head+'입니다. 현재 공개 버전은 유지됩니다.' : '새 파일을 게시해도 이 배포는 자동으로 바뀌지 않습니다.')));
  if (config.format === 'files') {
    const snapshot = groupFiles ? {files:groupFiles} : await api(endpoint(repo)+'/files'+query({version:config.version}));
    const links = div('panel');
    for (const entry of snapshot.files) {
      const url = publicObject(config,entry.path);
      links.append(div('row account-row',div('flex',el('a',{class:'text mono',href:url,download:entry.path.split('/').at(-1)},entry.path),
        small(bytes(entry.size))),copy(entry.path+' 공개 주소 복사',url)));
    }
    body.append(el('h3',{},'공개 파일 '+snapshot.files.length+'개'),links);
  } else if (config.key) {
    const addresses = keyAddresses(config);
    body.append(div('box stack',el('h3',{},(source ? '업스트림 공개키 · ' : '서명 키 · ')+config.key),fingerprint(hash),
      addresses.map(([label,url]) => addressRow(label,url)),
      config.format === 'terraform' ? small('공급자 메타데이터에 체크섬 서명 검증용 공개키가 포함됩니다.') :
        key_url ? small('설치 안내에 사용한 주소 · '+key_url) : small('공개키 주소를 켜지 않았습니다. 별도로 키를 등록하세요.')));
  }
  if (config.format === 'apk') body.append(div('box',apkWarning));
  if (commands.length) {
    const snippet = commands.join('\n');
    body.append(div('row spread',el('h3',{},'설치 안내'),copy('명령 복사',snippet)),
      el('pre',{class:'box mono instructions'},snippet));
  }
  return body;
}

// All publication flows share host, path, format and public key addresses.
// Groups and upstreams supply their own controls and confirmation steps.
function distributionForm(repo,head,config,keys,custom) {
  const upstream = custom?.upstream;
  const group = custom && !upstream;
  const version = el('input',{type:'number',min:1,max:head,value:head,required:true});
  const format = formatPicker(!upstream);
  if (upstream) format.append(option('apk',formats.apk+' · 미러 전용'));
  format.value = config?.format || 'files';
  const host = el('input',{required:true,value:config?.host || location.host,placeholder:'repo.example.test'});
  const prefix = el('input',{value:config?.prefix ?? repo,placeholder:'비워 두면 호스트 루트 사용'});
  const suite = el('input',{value:config?.suite || 'stable'});
  const components = el('input',{value:config?.components.join(', ') || 'main'});
  const arch = el('input',{value:config?.architectures.join(', ') || 'amd64'});
  const key = upstream?.label || select('서명 키',[['','키 선택'],...keys.map(k => [k.id,k.id+' · '+k.uid])]);
  if (config?.key) key.value = config.key;
  const addKey = btn('서명 키 만들기',() => createKey(created => {
    keys.push(created);
    key.append(option(created.id,created.id+' · '+created.uid));
    key.value = created.id;
    custom?.invalidate?.();
    dialog.close();
    render();
    key.focus();
  }),'','plus');
  const toggle = checked => el('input',{type:'checkbox',checked});
  const hostKey = toggle(config?.host_key);
  const repoKey = toggle(config?.key ? config.repo_key : true);
  const centralKey = toggle(config?.central_key);
  const deb = div('stack',div('dist-fields',field('배포판',suite),field('구성 요소',components),field('아키텍처',arch)),
    small('여러 구성 요소나 아키텍처는 쉼표 또는 공백으로 나누세요.'));
  const details = div('stack');
  const addresses = div('stack',el('h3',{},'공개키 배포'),
    div('row wrap',check('호스트 공용',hostKey),check('저장소별',repoKey),check('중앙 배포',centralKey)),details);
  const signing = div('stack',upstream?.fields || div('row wrap',div('flex',field('서명 키',key)),addKey),addresses);
  const hint = small('');
  const limit = small(group ?
    '멤버의 입력 파일은 총 10,000개까지, 합성한 원본은 합계 128 MiB까지 지원합니다. 원본과 색인이 모두 공개됩니다.' :
    '원본은 최대 10,000개, 합계 128 MiB까지 올릴 수 있습니다. 원본과 색인이 모두 공개됩니다.');
  const matching = group && div('box',el('h3',{},'입력 경로 기준 합성'),
    small('멤버의 전체 입력 경로가 같으면 내용을 비교합니다. 내용이 다르면 해당 경로의 우선 출처를 선택하세요.'),
    small('경로가 다르면 모두 포함합니다. 같은 패키지와 버전이 중복되면 색인을 만들지 못할 수 있습니다.'));
  const url = div('mono');
  const error = alertBox();
  const submit = el('button',{class:'primary'},group ? '합성 미리보기' : '공개 범위 검토');
  const form = el('form',{class:'card distribution'},custom?.controls,
    el('h3',{},upstream ? '공개 배포 설정' : group ? '그룹 공개 배포 설정' : config ? '공개 버전 변경' : '고정 버전 공개'),
    div('dist-fields',field('배포 형식',format),!custom && field('원본 버전',version)),hint,matching,limit,
    div('dist-fields',field('호스트와 포트',host),field('경로',prefix)),
    small('호스트에는 이름과 포트만 입력하세요. 경로 양끝의 /는 생략합니다.'),url,
    deb,upstream?.apkFields,signing,error,div('row end',submit));
  const split = field => field.value.trim().split(/[,\s]+/).filter(Boolean);
  function input() {
    const apt = format.value === 'deb';
    const signed = needsKey(format.value) || (format.value === 'terraform' && Boolean(key.value));
    return {
      version:custom ? head : version.valueAsNumber,format:format.value,host:host.value.trim().toLowerCase(),prefix:prefix.value.trim(),
      suite:apt ? suite.value.trim() : '',components:apt ? split(components) : [],
      architectures:apt ? split(arch) : upstream && format.value === 'apk' ? split(upstream.apkArch) : [],
      key:signed ? key.value : '',host_key:signed && hostKey.checked,repo_key:signed && repoKey.checked,
      central_key:signed && centralKey.checked
    };
  }
  function render() {
    const data = input();
    const apt = data.format === 'deb';
    const optionalKey = data.format === 'terraform';
    const signed = needsKey(data.format);
    deb.hidden = !apt;
    signing.hidden = !signed && !optionalKey;
    key.disabled = signing.hidden;
    key.required = signed;
    if (!upstream) key.options[0].textContent = optionalKey ? '키 없음 · 모듈 전용' : '키 선택';
    addresses.hidden = optionalKey && !data.key;
    limit.hidden = Boolean(upstream) || !registryInfo[data.format];
    if (matching) matching.hidden = !registryInfo[data.format];
    for (const item of [suite,components,arch]) item.required = apt;
    if (upstream) {
      const apk = data.format === 'apk';
      upstream.armor.disabled = !signed;
      upstream.apkFields.hidden = upstream.apkArch.disabled = !apk;
      upstream.mode.querySelector('option[value=proxy]').disabled = apk;
      format.querySelector('option[value=apk]').disabled = upstream.mode.value !== 'mirror';
    }
    hint.textContent = upstream ? {
      files:'원본 주소의 manifest.json에서 파일 경로와 SHA-256, 크기를 읽습니다.',
      deb:'원본 APT 저장소에서 동기화할 배포판, 구성 요소, 아키텍처를 지정하세요.',
      rpm:'원본 RPM 저장소에서 서명된 메타데이터를 읽습니다.',
      apk:'pkgpod에서 만든 서명 없는 Alpine APK v2 색인만 미러링할 수 있습니다.'
    }[data.format] : registryInfo[data.format]?.[1] ?? {
      files:group ? '멤버별 파일 경로를 합칩니다. 같은 경로의 내용이 다르면 출처를 지정하세요.' : '선택한 버전의 모든 파일을 로그인 없이 내려받을 수 있습니다.',
      deb:'pool/구성요소/ 아래의 .deb 파일로 APT 색인을 만듭니다.',
      rpm:'Packages/ 아래의 .rpm 파일로 RPM 색인을 만듭니다.'
    }[data.format];
    error.textContent = '';
    url.textContent = publicBase(data);
    const chosen = keys.find(k => k.id === data.key);
    const links = keyAddresses(data);
    details.replaceChildren(...(chosen || upstream ? [
      ...(chosen ? [fingerprint(chosen.fingerprint)] : []),
      ...links.map(([label,value]) => div('',small(label),mono(value))),
      small(optionalKey ? '공급자 메타데이터에도 공개키가 포함됩니다.' :
        links.length ? '설치 안내는 첫 번째 주소를 사용합니다.' : '사용자가 공개키를 따로 등록해야 합니다.')] :
      [small('기존 키를 선택하거나 새 서명 키를 만드세요.')]));
  }
  custom?.bind(prefix,form);
  form.oninput = () => { custom?.invalidate?.(); render(); };
  form.onsubmit = async event => {
    event.preventDefault();
    const data = input();
    if (/[/?#@\s]/.test(data.host) || (data.prefix && !validPath(data.prefix))) {
      error.textContent = '호스트와 경로 형식을 확인하세요.';
      return;
    }
    submit.disabled = true;
    try {
      if (custom) return await custom.review(data);
      const snapshot = await api(endpoint(repo)+'/files'+query({version:data.version}));
      if (!form.isConnected) return;
      if (data.format === 'terraform' && !data.key && snapshot.files.some(file => file.path.startsWith('providers/'))) {
        key.focus();
        throw new Error('Terraform 공급자 파일이 있습니다. 체크섬에 서명할 키를 선택하세요.');
      }
      const size = snapshot.files.reduce((n,file) => n+file.size,0);
      if (registryInfo[data.format] && snapshot.files.length > 10000) {
        throw new Error('이 버전의 원본 파일이 10,000개를 초과합니다.');
      }
      if (registryInfo[data.format] && size > 128*1024*1024) {
        throw new Error('이 버전의 원본 파일이 128 MiB를 초과합니다. 현재 합계 '+bytes(size));
      }
      const agree = toggle(false);
      agree.required = true;
      const files = el('details',{},el('summary',{},'원본 파일 '+snapshot.files.length+'개 · '+
        bytes(size)),snapshot.files.map(file => div('mono',file.path)));
      const fields = [
        div('row wrap',who(repo),badge(formats[data.format]),mono('v'+data.version)),
        div('box',small('공개 주소'),mono(publicBase(data))),
        files,
        data.format === 'deb' && small('배포판 '+data.suite+' · '+data.components.join(', ')+' · '+data.architectures.join(', ')),
        data.key && div('',small('서명 키 · '+data.key),mono(keys.find(k => k.id === data.key).fingerprint)),
        ...keyAddresses(data).map(([label,address]) => div('',small(label),mono(address))),
        config && div('error','기존 v'+config.version+' 공개 배포가 교체됩니다.'),
        check('이 버전을 로그인 없이 공개하는 데 동의합니다.',agree)
      ];
      editor('공개 배포 확인',fields,'공개 배포 실행',() => api(endpoint(repo)+'/distribution',data));
    } catch (err) { error.textContent = explain(err); }
    finally { submit.disabled = false; }
  };
  render();
  return form;
}

async function distributionView(repo,head,access,container,source,archived) {
  const guide = await api(endpoint(repo)+'/install').catch(err => {
    if (err.status !== 404) throw err;
    return null;
  });
  if (source) {
    if (!guide) throw new Error('설치 안내를 찾을 수 없습니다.');
    container.replaceChildren(div('card distribution',await distributionGuide(guide,head,null,true)));
    return;
  }
  const stack = div('stack');
  if (guide) stack.append(div('card distribution',await distributionGuide(guide,head)));
  else stack.append(div('box',el('h3',{},'공개 배포 없음'),small('공개하려면 버전과 주소를 지정하고 배포를 확인하세요.')));
  if (archived) {
    stack.append(div('box','보관 중에는 공개 배포를 변경할 수 없습니다.'));
  } else if (access.approval_required) {
    stack.append(div('box','승인이 필요한 저장소에서는 공개 배포를 지원하지 않습니다.'));
  } else if (!head) {
    stack.append(empty('file','아직 게시된 버전이 없습니다','먼저 파일을 게시하세요.',link('파일 보기',route(repo),'btn')));
  } else {
    stack.append(distributionForm(repo,head,guide?.distribution.config,await api('/keys')));
  }
  stack.append(div('row wrap',link('서명 키 관리',accountUrl('keys'),'btn'),link('전체 공개 배포',accountUrl('distributions'),'btn')));
  container.replaceChildren(stack);
}
