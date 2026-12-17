// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

// Resolve this once per page. A disabled or unavailable WebAuthn service
// must not prevent the password form from working.
const passkeysAvailable = (async () => {
  const credential = window.PublicKeyCredential;
  if (!window.isSecureContext || !navigator.credentials?.create || !navigator.credentials.get ||
      !credential?.parseCreationOptionsFromJSON || !credential.parseRequestOptionsFromJSON ||
      !credential.prototype.toJSON) return false;
  try {
    const response = await fetch('/api/v1/passkeys/config',{cache:'no-store',signal:AbortSignal.timeout(4000)});
    return response.ok && (await response.json()).origin === location.origin;
  } catch { return false; }
})();

function passkeyError(error) {
  if (['NotAllowedError','AbortError'].includes(error.name) || error.status === 410) {
    return '인증이 취소되었거나 시간이 지났습니다. 다시 시도하세요.';
  }
  if (error.name === 'InvalidStateError') return '이 기기에 이미 등록한 패스키가 있습니다.';
  if (error.name === 'SecurityError') return '패스키를 등록한 서버 주소에서 다시 시도하세요.';
  if (error.name === 'NotSupportedError') return '이 기기에서는 이 패스키를 사용할 수 없습니다.';
  return explain(error);
}

async function signInWithPasskey(name,form) {
  const {id,options} = await api('/passkeys/login/start',{name});
  if (!form.isConnected) return;
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
  const credential = await navigator.credentials.get({publicKey,signal:AbortSignal.timeout(120000)});
  if (!form.isConnected) return;
  await api('/passkeys/login/finish',{id,credential:credential.toJSON()});
}

async function passkeysView(session) {
  const keys = await api('/passkeys');
  function change(key) {
    const label = el('input',{required:true,autofocus:true,maxlength:80,placeholder:'업무용 노트북'});
    const password = el('input',{type:'password',autocomplete:'current-password',required:true,autofocus:Boolean(key)});
    const progress = el('div',{role:'status',class:'muted'});
    const fields = [div('row wrap',who(session.name),mono(location.host)),
      key ? who(key.label) : field('패스키 이름',label),
      small(key ? '이 패스키로 로그인할 수 없게 됩니다. 기기에 저장된 항목은 기기에서 따로 삭제하세요.' :
        '이 기기를 알아볼 수 있는 이름을 80바이트 이내로 입력하세요. 비밀번호를 확인한 뒤 기기에서 등록을 완료합니다.'),
      field('현재 비밀번호',password),progress];
    editor(key ? '패스키 폐기' : '패스키 등록',fields,key ? '폐기' : '등록 계속',async () => {
      const text = label.value.trim();
      if (!key && (!text || new TextEncoder().encode(text).length > 80)) {
        throw new Error('패스키 이름을 1~80바이트로 입력하세요.');
      }
      const request = key ?
        api('/passkeys/'+encodeURIComponent(key.id)+'/remove',{password:password.value}) :
        api('/passkeys/register/start',{label:text,password:password.value});
      password.value = '';
      try {
        if (key) return await request;
        const {id,options} = await request;
        progress.textContent = '기기에서 패스키 등록을 확인하세요.';
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey);
        const credential = await navigator.credentials.create({publicKey,signal:AbortSignal.timeout(120000)});
        return await api('/passkeys/register/finish',{id,credential:credential.toJSON()});
      } catch (err) {
        throw new Error(err.status === 401 ? '현재 비밀번호와 로그인 상태를 확인하세요.' : passkeyError(err));
      } finally { progress.textContent = ''; }
    });
  }
  const rows = keys.map(key => div('row wrap spread account-row',
    div('flex',who(key.label),small('등록일 · '+when(key.created_at))),
    btn('폐기',() => change(key),'danger')));
  return [title('내 패스키',btn('패스키 등록',() => change(),'primary','plus'),
    '사용자 이름을 입력한 뒤 패스키로 로그인할 수 있습니다. 기존 비밀번호도 계속 사용할 수 있습니다.'),
    rows.length ? div('panel',rows) : empty('person','등록한 패스키가 없습니다','이 기기나 보안 키에 패스키를 등록하세요.')];
}
