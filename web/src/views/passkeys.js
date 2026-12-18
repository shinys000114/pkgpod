// SPDX-License-Identifier: AGPL-3.0-only
import { tr } from './language';
import { explain, api, div, mono, field, small, when, btn, title, empty } from './app';
import { el } from './fields';
import { who, editor } from './identity';

// Resolve this once per page. A disabled or unavailable WebAuthn service
// must not prevent the password form from working.
const passkeysAvailable = (async () => {
  const credential = window.PublicKeyCredential;
  if (
    !window.isSecureContext ||
    !navigator.credentials?.create ||
    !navigator.credentials.get ||
    !credential?.parseCreationOptionsFromJSON ||
    !credential.parseRequestOptionsFromJSON ||
    !credential.prototype.toJSON
  )
    return false;
  try {
    const response = await fetch('/api/v1/passkeys/config', {
      cache: 'no-store',
      signal: AbortSignal.timeout(4000),
    });
    return response.ok && (await response.json()).origin === location.origin;
  } catch {
    return false;
  }
})();

function passkeyError(error) {
  if (['NotAllowedError', 'AbortError'].includes(error.name) || error.status === 410) {
    return tr('Verification canceled or timed out. Try again.');
  }
  if (error.name === 'InvalidStateError') return tr('Passkey already registered on this device.');
  if (error.name === 'SecurityError')
    return tr('Retry at the server URL where you registered this passkey.');
  if (error.name === 'NotSupportedError') return tr('Passkey unavailable on this device.');
  return explain(error);
}

async function signInWithPasskey(name, form) {
  const { id, options } = await api('/passkeys/login/start', { name });
  if (!form.active) return;
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey);
  const credential = await navigator.credentials.get({ publicKey, signal: AbortSignal.timeout(120000) });
  if (!form.active) return;
  await api('/passkeys/login/finish', { id, credential: credential.toJSON() });
}

async function passkeysView(session) {
  const keys = await api('/passkeys');
  function change(key) {
    const label = el('input', {
      required: true,
      autofocus: true,
      maxlength: 80,
      placeholder: tr('Work laptop'),
    });
    const password = el('input', {
      type: 'password',
      autocomplete: 'current-password',
      required: true,
      autofocus: Boolean(key),
    });
    const progress = el('div', { role: 'status', class: 'muted' });
    const fields = [
      div('row wrap', who(session.name), mono(location.host)),
      key ? who(key.label) : field(tr('Passkey name'), label),
      small(
        key
          ? tr('This passkey will stop working for sign-in. Remove it separately from your device.')
          : tr(
              'Enter a recognizable name up to 80 bytes. Confirm your password and register on the device.',
            ),
      ),
      field(tr('Current password'), password),
      progress,
    ];
    editor(
      'passkeys-change',
      key ? tr('Revoke passkey') : tr('Register passkey'),
      fields,
      key ? tr('Revoke') : tr('Continue registration'),
      async () => {
        const text = label.value.trim();
        if (!key && (!text || new TextEncoder().encode(text).length > 80)) {
          throw new Error(tr('Enter 1–80 bytes for the name.'));
        }
        const request = key
          ? api('/passkeys/' + encodeURIComponent(key.id) + '/remove', { password: password.value })
          : api('/passkeys/register/start', { label: text, password: password.value });
        password.value = '';
        try {
          if (key) return await request;
          const { id, options } = await request;
          progress.text = tr('Confirm passkey registration on your device.');
          const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey);
          const credential = await navigator.credentials.create({
            publicKey,
            signal: AbortSignal.timeout(120000),
          });
          return await api('/passkeys/register/finish', { id, credential: credential.toJSON() });
        } catch (err) {
          throw new Error(
            err.status === 401 ? tr('Check the current password and session.') : passkeyError(err),
            { cause: err },
          );
        } finally {
          progress.text = '';
        }
      },
    );
  }
  const rows = keys.map((key) =>
    div(
      'row wrap spread account-row',
      div('flex', who(key.label), small(tr('Registered · ') + when(key.created_at))),
      btn(tr('Revoke'), () => change(key), 'danger'),
    ),
  );
  return [
    title(
      tr('My passkeys'),
      btn(tr('Register passkey'), () => change(), 'primary', 'plus'),
      tr('Enter a username to sign in with a passkey. Your password still works.'),
    ),
    rows.length
      ? div('panel', rows)
      : empty(
          'person',
          tr('No registered passkeys'),
          tr('Register a passkey on this device or a security key.'),
        ),
  ];
}

export { passkeysAvailable, passkeyError, signInWithPasskey, passkeysView };
