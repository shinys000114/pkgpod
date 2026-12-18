// SPDX-License-Identifier: AGPL-3.0-only
import { div, btn, checkResult } from '../src/views/app';
import { screenView } from '../src/views/fields';
import { moveAddress } from '../src/views/distribution';
import { showDelivery } from '../src/views/operations';
import { appSelection, importAppData } from '../src/views/github';
import { passkeysView } from '../src/views/passkeys';
import { accessView } from '../src/views/identity';
import { uploadDigest } from '../src/views/upload';
window.checkDigest = uploadDigest;
window.mountFixtures = async (inventory) => {
  const fixture = div('stack');
  const connection = { inventory, targets: [], enabled: true, revision: 1 };
  screenView.set(
    btn('이전', () => moveAddress('local', { host: 'archive.test', prefix: 'old' })),
    btn('성공', () => showDelivery('delivered')),
    btn('실패', () => showDelivery('failed')),
    btn('결과', () => checkResult(1)),
    btn('선택', () => appSelection(connection, [{ name: 'local' }])),
    importAppData([], false),
    importAppData([connection], true),
    fixture,
    ...(await passkeysView({ name: 'example' })),
  );
  await accessView(
    'local',
    { unprotect: true, approval_required: true },
    { admin: false },
    fixture,
    false,
  );
};
