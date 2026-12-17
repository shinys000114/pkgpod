// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { brotliCompressSync, gzipSync } from 'node:zlib';

// Preserve source coordinates for the keyboard and modal caller tests while
// the domain editors are ported. These files share a classic-script scope.
let shell = readFileSync('../console/index.html', 'utf8');
const moduleHead = readFileSync('dist/index.html', 'utf8').split('<head>')[1].split('</head>')[0];
shell = shell.replace('</head>', moduleHead + '\n</head>');
shell = shell.replace(/(src|href)="\/([a-z]+\.(?:css|js))"/g, (_, attr, name) => {
  const data = readFileSync('../console/' + name);
  const hash = createHash('sha256').update(data).digest('hex').slice(0, 20);
  const dir = 'assets/' + hash;
  mkdirSync('dist/' + dir, { recursive: true });
  writeFileSync('dist/' + dir + '/' + name, data);
  return attr + '="/' + dir + '/' + name + '"';
});
const licenses = JSON.parse(readFileSync('dist/licenses.json', 'utf8'));
for (const item of licenses) {
  if (
    !item.text?.trim() ||
    !['MIT', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0'].includes(item.identifier)
  )
    throw Error('Review license and attribution for ' + item.name);
}
const notices = licenses
  .map(({ name, version, identifier, text }) => name + ' ' + version + ' (' + identifier + ')\n' + text)
  .join('\n\n');
const url = 'assets/notices-' + createHash('sha256').update(notices).digest('hex').slice(0, 20) + '.txt';
writeFileSync('dist/' + url, notices);
shell = shell.replace(
  '</footer>',
  '</footer><a class="attribution" data-ko="오픈소스 고지" href="/' + url + '">Open source notices</a>',
);
let total = 0;
for (const file of readdirSync('dist/assets', { recursive: true }).sort()) {
  if (!/\.(js|css|txt)$/.test(file)) continue;
  const path = 'dist/assets/' + file;
  const raw = readFileSync(path);
  const gz = gzipSync(raw, { level: 9 });
  writeFileSync(path + '.gz', gz);
  writeFileSync(path + '.br', brotliCompressSync(raw));
  total += gz.length;
}
console.log('Console gzip total:', total, 'bytes');
if (total > 2 * 1024 * 1024) throw Error('Web asset budget exceeded');
writeFileSync('dist/index.html', shell);
