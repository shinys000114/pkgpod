// SPDX-License-Identifier: AGPL-3.0-only
import { build } from 'vite';
import vue from '@vitejs/plugin-vue';
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { brotliCompressSync, gzipSync } from 'node:zlib';

const shellBase = readFileSync('dist/index.html', 'utf8');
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
const shell = shellBase.replace('name="notices" content=""', 'name="notices" content="/' + url + '"');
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
// Anonymous origins cannot depend on management-origin assets.
await build({
  configFile: false,
  define: { 'process.env.NODE_ENV': JSON.stringify('production') },
  plugins: [vue()],
  build: {
    emptyOutDir: false,
    target: 'es2022',
    lib: {
      entry: 'src/public/main.js',
      formats: ['iife'],
      name: 'PublicPage',
      fileName: () => 'public.js',
    },
  },
});
if (/<\/script/i.test(readFileSync('dist/public.js', 'utf8')))
  throw Error('Unsafe inline script terminator');
