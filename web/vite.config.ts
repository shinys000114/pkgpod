// SPDX-License-Identifier: AGPL-3.0-only
import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const consoleDir = resolve(import.meta.dirname, '../console');
export default defineConfig({
  plugins: [
    vue(),
    {
      name: 'pkgpod-dev',
      apply: 'serve',
      transformIndexHtml: {
        order: 'pre',
        handler() {
          return readFileSync(resolve(consoleDir, 'index.html'), 'utf8')
            .replace('__PKGPOD_DISTRIBUTION__', '')
            .replace('__PKGPOD_PRODUCTION__', 'false')
            .replace('</head>', '<script type="module" src="/src/main.ts"></script></head>');
        },
      },
      configureServer(server) {
        server.middlewares.use((req, res, next) => {
          const path = req.url?.split('?')[0] ?? '';
          if (!/^\/[a-z]+\.(js|css)$/.test(path)) return next();
          try {
            const bytes = readFileSync(resolve(consoleDir, path.slice(1)));
            res.setHeader('Content-Type', path.endsWith('.css') ? 'text/css' : 'text/javascript');
            res.end(bytes);
          } catch {
            next();
          }
        });
      },
    },
  ],
  server: { host: '127.0.0.1', proxy: { '/api/v1': 'http://127.0.0.1:8080' } },
  build: {
    license: { fileName: 'licenses.json' },
    target: 'es2022',
    modulePreload: { polyfill: false },
  },
});
