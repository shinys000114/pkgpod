// SPDX-License-Identifier: AGPL-3.0-only
import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
export default defineConfig({
  plugins: [vue()],
  server: { host: '127.0.0.1', proxy: { '/api/v1': 'http://127.0.0.1:8080' } },
  build: {
    license: { fileName: 'licenses.json' },
    rolldownOptions: {
      output: { codeSplitting: { groups: [{ name: 'vue', test: /node_modules\/@vue\// }] } },
    },
    target: 'es2022',
    modulePreload: { polyfill: false },
  },
});
