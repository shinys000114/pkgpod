// SPDX-License-Identifier: AGPL-3.0-only
import js from '@eslint/js';
import ts from 'typescript-eslint';
import vue from 'eslint-plugin-vue';
export default [
  {
    files: ['src/**/*.js'],
    languageOptions: {
      globals: Object.fromEntries(
        'AbortController AbortSignal Blob CustomEvent DOMException Event HTMLInputElement PublicKeyCredential TextEncoder URL URLSearchParams XMLHttpRequest alert clearTimeout confirm crypto document fetch history localStorage location navigator setTimeout window Node getSelection'
          .split(' ')
          .map((name) => [name, 'readonly']),
      ),
    },
  },
  js.configs.recommended,
  ...ts.configs.recommended,
  ...vue.configs['flat/essential'],
  {
    files: ['**/*.vue'],
    languageOptions: { parserOptions: { parser: ts.parser } },
    rules: { 'no-undef': 'off', 'vue/multi-word-component-names': 'off' },
  },
];
