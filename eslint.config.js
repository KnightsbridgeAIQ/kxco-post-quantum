// Coding style checked in CI. See CONTRIBUTING.md, "Coding conventions".
import js from '@eslint/js';
import globals from 'globals';

export default [
  {
    // src/fips/vendor is a pinned copy of @noble code, checked against
    // upstream by scripts/vendor-fips.mjs --check, so it keeps upstream style.
    ignores: [
      'node_modules/**',
      'src/fips/vendor/**',
      '**/results/**',
    ],
  },
  js.configs.recommended,
  {
    files: ['**/*.js', '**/*.mjs'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: { ...globals.node, ...globals.browser },
    },
    rules: {
      'no-var': 'error',
      'prefer-const': 'error',
      // An empty catch is used on purpose for best-effort cleanup and probes.
      'no-empty': ['error', { allowEmptyCatch: true }],
      // node:test passes a context argument that many tests do not use.
      'no-unused-vars': ['error', { args: 'none' }],
    },
  },
];
