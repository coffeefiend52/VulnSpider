// @ts-check
import js from '@eslint/js';
import globals from 'globals';
import perfectionist from 'eslint-plugin-perfectionist';
import react from 'eslint-plugin-react';
import reactHooks from 'eslint-plugin-react-hooks';
import reactRefresh from 'eslint-plugin-react-refresh';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  // types.generated.ts is generated output; sorting it would break `check:types`
  // build/ is Vite's output directory (vite.config.ts build.outDir).
  { ignores: ['build', 'dist', 'node_modules', 'src/types.generated.ts'] },
  {
    extends: [
      js.configs.recommended,
      ...tseslint.configs.recommended,
      // Alphabetical order for imports, object keys, JSX props, etc.
      perfectionist.configs['recommended-alphabetical'],
    ],
    files: ['**/*.{ts,tsx}'],
    languageOptions: {
      ecmaVersion: 2020,
      globals: globals.browser,
    },
    plugins: {
      react,
      'react-hooks': reactHooks,
      'react-refresh': reactRefresh,
    },
    settings: {
      react: { version: 'detect' },
    },
    rules: {
      // Reordering whole declarations or class members can change behaviour
      'perfectionist/sort-classes': 'off',
      'perfectionist/sort-modules': 'off',
      ...reactHooks.configs.recommended.rules,
      // React 17+ JSX transform — no need to import React in scope
      'react/react-in-jsx-scope': 'off',
      // TypeScript handles prop types
      'react/prop-types': 'off',
      // Warn when non-component values are exported from component files
      'react-refresh/only-export-components': ['warn', { allowConstantExport: true }],
    },
  },
);
