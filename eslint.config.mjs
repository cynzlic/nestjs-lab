// @ts-check
import eslint from '@eslint/js';
import eslintPluginPrettierRecommended from 'eslint-plugin-prettier/recommended';
import globals from 'globals';
import tseslint from 'typescript-eslint';
import { readdirSync } from 'node:fs';

const MODULES_DIR = new URL('./src/modules/', import.meta.url);
const MODULES = readdirSync(MODULES_DIR, { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => entry.name);
const MAX_MODULE_DEPTH = 5;
const BOUNDARY_MESSAGE =
  'Import another module only through its public API: @/modules/<name>.';
const TEST_FILES = ['**/*.spec.ts', '**/testing/**'];

function restrictImports(patterns) {
  return {
    'no-restricted-imports': [
      'error',
      {
        patterns: patterns.map((pattern) => ({
          ...pattern,
          message: BOUNDARY_MESSAGE,
        })),
      },
    ],
  };
}

function boundaryConfigs() {
  const deepAlias = { group: ['@/modules/*/**'] };
  const authAlias = { group: ['@auth/**'] };
  const relativeIntoModules = { regex: '^(\\./|(\\.\\./)+)modules/' };

  const outsideModules = {
    files: ['src/**/*.ts'],
    ignores: ['src/modules/**', ...TEST_FILES],
    rules: restrictImports([deepAlias, authAlias, relativeIntoModules]),
  };

  const insideModules = MODULES.flatMap((name) =>
    Array.from({ length: MAX_MODULE_DEPTH }, (_, depth) => ({
      files: [`src/modules/${name}/${'*/'.repeat(depth)}*.ts`],
      ignores: TEST_FILES,
      rules: restrictImports([
        deepAlias,
        ...(name === 'auth' ? [] : [authAlias]),
        relativeIntoModules,
        { regex: `^(\\.\\./){${depth + 1},}` },
      ]),
    })),
  );

  return [outsideModules, ...insideModules];
}

export default tseslint.config(
  {
    ignores: ['eslint.config.mjs'],
  },
  eslint.configs.recommended,
  ...tseslint.configs.recommendedTypeChecked,
  eslintPluginPrettierRecommended,
  {
    languageOptions: {
      globals: {
        ...globals.node,
        ...globals.jest,
      },
      sourceType: 'commonjs',
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    rules: {
      '@typescript-eslint/no-explicit-any': 'off',
      '@typescript-eslint/no-floating-promises': 'warn',
      '@typescript-eslint/no-unsafe-argument': 'warn',
    },
  },
  ...boundaryConfigs(),
);
