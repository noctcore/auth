import { defineConfig } from 'tsup';

// Dual ESM and CommonJS output, each with its own declarations (.d.ts and
// .d.cts), because the apps that consume this package are CommonJS Nest builds
// and ESM tools alike. The migration check command is ESM only: it runs as a
// bin and is never imported.
export default defineConfig([
  {
    entry: { index: 'src/index.ts' },
    format: ['esm', 'cjs'],
    dts: true,
    clean: true,
    sourcemap: true,
    target: 'es2022',
  },
  {
    entry: { 'check-migrations-cli': 'src/check-migrations-cli.ts' },
    format: ['esm'],
    sourcemap: true,
    target: 'es2022',
  },
]);
