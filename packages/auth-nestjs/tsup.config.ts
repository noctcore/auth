import { defineConfig } from 'tsup';

// ESM only, like NestJS 12 itself. A CommonJS declaration file importing an ES
// module only package fails under node16 (TS1479), so there is no CommonJS build.
export default defineConfig({
  entry: { index: 'src/index.ts' },
  format: ['esm'],
  dts: true,
  clean: true,
  sourcemap: true,
  target: 'es2022',
});
