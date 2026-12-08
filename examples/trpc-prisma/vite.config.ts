import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

// The browser client lives in src/client and builds to dist/client, which
// `npm start` serves (src/server/http.ts).
export default defineConfig({
  root: fileURLToPath(new URL('src/client/', import.meta.url)),
  publicDir: 'public',
  build: {
    outDir: fileURLToPath(new URL('dist/client/', import.meta.url)),
    emptyOutDir: true,
    // Fonts and icons as files, never inline data: the CSP allows its own origin only.
    assetsInlineLimit: 0,
  },
});
