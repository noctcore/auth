// `npm run dev`: Vite in middleware mode inside the same server, so the dev
// page gets the same origin, cookies and security headers as production.
// Imported only with --dev; vite is a dev dependency.
import { readFile } from 'node:fs/promises';
import type { Server } from 'node:http';
import { fileURLToPath } from 'node:url';
import { createServer as createVite } from 'vite';
import type { PageSource } from './http';

const ROOT = fileURLToPath(new URL('../client/', import.meta.url));

export async function devPages(server: Server): Promise<PageSource> {
  const vite = await createVite({
    root: ROOT,
    configFile: fileURLToPath(new URL('../../vite.config.ts', import.meta.url)),
    appType: 'custom',
    server: { middlewareMode: true, hmr: { server } },
  });

  return {
    async page(url) {
      const html = await readFile(new URL('index.html', `file://${ROOT}`), 'utf8');

      return vite.transformIndexHtml(url.pathname, html);
    },
    asset: (req, res) =>
      new Promise((resolve) => {
        // Vite answers what it knows (modules, styles, fonts) and calls next otherwise.
        vite.middlewares(req, res, () => resolve(false));
        res.once('finish', () => resolve(true));
      }),
  };
}
