// `npm start` serves the built client (dist/client) and the API on one
// origin; `npm run dev` puts Vite in the same server instead.
import { fileURLToPath } from 'node:url';
import { buildAuth, prismaAuthStores } from './auth';
import { scheduleCleanup } from './cleanup';
import { readConfig } from './config';
import { createPrisma } from './db';
import { builtPages, createAppServer, type PageSource } from './http';
import { createMailer } from './mailer';
import { securityHeaders } from './security-headers';
import { createTrpcHandler } from './trpc-handler';

const dev = process.argv.includes('--dev');
const config = readConfig(process.env);
const prisma = createPrisma(config.databaseUrl);

const auth = buildAuth({
  stores: prismaAuthStores(prisma),
  config,
  mailer: createMailer(config.mailOutbox),
});

// Read before listening, so a missing build stops the server with the fix.
const built: PageSource | null = dev
  ? null
  : builtPages(fileURLToPath(new URL('../../dist/client/', import.meta.url)));

const server = createAppServer({
  origin: config.origin,
  trpc: createTrpcHandler(auth, config),
  pages: async (http) => built ?? (await import('./dev-pages')).devPages(http),
  headers: securityHeaders({ dev, origin: config.origin, https: config.secureCookies }),
});

const stopCleanup = scheduleCleanup(prisma, config.cleanupEveryMinutes);

server.listen(config.port, config.host, () => {
  process.stdout.write(`listening on ${config.origin} (${dev ? 'dev' : 'production build'})\n`);
});

async function shutdown(): Promise<void> {
  stopCleanup();
  server.close();
  server.closeIdleConnections();
  // Audit writes and mails still in flight, then the pool.
  await auth.flush({ timeout: '5s' });
  await prisma.$disconnect();
}

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    // Nothing else holds the event loop (the cleanup timer is unref'd), so
    // the process ends once the pool is closed.
    shutdown().catch(() => {
      process.exitCode = 1;
    });
  });
}
