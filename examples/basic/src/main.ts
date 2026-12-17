// Runs the example against docker-compose.yml's Redis and PostgreSQL (or the
// DATABASE_URL and REDIS_URL in the environment or .env).
// Mail goes to stdout: this is a demo, not a mail setup.
import { markNotForProduction, type Mailer } from '@noctcore/auth';
import { Redis } from 'ioredis';
import { createApp } from './app';
import { createPrisma } from './db';

const secret = process.env['AUTH_SECRET'];
const csrfSecret = process.env['CSRF_SECRET'];
const twoFactorKey = process.env['TOTP_KEY'];

if (!secret || !csrfSecret)
  throw new Error('Set AUTH_SECRET and CSRF_SECRET (two different values, 32 bytes or more each)');

const twoFactorKeyBytes = Buffer.from(twoFactorKey ?? '', 'base64').length;

if (!twoFactorKey || twoFactorKeyBytes !== 32)
  throw new Error(
    `Set TOTP_KEY to 32 random bytes in base64: openssl rand -base64 32 (got ${twoFactorKeyBytes} bytes)`,
  );

const prisma = createPrisma(
  process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth',
);

// Bounded, so a Redis outage fails requests in milliseconds instead of holding them for about 73 s.
const redis = new Redis(process.env['REDIS_URL'] ?? 'redis://localhost:6390', {
  maxRetriesPerRequest: 1,
  enableOfflineQueue: false,
  connectTimeout: 2_000,
  commandTimeout: 1_000,
  retryStrategy: (attempt) => Math.min(attempt * 200, 2_000),
});

redis.on('error', (error) => process.stderr.write(`redis: ${error.name}\n`));

// With the offline queue off, a command sent before the connection is up is
// rejected, so wait for it (bounded) before serving.
await new Promise<void>((resolve, reject) => {
  const timer = setTimeout(
    () => reject(new Error('Redis was not ready within 10 seconds')),
    10_000,
  );

  redis.once('ready', () => {
    clearTimeout(timer);
    resolve();
  });
});

const port = Number(process.env['PORT'] ?? 3000);
const origin = process.env['APP_ORIGIN'] ?? `http://localhost:${port}`;

/** A named provider, on when both `<NAME>_CLIENT_ID` and `<NAME>_CLIENT_SECRET` are set. */
function credentials(id: 'google' | 'github' | 'discord') {
  const clientId = process.env[`${id.toUpperCase()}_CLIENT_ID`];
  const clientSecret = process.env[`${id.toUpperCase()}_CLIENT_SECRET`];

  return clientId && clientSecret
    ? { [id]: { clientId, clientSecret, redirectUri: `${origin}/api/oauth/${id}/callback` } }
    : {};
}

const { server } = createApp({
  prisma,
  redis,
  secret,
  csrfSecret,
  twoFactorKey,
  origin,
  secureCookies: process.env['NODE_ENV'] === 'production',
  providers: { ...credentials('google'), ...credentials('github'), ...credentials('discord') },
  // Marked, so the production check at boot reports it until a real mailer replaces it.
  mailer: markNotForProduction<Mailer>(
    {
      async send(event) {
        process.stdout.write(`[mail] ${event.type} to ${event.to}\n`);
      },
    },
    'writes mail to stdout',
  ),
});

server.listen(port, () => process.stdout.write(`listening on http://localhost:${port}\n`));
