// Throughput and latency of the two session and counter backends under
// concurrent load: session validation (the read every request makes) and a
// counter increment (the write every sign-in attempt makes), on Redis and on
// PostgreSQL. The numbers are for a person comparing the backends on their
// own hardware; this script is not run in CI and never fails a build.
//
//   docker compose up -d --wait             Redis and PostgreSQL (docker-compose.yml)
//   npm run bench:stores                    median of 3 rounds of 5000 ops, 32 in flight
//   npm run bench:stores -- --ops 20000 --concurrency 64
//
// Each run uses its own Redis prefix and ids, and deletes what it created.
import { PrismaPg } from '@prisma/adapter-pg';
import {
  cryptoRandom,
  SessionManager,
  silentLogger,
  systemClock,
  type CounterStore,
  type SessionStore,
} from '@noctcore/auth';
import {
  deleteExpiredAuthRows,
  PrismaCounterStore,
  PrismaSessionStore,
} from '@noctcore/auth-prisma';
import { uniqueId } from '@noctcore/auth/testing';
import { RedisCounterStore, RedisSessionStore } from '@noctcore/auth-redis';
import { Redis } from 'ioredis';
import { readDatabaseUrl } from '../src/db';
import { PrismaClient } from '../src/generated/prisma/client';

function arg(name: string, fallback: number): number {
  const index = process.argv.indexOf(`--${name}`);
  const value = index === -1 ? Number.NaN : Number(process.argv[index + 1]);

  return Number.isInteger(value) && value > 0 ? value : fallback;
}

const OPS = arg('ops', 5000);
const CONCURRENCY = arg('concurrency', 32);
const USERS = 200;
const KEYS = 100;
const ROUNDS = 3;

const databaseUrl = process.env['DATABASE_URL'] ?? 'postgresql://auth:auth@localhost:5440/auth';
const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6390';
const run = uniqueId('bench');

// The raw statements name the tables unqualified: point search_path at the
// schema DATABASE_URL names. The pool matches the concurrency, as a sized app would.
const { connectionString, schema } = readDatabaseUrl(databaseUrl);

const prisma = new PrismaClient({
  adapter: new PrismaPg(
    { connectionString, options: `-c search_path=${schema}`, max: CONCURRENCY },
    { schema },
  ),
});

const redis = new Redis(redisUrl, { maxRetriesPerRequest: 1 });

interface Result {
  readonly opsPerSecond: number;
  readonly p50: number;
  readonly p95: number;
  readonly p99: number;
}

/** Runs `op` OPS times with CONCURRENCY in flight; latency per op in ms. */
async function load(op: (i: number) => Promise<unknown>): Promise<Result> {
  const latencies: number[] = [];
  let next = 0;
  const started = performance.now();

  await Promise.all(
    Array.from({ length: CONCURRENCY }, async () => {
      while (next < OPS) {
        const i = next++;
        const t = performance.now();

        await op(i);
        latencies.push(performance.now() - t);
      }
    }),
  );

  const seconds = (performance.now() - started) / 1000;

  latencies.sort((a, b) => a - b);

  const at = (q: number) =>
    latencies[Math.min(latencies.length - 1, Math.floor(q * latencies.length))] ?? 0;

  return { opsPerSecond: OPS / seconds, p50: at(0.5), p95: at(0.95), p99: at(0.99) };
}

/** The round with the median throughput of ROUNDS measured rounds. */
async function median(op: (i: number) => Promise<unknown>): Promise<Result> {
  const rounds: Result[] = [];

  for (let r = 0; r < ROUNDS; r++) rounds.push(await load(op));

  rounds.sort((a, b) => a.opsPerSecond - b.opsPerSecond);

  return rounds[Math.floor(ROUNDS / 2)] as Result;
}

async function bench(name: string, sessions: SessionStore, counters: CounterStore) {
  const manager = new SessionManager(sessions, {}, systemClock, cryptoRandom, silentLogger);
  const tokens: string[] = [];

  for (let u = 0; u < USERS; u++) {
    const minted = await manager.mint({
      userId: `${run}-user-${u}`,
      attributes: {},
      rememberMe: false,
      persistentCookie: false,
      authenticatedAt: systemClock.now(),
      meta: { ip: '203.0.113.7' },
    });

    if (minted.ok) tokens.push(minted.token);
  }

  const validateOnce = async (i: number) => {
    const result = await manager.validate(tokens[i % tokens.length], { touch: false });

    if (!result.ok) throw new Error(`validate refused: ${result.reason}`);
  };

  const incrementOnce = (i: number) => counters.increment(`${run}:k${i % KEYS}`, 60_000);

  // One unmeasured round of each warms the connections, the plans and the JIT.
  await load(validateOnce);
  await load(incrementOnce);

  return { name, validate: await median(validateOnce), increment: await median(incrementOnce) };
}

const fixed = (n: number) => n.toFixed(2);

try {
  const results = [
    await bench(
      'redis',
      new RedisSessionStore(redis, { prefix: `${run}:` }),
      new RedisCounterStore(redis, { prefix: `${run}:` }),
    ),
    await bench(
      'postgres',
      new PrismaSessionStore({ client: prisma }),
      new PrismaCounterStore({ client: prisma }),
    ),
  ];

  process.stdout.write(`${OPS} ops per case, ${CONCURRENCY} in flight\n\n`);

  process.stdout.write(
    '| Backend | Case | ops/s | p50 ms | p95 ms | p99 ms |\n|---|---|---|---|---|---|\n',
  );

  for (const { name, validate, increment } of results) {
    for (const [label, r] of [
      ['session validate', validate],
      ['counter increment', increment],
    ] as const) {
      process.stdout.write(
        `| ${name} | ${label} | ${Math.round(r.opsPerSecond)} | ${fixed(r.p50)} | ${fixed(r.p95)} | ${fixed(r.p99)} |\n`,
      );
    }
  }
} finally {
  await prisma.$executeRaw`DELETE FROM "AuthSession" WHERE "userId" LIKE ${`${run}-%`}`;
  await prisma.$executeRaw`DELETE FROM "AuthSessionEpoch" WHERE "userId" LIKE ${`${run}-%`}`;
  await prisma.$executeRaw`DELETE FROM "AuthCounter" WHERE "key" LIKE ${`${run}:%`}`;
  await deleteExpiredAuthRows(prisma);

  const keys = await redis.keys(`${run}:*`);

  if (keys.length > 0) await redis.del(...keys);

  await Promise.all([prisma.$disconnect(), redis.quit()]);
}
