// `next/headers` and `connection` only work inside a Next.js request: the
// tests answer them from `next-request.ts`. Everything else in `next/server`
// (`NextRequest`, `NextResponse`) is the real thing.
import type * as NextServer from 'next/server';
import { vi } from 'vitest';

vi.mock('next/headers', () => import('./next-request'));
vi.mock('next/headers.js', () => import('./next-request'));

// The adapter imports `next/server.js` (the spelling that resolves under node16
// and nodenext); the tests import `next/server`. Both name the same module, and
// both are answered the same way.
vi.mock('next/server', async (importOriginal) => {
  const { connection } = await import('./next-request');

  return { ...(await importOriginal<typeof NextServer>()), connection };
});

vi.mock('next/server.js', async (importOriginal) => {
  const { connection } = await import('./next-request');

  return { ...(await importOriginal<typeof NextServer>()), connection };
});
