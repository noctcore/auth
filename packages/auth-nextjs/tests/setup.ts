// `next/headers` and `connection` only work inside a Next.js request: the
// tests answer them from `next-request.ts`. Everything else in `next/server`
// (`NextRequest`, `NextResponse`) is the real thing.
import type * as NextServer from 'next/server';
import { vi } from 'vitest';

vi.mock('next/headers', () => import('./next-request'));

vi.mock('next/server', async (importOriginal) => {
  const { connection } = await import('./next-request');

  return { ...(await importOriginal<typeof NextServer>()), connection };
});
