// A stand-in for the request `next/headers` reads inside Next.js: `headers()`
// and `cookies()` answer from the request set with `onRequest`, and
// `cookies().set` records what a Server Action wrote, with the attributes
// Next.js would serialize. `setup.ts` mocks `next/headers` with this module.
import { serializeCookie, type CookieSpec } from '@noctcore/auth';
import { NextResponse } from 'next/server';

export interface WrittenCookie {
  readonly name: string;
  readonly value: string;
  readonly options: {
    httpOnly: boolean;
    secure: boolean;
    sameSite: 'lax' | 'strict' | 'none';
    path: string;
    maxAge?: number;
  };
}

class Jar {
  readonly written: WrittenCookie[] = [];
  readonly #values = new Map<string, string>();

  constructor(cookieHeader: string | undefined) {
    for (const pair of (cookieHeader ?? '').split(';')) {
      const eq = pair.indexOf('=');

      if (eq > 0)
        this.#values.set(pair.slice(0, eq).trim(), decodeURIComponent(pair.slice(eq + 1).trim()));
    }
  }

  getAll() {
    return [...this.#values].map(([name, value]) => ({ name, value }));
  }

  get(name: string) {
    const value = this.#values.get(name);

    return value === undefined ? undefined : { name, value };
  }

  set(name: string, value: string, options: WrittenCookie['options']) {
    this.written.push({ name, value, options });
    this.#values.set(name, value);

    return this;
  }
}

interface Current {
  headers: Headers;
  jar: Jar;
}

let current: Current | null = null;

/** Starts a request: the headers a Server Component or a Server Action will see. */
export function onRequest(headers: Record<string, string> = {}): Current {
  current = { headers: new Headers(headers), jar: new Jar(headers['cookie']) };

  return current;
}

function request(): Current {
  if (current === null) throw new Error('No request: call onRequest first');

  return current;
}

export async function headers(): Promise<Headers> {
  return request().headers;
}

export async function cookies(): Promise<Jar> {
  return request().jar;
}

/** How many times a helper awaited `connection()`, which opts a page out of prerendering. */
export const connections = { count: 0 };

export async function connection(): Promise<void> {
  connections.count += 1;
}

/** The cookies the current request wrote, as `Set-Cookie` lines. */
export function written(): string[] {
  return request().jar.written.map(({ name, value, options }) =>
    serializeCookie({
      name,
      value,
      attributes: options,
    } satisfies CookieSpec),
  );
}

/**
 * The cookies the current request wrote, serialized by Next.js itself: each
 * `cookies().set` call replayed on the real `ResponseCookies` that a Server
 * Action's `cookies()` writes to, so the attributes are the ones a browser gets.
 */
export function writtenByNext(): string[] {
  const response = new NextResponse(null);

  for (const { name, value, options } of request().jar.written)
    response.cookies.set(name, value, options);

  return response.headers.getSetCookie();
}
