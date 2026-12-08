/**
 * Keeping a response that carries a session out of shared caches.
 *
 * A response that sets one of the library's cookies (a session, a CSRF token,
 * a pre-session id), or that was answered for a session the request carried,
 * must never be kept by a CDN or a shared proxy and served to the next
 * visitor. Every adapter marks such a response `Cache-Control: private,
 * no-store` through these functions, and the mark wins over the app's: a
 * `Cache-Control` the app set on the route, in a middleware or in an
 * interceptor (`public` with a `max-age`, say) is replaced, and the cache
 * headers a CDN or proxy reads before `Cache-Control` (`isCacheHeader`) are
 * dropped. The one directive kept from the app's `Cache-Control` is
 * `no-transform`, which an event stream asks for: the mark is then
 * `private, no-store, no-transform`.
 *
 * - `markNoStore(headers)` for a fetch `Headers` the adapter writes last (a
 *   Next.js Route Handler's response, the proxy's).
 * - `enforceNoStore(res)` for a Node response, which other code can still
 *   write to after the adapter ran. It sets the mark now, makes the
 *   response's `setHeader` and `appendHeader` ignore cache headers from then
 *   on, and sets the mark again when the headers go out (`writeHead`, which
 *   Node also calls for an implicit flush, and which Express calls). So a
 *   later `setHeader`, `appendHeader`, Express's `res.set` or a header
 *   object handed to `writeHead` cannot replace it. `appendSetCookie` calls
 *   it, so every cookie the library writes on a Node response carries the
 *   mark.
 *
 * No adapter reaches past its own process: a CDN or reverse proxy rule that
 * overrides the origin's headers, or caches by path whatever they say, is
 * configuration the app owns.
 *
 * Guide: Learn, "Trust proxy and client IPs" (caches in front of the app).
 */

/** The `Cache-Control` of a response that carries a session or sets a cookie: never kept by a shared cache. */
export const NO_STORE = 'private, no-store';

/**
 * The cache headers a response marked `NO_STORE` must not carry besides it:
 * `Cache-Control`, `Surrogate-Control`, `CDN-Cache-Control` (RFC 9213),
 * `X-Accel-Expires` (nginx `proxy_cache`, which reads it before
 * `Cache-Control`), `Edge-Control` (Akamai) and `Expires`.
 */
const CACHE_HEADERS = new Set([
  'cache-control',
  'surrogate-control',
  'cdn-cache-control',
  'x-accel-expires',
  'edge-control',
  'expires',
]);

/**
 * True for a header a cache reads to decide how long to keep a response:
 * the ones above, in any case, and every vendor form ending in
 * `-CDN-Cache-Control` (such as `Cloudflare-CDN-Cache-Control`). A
 * proxy-specific header outside this list is not recognised, and neither is
 * a name that is not a string, so Node's own error for it still surfaces.
 */
export function isCacheHeader(name: unknown): boolean {
  if (typeof name !== 'string') return false;

  const lower = name.toLowerCase();

  return CACHE_HEADERS.has(lower) || lower.endsWith('-cdn-cache-control');
}

/**
 * True for a `Cache-Control` value (a string or a list of them) that asks
 * for `no-transform`, as an event stream does (Nest's `@Sse()`, tRPC's
 * subscriptions) so compression and CDNs pass each event on as it comes.
 */
function asksNoTransform(name: string, value: unknown): boolean {
  if (name.toLowerCase() !== 'cache-control') return false;

  return [value]
    .flat()
    .some(
      (entry) =>
        typeof entry === 'string' &&
        entry.split(',').some((directive) => directive.trim().toLowerCase() === 'no-transform'),
    );
}

/** The mark: `private, no-store`, with `no-transform` when the app asked for it. */
function markValue(noTransform: boolean): string {
  return noTransform ? `${NO_STORE}, no-transform` : NO_STORE;
}

/**
 * Marks a fetch `Headers` `Cache-Control: private, no-store`, dropping every
 * other cache header it carries (`isCacheHeader`) and keeping a
 * `no-transform` its `Cache-Control` asked for. Call it on the headers of
 * the response as it leaves the adapter, after the app's handler ran.
 */
export function markNoStore(headers: Headers): void {
  const noTransform = asksNoTransform('cache-control', headers.get('cache-control'));
  const names: string[] = [];

  headers.forEach((_value, name) => {
    if (isCacheHeader(name)) names.push(name);
  });

  for (const name of names) headers.delete(name);

  headers.set('cache-control', markValue(noTransform));
}

/**
 * A Node-style response (Node `res`, Express, Fastify's `raw`). The
 * optional methods are there on every real one; without `writeHead` the
 * mark is not set again as the headers go out.
 */
export interface NoStoreTarget {
  setHeader(name: string, value: string | string[]): unknown;
  appendHeader?(name: string, value: string | string[]): unknown;
  getHeader?(name: string): number | string | string[] | undefined;
  getHeaderNames?(): string[];
  removeHeader?(name: string): unknown;
  writeHead?(statusCode: number, ...rest: unknown[]): unknown;
}

/** For each response already held: sets its mark again, through its own `setHeader`. */
const marks = new WeakMap<object, () => void>();

/** Called with each cache header taken out of a `writeHead` argument. */
type Dropped = (name: string, value: unknown) => void;

/**
 * A header argument of `writeHead` without its cache headers: an object, a
 * flat `[name, value, ...]` list, or a list of `[name, value]` pairs. Any
 * other argument (a status message, nothing) is returned as it came.
 */
function withoutCacheHeaders(argument: unknown, dropped: Dropped): unknown {
  const keep = (name: unknown, value: unknown): boolean => {
    if (!isCacheHeader(String(name))) return true;

    dropped(String(name), value);

    return false;
  };

  if (Array.isArray(argument)) {
    if (argument.every((entry) => Array.isArray(entry))) {
      return argument.filter((pair: unknown[]) => keep(pair[0], pair[1]));
    }

    // An odd-length list is not a header list: Node refuses it as it came.
    if (argument.length % 2 !== 0) return argument;

    const kept: unknown[] = [];

    for (let i = 0; i < argument.length; i += 2) {
      if (keep(argument[i], argument[i + 1])) kept.push(argument[i], argument[i + 1]);
    }

    return kept;
  }

  if (typeof argument === 'object' && argument !== null) {
    return Object.fromEntries(
      Object.entries(argument).filter(([name, value]) => keep(name, value)),
    );
  }

  return argument;
}

/**
 * Marks a Node response `Cache-Control: private, no-store` and keeps it
 * marked until its headers go out. From the first call on, the response's
 * `setHeader` and `appendHeader` ignore every cache header
 * (`isCacheHeader`), whoever sets it (Node's `appendHeader` adds a second
 * line to a header already set, as the mark is, without `setHeader`), and
 * `writeHead` drops the cache headers handed to it and sets the mark again,
 * so a removed mark comes back. A `no-transform` in a `Cache-Control` the
 * app set, before or after, is kept: the mark becomes `private, no-store,
 * no-transform`. Call it before the headers are sent; calling it again on
 * the same response only sets the mark again.
 */
export function enforceNoStore(res: NoStoreTarget): void {
  const held = marks.get(res);

  if (held) return held();

  // Bound to the response: Node, Express and Fastify call them on it.
  const setHeader = res.setHeader.bind(res);
  const appendHeader = res.appendHeader?.bind(res);
  const writeHead = res.writeHead?.bind(res);
  let noTransform = false;

  const note: Dropped = (name, value) => {
    if (asksNoTransform(name, value)) noTransform = true;
  };

  const mark = (): void => {
    if (typeof res.getHeader === 'function') note('cache-control', res.getHeader('cache-control'));

    if (typeof res.getHeaderNames === 'function' && typeof res.removeHeader === 'function') {
      for (const name of res.getHeaderNames()) if (isCacheHeader(name)) res.removeHeader(name);
    }

    setHeader('cache-control', markValue(noTransform));
  };

  marks.set(res, mark);
  mark();

  // A cache header is ignored, its `no-transform` kept. Each returns the
  // response, as Node's do, so chained calls keep working.
  const ignore = (name: string, value: string | string[]): unknown => {
    note(name, value);
    setHeader('cache-control', markValue(noTransform));

    return res;
  };

  res.setHeader = (name, value) =>
    isCacheHeader(name) ? ignore(name, value) : setHeader(name, value);

  if (appendHeader) {
    res.appendHeader = (name, value) =>
      isCacheHeader(name) ? ignore(name, value) : appendHeader(name, value);
  }

  if (!writeHead) return;

  res.writeHead = (statusCode, ...rest) => {
    const headers = rest.map((argument) => withoutCacheHeaders(argument, note));

    mark();

    return writeHead(statusCode, ...headers);
  };
}
