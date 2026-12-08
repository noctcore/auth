/**
 * Keeps the cache headers of the app's `responseMeta` off a response that
 * carries a session or a cookie.
 *
 * The context marks such a response `Cache-Control: private, no-store`: the
 * request had a session token, the adapter wrote a cookie (a session, a
 * pre-session id, a CSRF token), or a procedure returned
 * `ctx.auth.csrfToken()`. tRPC applies the app's `responseMeta` after the
 * procedures ran and lets its headers replace or join that one. On the Node
 * adapters the mark is set again as the headers go out (the core's
 * `enforceNoStore`), so it holds anyway; the fetch adapter builds its
 * `Response` from the headers as they are, so there only this wrapper keeps
 * it. A CDN or proxy may also read its own header instead of
 * `Cache-Control`. An app that caches its public queries there (tRPC's
 * `s-maxage` recipe) would then let a shared cache hand one caller's answer,
 * session cookie or CSRF token to the next.
 *
 * `authResponseMeta(responseMeta)` wraps the app's function: on such a
 * response it drops the cache headers the app returned, in either form and
 * any case (the core's `isCacheHeader`: `Cache-Control`,
 * `Surrogate-Control`, `CDN-Cache-Control` and every `*-CDN-Cache-Control`,
 * `X-Accel-Expires`, `Edge-Control` and `Expires`). The library's
 * `private, no-store` stays: it wins over the app's header. A proxy-specific
 * cache header outside this list is not touched; keep such rules off routes
 * that carry a session. Any other response gets the app's answer unchanged.
 */
import { isCacheHeader } from '@noctcore/auth';
import type { ResponseMeta } from '@trpc/server/http';
import { internalsOf } from './context';

type MetaHeaders = NonNullable<ResponseMeta['headers']>;

/** True when the context marked this request's response `private, no-store`. */
function markedNoStore(ctx: unknown): boolean {
  const auth = (ctx as { auth?: unknown } | null | undefined)?.auth;

  return internalsOf(auth)?.noStore.value === true;
}

/** The headers without any cache header (`isCacheHeader`), in the form they came in. */
function withoutCacheHeaders(headers: MetaHeaders): MetaHeaders {
  if (headers instanceof Headers) {
    const copy = new Headers(headers);

    const names: string[] = [];

    copy.forEach((_value, name) => {
      if (isCacheHeader(name)) names.push(name);
    });

    for (const name of names) copy.delete(name);

    return copy;
  }

  return Object.fromEntries(Object.entries(headers).filter(([name]) => !isCacheHeader(name)));
}

/**
 * The `responseMeta` to pass to tRPC's handler: yours (or none). On every
 * response that carries a session or a cookie (a session token on the
 * request, a cookie written, a CSRF token handed out) it drops the cache
 * headers yours returns (`Cache-Control`, `Surrogate-Control`,
 * `CDN-Cache-Control` and every `*-CDN-Cache-Control`, `X-Accel-Expires`,
 * `Edge-Control` and `Expires`), so the context's `Cache-Control: private,
 * no-store` stays. Needed on the fetch adapter, where nothing else keeps it;
 * harmless on the Node adapters, which keep it anyway. A proxy-specific
 * cache header outside this list is not touched; keep such rules off routes
 * that carry a session.
 *
 * ```ts
 * createHTTPHandler({ router, createContext, responseMeta: authResponseMeta(myResponseMeta) });
 * ```
 */
export function authResponseMeta<
  TOpts extends { readonly ctx?: unknown },
  TMeta extends ResponseMeta = ResponseMeta,
>(responseMeta?: (opts: TOpts) => TMeta): (opts: TOpts) => TMeta {
  return (opts) => {
    const meta = responseMeta?.(opts) ?? ({} as TMeta);

    if (!markedNoStore(opts.ctx) || meta.headers === undefined) return meta;

    return { ...meta, headers: withoutCacheHeaders(meta.headers) };
  };
}
