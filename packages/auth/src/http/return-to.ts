/**
 * A checked return location: where to send the browser after a sign-in,
 * sign-out, verification or provider callback, from a `returnTo` or `next`
 * parameter the request carried.
 *
 * Passed on unchecked, that parameter is an open redirect: a link on the
 * app's own domain that ends on a look-alike site. So the value is parsed
 * with the URL parser against the configured origin, never matched against a
 * pattern, and only two shapes pass:
 *
 * - a path on the app's own origin (`/settings?tab=2#keys`), returned
 *   normalised (dot segments resolved), and
 * - an absolute `http` or `https` URL whose origin is the app's own (returned
 *   as its path) or one listed in `allow` (returned as the parsed, normalised URL).
 *
 * Everything else becomes the fallback: other hosts, protocol-relative
 * values (`//evil.example`), backslashes (`/\evil.example`), control
 * characters (the parser drops a tab, so `/\t/evil.example` would become
 * `//evil.example`), schemes other than `http` and `https` (`javascript:`,
 * `data:`), user info (`https://app.example@evil.example`), more than two
 * slashes after the scheme (`https:///user@docs.example`), encoded slashes,
 * backslashes, control characters and percent signs in the path (a server
 * that decodes the path once more would see `//evil.example`), a path that
 * does not decode as UTF-8 (a lone `%`, an overlong `%c0%af`), paths that
 * normalise to a leading `//`, values without a leading `/` or a scheme, and
 * values longer than `MAX_LENGTH`.
 *
 * `MAX_LENGTH` limits the value that arrives. The target can be longer: the
 * parser percent-encodes characters such as spaces and non-ASCII letters.
 *
 * The origin comes from the options only, never from the `Host` or
 * `X-Forwarded-Host` header: a request can name any host it likes there.
 */
import { AuthConfigError } from '../shared/errors';

/**
 * The longest return location accepted, in UTF-16 code units of the input.
 * The returned target can be longer once the parser percent-encodes it.
 */
const MAX_LENGTH = 1024;
/** An encoded slash, backslash, percent sign or control character in a path. */
const ENCODED = /%(?:2f|5c|25|[01][0-9a-f]|7f)/iu;
const ABSOLUTE = /^https?:\/\//iu;

export interface ReturnToOptions {
  /**
   * The app's own origin, from config: `https://app.example`. A path is
   * resolved against it and a same-origin URL is returned as its path.
   * Never pass the request's `Host` or `X-Forwarded-Host`.
   */
  readonly origin: string;
  /**
   * Other origins an absolute URL may name, exactly (`https://docs.example`):
   * scheme, host and port. Default none.
   */
  readonly allow?: readonly string[];
  /**
   * Where to go when the value is refused or missing: a path on `origin`
   * or a URL on an allowed origin. Required, so a refusal never ends in an
   * error page that echoes the value.
   */
  readonly fallback: string;
}

/** True when the value holds a C0 or C1 control, DEL or a backslash: the URL parser drops or rewrites them. */
function hasUnsafeChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);

    if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x5c) return true;
  }

  return false;
}

/**
 * The value resolved against `origin`, when it is a path: one leading `/`.
 * With no backslash or control character in it, such a path cannot name
 * another host; the caller still checks the origin and the resolved path.
 */
function parsePath(value: string, origin: string): URL | null {
  return value.startsWith('/') && !value.startsWith('//') ? new URL(value, origin) : null;
}

/**
 * The value as an absolute `http` or `https` URL without user info; else
 * null. Exactly two slashes must follow the scheme: the parser skips any
 * extra ones (`https:///user@host` is `https://user@host`). User info is
 * refused from the parsed URL, and then from the raw authority, because
 * `https://@evil.example` parses to an empty user name and only the raw `@`
 * shows it was there.
 */
function parseAbsolute(value: string): URL | null {
  if (!ABSOLUTE.test(value)) return null;

  const rest = value.slice(value.indexOf('//') + 2);

  if (rest.startsWith('/')) return null;

  let url: URL;

  try {
    url = new URL(value);
  } catch {
    return null;
  }

  if (url.username !== '' || url.password !== '') return null;

  return rest.slice(0, rest.search(/[/?#]|$/u)).includes('@') ? null : url;
}

/**
 * True when the path does not decode as UTF-8: a `%` without two hex digits
 * after it (`/%%32%66` is `/%2f` to a server that decodes it once more) or an
 * overlong or otherwise invalid byte sequence (`%c0%af`, which a lax decoder
 * reads as `/`).
 */
function badPercent(pathname: string): boolean {
  try {
    decodeURIComponent(pathname);

    return false;
  } catch {
    return true;
  }
}

/**
 * The checked URL for `value`, or null. `origin` is a normalised origin
 * (`URL.origin`); `allow` holds normalised origins. With `pathsOnly`, an
 * absolute URL is refused even on `origin`.
 *
 * @internal For the OAuth plugin, which keeps app-relative paths only.
 */
export function checkReturnTo(
  value: unknown,
  origin: string,
  allow: ReadonlySet<string>,
  pathsOnly = false,
): URL | null {
  if (typeof value !== 'string' || value === '' || value.length > MAX_LENGTH) return null;

  if (hasUnsafeChar(value) || value !== value.trim()) return null;

  const url = pathsOnly
    ? parsePath(value, origin)
    : (parsePath(value, origin) ?? parseAbsolute(value));

  // Only `http` and `https` reach here, and only an origin from the options
  // passes: `javascript:` and `data:` have the origin `null`.
  if (url === null || (url.origin !== origin && !allow.has(url.origin))) return null;

  // Dot segments can resolve `/..//evil.example` to `//evil.example`, which a
  // browser reads as another host; an encoded slash becomes one for a server
  // that decodes the path again.
  if (url.pathname.startsWith('//') || ENCODED.test(url.pathname) || badPercent(url.pathname))
    return null;

  return url;
}

/** What a checked URL becomes: its path on `origin`, else the parsed, normalised URL. */
function asTarget(url: URL, origin: string): string {
  return url.origin === origin ? `${url.pathname}${url.search}${url.hash}` : url.href;
}

/** A configured origin, normalised: `http` or `https`, nothing but scheme, host and port. */
function configOrigin(name: string, value: unknown): string {
  const bad = () =>
    new AuthConfigError(
      `returnTo: ${name} must be an http or https origin, such as 'https://app.example'`,
    );

  if (typeof value !== 'string') throw bad();

  let url: URL;

  try {
    url = new URL(value);
  } catch {
    throw bad();
  }

  if (
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    url.username !== '' ||
    url.password !== '' ||
    url.pathname !== '/' ||
    url.search !== '' ||
    url.hash !== ''
  )
    throw bad();

  return url.origin;
}

/**
 * Checks the options once and returns the check: `(value) => target`. Throws
 * an `AuthConfigError` for an origin that is not a plain `http` or `https`
 * origin, or a fallback that would itself be refused.
 */
export function returnToCheck(options: ReturnToOptions): (value: unknown) => string {
  if (typeof options !== 'object' || options === null)
    throw new AuthConfigError('returnTo: options with an origin and a fallback are required');

  const origin = configOrigin('origin', options.origin);

  if (options.allow !== undefined && !Array.isArray(options.allow))
    throw new AuthConfigError('returnTo: allow must be a list of origins');

  const allow = new Set((options.allow ?? []).map((entry) => configOrigin('allow', entry)));
  const checked = checkReturnTo(options.fallback, origin, allow);

  if (checked === null)
    throw new AuthConfigError(
      'returnTo: fallback is required and must be a path on origin or a URL on an allowed origin',
    );

  const fallback = asTarget(checked, origin);

  return (value) => {
    const url = checkReturnTo(value, origin, allow);

    return url === null ? fallback : asTarget(url, origin);
  };
}

/**
 * Where to send the browser: `value` when it is a path on `options.origin`
 * (or an absolute URL there, returned as its path), or an absolute URL on an
 * origin in `options.allow`; otherwise `options.fallback`. Never throws for
 * the value, whatever it is; throws an `AuthConfigError` for bad options.
 *
 * ```ts
 * const to = safeReturnTo(url.searchParams.get('returnTo'), {
 *   origin: 'https://app.example',
 *   fallback: '/account',
 * });
 * ```
 *
 * Checking many values with the same options? `returnToCheck(options)`
 * checks them once.
 */
export function safeReturnTo(value: unknown, options: ReturnToOptions): string {
  return returnToCheck(options)(value);
}
