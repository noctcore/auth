/**
 * The base URLs a built-in provider can be pointed at instead of its public
 * host: a GitHub Enterprise Server, or a local stand-in for end-to-end tests.
 *
 * A base is checked once, when the provider is created. A string with a
 * space or a control character is refused first, since the parser would
 * trim or drop it; everything else is decided on the URL as the WHATWG
 * parser reads it, never on the text: it must be `https:`, or `http:` on a
 * loopback host (`localhost`, `127.0.0.0/8`, `[::1]`), so a production
 * config cannot send the code exchange or an access token over plain http.
 * It may carry a path (a GitHub Enterprise Server API lives at `/api/v3`),
 * but no user name or password, no query and no fragment (even empty). The
 * checked base is the origin plus the path without trailing slashes.
 *
 * Plain http is allowed only towards the exact origins of the bases a
 * provider was configured with: the plugin's HTTP client and its check of
 * the authorization URL read them from here, so a discovery document or a
 * custom provider still cannot send the server or the browser to any other
 * plain http address.
 */
import { AuthConfigError } from '../../shared/errors';

const IPV4_LOOPBACK = /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u;

/** Whether `value` holds a control character or a space, which the parser drops or trims instead of refusing. */
function hasControlOrSpace(value: string): boolean {
  return [...value].some((char) => char <= ' ' || char === '\u007f');
}

/**
 * Whether a parsed URL's `hostname` is a loopback host: `localhost`, an IPv4
 * address in `127.0.0.0/8` or `[::1]`. The parser has already turned every
 * IPv4 spelling (`127.1`, `0x7f.1`) into dotted decimal and lowercased the
 * name; an IPv4-mapped IPv6 address (`[::ffff:127.0.0.1]`) is not accepted.
 */
function isLoopbackHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '[::1]' || IPV4_LOOPBACK.test(hostname);
}

/** Whether `url` is plain http to one of `origins`, without credentials. */
function isAllowedHttp(url: URL, origins: ReadonlySet<string>): boolean {
  return (
    url.protocol === 'http:' &&
    url.username === '' &&
    url.password === '' &&
    origins.has(url.origin)
  );
}

/** Whether `url` is https, or plain http to one of the configured loopback `origins`. */
export function isAllowedUrl(url: URL, origins: ReadonlySet<string>): boolean {
  return url.protocol === 'https:' || isAllowedHttp(url, origins);
}

/** The same check as `isAllowedUrl` on a string, which must parse as an absolute URL. */
export function isAllowedUrlString(url: unknown, origins: ReadonlySet<string>): url is string {
  return typeof url === 'string' && URL.canParse(url) && isAllowedUrl(new URL(url), origins);
}

/**
 * The checked base: `https:`, or `http:` on a loopback host, with no
 * credentials, query or fragment, returned as the origin and the path
 * without trailing slashes. Throws `AuthConfigError` naming `label`.
 */
export function checkBaseUrl(label: string, value: unknown): string {
  const url =
    typeof value === 'string' && !hasControlOrSpace(value) && URL.canParse(value)
      ? new URL(value)
      : null;

  const secure =
    url !== null &&
    (url.protocol === 'https:' || (url.protocol === 'http:' && isLoopbackHost(url.hostname)));

  // The serialised URL has a `?` only for a query and a `#` only for a fragment, even an empty one.
  if (
    !secure ||
    url.username !== '' ||
    url.password !== '' ||
    url.href.includes('?') ||
    url.href.includes('#')
  )
    throw new AuthConfigError(
      `${label} must be an https URL (plain http only on a loopback host: localhost, 127.0.0.0/8 or [::1]) without a user name, password, query, fragment, space or control character`,
    );

  return `${url.origin}${url.pathname.replace(/\/+$/u, '')}`;
}

const loopbackOrigins = new WeakMap<object, ReadonlySet<string>>();
const NONE: ReadonlySet<string> = new Set();

/**
 * Records the plain http origins among a provider's checked bases, the only
 * ones its requests and its authorization URL may use without https.
 */
export function allowLoopbackBases<T extends object>(provider: T, bases: readonly string[]): T {
  const urls = bases.map((base) => new URL(base));

  // Every base was checked by `checkBaseUrl`, so a plain http one is on a loopback host.
  loopbackOrigins.set(
    provider,
    new Set(urls.filter((url) => url.protocol === 'http:').map((url) => url.origin)),
  );

  return provider;
}

/** The plain http origins a provider was configured with; empty for every other provider. */
export function loopbackOriginsOf(provider: object): ReadonlySet<string> {
  return loopbackOrigins.get(provider) ?? NONE;
}
