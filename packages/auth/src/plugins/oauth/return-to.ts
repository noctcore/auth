/**
 * The post-login destination: an app-relative path from the configured
 * allowlist, never a URL taken from a query parameter.
 *
 * A candidate must start with exactly one `/`, hold no backslash and no
 * control character (browsers read `/\evil.example` and a tab inside `//`
 * as another host), be at most 1024 characters, and have a path that equals
 * an allowed entry or starts with an entry ending in `/`. What passes is
 * returned normalised (dot segments resolved, the fragment dropped), so the
 * redirect target is always a path on the app's own origin.
 */
import { AuthConfigError } from '../../shared/errors';

const MAX_LENGTH = 1024;
// eslint-disable-next-line no-control-regex
const UNSAFE = /[\\\u0000-\u001f\u007f]/u;
/** A base no request can name, for resolving the path alone. */
const BASE = 'https://return-to.invalid';

function shapeOk(candidate: unknown): candidate is string {
  return (
    typeof candidate === 'string' &&
    candidate.length <= MAX_LENGTH &&
    candidate.startsWith('/') &&
    !candidate.startsWith('//') &&
    !UNSAFE.test(candidate)
  );
}

/** Refuses an allowlist entry or fallback that is not an app-relative path. */
export function checkAllowedPath(name: string, entry: unknown): void {
  if (!shapeOk(entry))
    throw new AuthConfigError(`${name} must be app-relative paths, such as '/settings'`);
}

/**
 * The candidate as a path on the app's origin when the allowlist takes it,
 * or null. A single leading `/` with no backslash or control character
 * cannot name another origin, so resolving against a fixed base only
 * normalises it; the normalised path is checked again for a leading `//`.
 */
export function safeReturnPath(candidate: unknown, allowed: readonly string[]): string | null {
  if (!shapeOk(candidate)) return null;

  const url = new URL(candidate, BASE);
  const path = url.pathname;

  // Dot segments can resolve `/..//evil.example` to `//evil.example`, which
  // a browser reads as another host.
  if (path.startsWith('//')) return null;

  const listed = allowed.some((entry) =>
    entry.endsWith('/') ? path.startsWith(entry) : path === entry,
  );

  return listed ? `${path}${url.search}` : null;
}
