/**
 * The form of a client IP that per-IP counters key on.
 *
 * Keyed as written, each spelling of an address (`shared/ip-canonical.ts`)
 * would get a budget of its own. And one IPv6 network is normally one
 * customer: a home line or a server gets a whole /64, so a caller who rotates
 * addresses inside it would get a fresh bucket for each. So the key is the canonical address, and an
 * IPv6 address is cut to its network prefix (a /64 by default).
 *
 * Only counter keys use this form. Audit rows, session records and the
 * session list keep the address as it was resolved.
 */
import { sha256Hex } from '../crypto/hash';
import { AuthConfigError } from '../shared/errors';
import { canonicalIpBytes, formatIpv6 } from '../shared/ip-canonical';

/** The IPv6 prefix a per-IP counter keys on unless `throttle.ipv6Prefix` says otherwise. */
export const DEFAULT_IPV6_PREFIX = 64;

/** The narrowest network `throttle.ipv6Prefix` may group (a regional allocation). */
export const MIN_IPV6_PREFIX = 32;

/** One address: no grouping at all. */
export const MAX_IPV6_PREFIX = 128;

/** The bytes with every bit past `prefix` cleared. */
function maskTo(bytes: readonly number[], prefix: number): number[] {
  return bytes.map((byte, i) => {
    const bits = Math.min(8, Math.max(0, prefix - i * 8));

    return byte & (0xff << (8 - bits)) & 0xff;
  });
}

/**
 * The key a per-IP counter uses for a client address: the canonical IPv4
 * address, or the IPv6 network the address is in, cut to `ipv6Prefix` bits
 * and written `network/prefix`. Every per-IP rate limit and the lockout's
 * per-account-and-IP budget key on this, never on the address as written.
 *
 * Text that is not an address (an adapter's `unknown`, a value an app passed
 * itself) is keyed on a hash of the text, in a namespace no address can
 * reach: it never throws, never shares a bucket with a real address, and
 * two different junk values never share one either, so one caller cannot
 * fill a bucket that every malformed request falls into.
 */
export function rateLimitIpKey(ip: string, ipv6Prefix: number = DEFAULT_IPV6_PREFIX): string {
  const bytes = typeof ip === 'string' ? canonicalIpBytes(ip) : null;

  if (!bytes) return `?${sha256Hex(String(ip))}`;

  if (bytes.length === 4) return bytes.join('.');

  return `${formatIpv6(maskTo(bytes, ipv6Prefix))}/${ipv6Prefix}`;
}

/**
 * Checks `throttle.ipv6Prefix` at boot: a whole number of bits from
 * `MIN_IPV6_PREFIX` to `MAX_IPV6_PREFIX`, or the default when left out.
 */
export function resolveIpv6Prefix(value: number | undefined | null): number {
  if (value === undefined || value === null) return DEFAULT_IPV6_PREFIX;

  if (!Number.isSafeInteger(value) || value < MIN_IPV6_PREFIX || value > MAX_IPV6_PREFIX) {
    throw new AuthConfigError(
      `throttle.ipv6Prefix must be a whole number of bits from ${MIN_IPV6_PREFIX} to ${MAX_IPV6_PREFIX}`,
    );
  }

  return value;
}
