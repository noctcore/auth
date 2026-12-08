/**
 * The form of a client IP that per-IP counters key on.
 *
 * An address has many spellings: `::1` and `0:0:0:0:0:0:0:1`, upper and
 * lower case hex, `::ffff:203.0.113.9` and `203.0.113.9`, a zone id on a
 * link-local peer. Keyed as written, each spelling would get a budget of its
 * own. And one IPv6 network is normally one customer: a home line or a
 * server gets a whole /64, so a caller who rotates addresses inside it would
 * get a fresh bucket for each. So the key is the canonical address, and an
 * IPv6 address is cut to its network prefix (a /64 by default).
 *
 * Only counter keys use this form. Audit rows, session records and the
 * session list keep the address as it was resolved.
 */
import { sha256Hex } from '../crypto/hash';
import { AuthConfigError } from '../shared/errors';
import { parseIp } from '../shared/ip-address';

/** The IPv6 prefix a per-IP counter keys on unless `throttle.ipv6Prefix` says otherwise. */
export const DEFAULT_IPV6_PREFIX = 64;

/** The narrowest network `throttle.ipv6Prefix` may group (a regional allocation). */
export const MIN_IPV6_PREFIX = 32;

/** One address: no grouping at all. */
export const MAX_IPV6_PREFIX = 128;

/** The 12 bytes in front of an IPv4 address mapped into IPv6 (`::ffff:0:0/96`). */
const MAPPED = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] as const;

/** Text before an IPv6 zone id: `fe80::1%eth0` is the address `fe80::1`. */
function withoutZone(text: string): string {
  const zone = text.indexOf('%');

  return zone > 0 && text.includes(':') ? text.slice(0, zone) : text;
}

/** The bytes of an address with an IPv4-mapped IPv6 address read as the IPv4 address it maps. */
function addressBytes(text: string): readonly number[] | null {
  const bytes = parseIp(withoutZone(text));

  if (bytes?.length === 16 && MAPPED.every((byte, i) => bytes[i] === byte)) return bytes.slice(12);

  return bytes;
}

/**
 * Sixteen bytes as RFC 5952 text: lowercase, no leading zeros, and the
 * longest run of two or more zero groups (the first, on a tie) as `::`.
 */
function formatV6(bytes: readonly number[]): string {
  const groups: string[] = [];

  for (let i = 0; i < 16; i += 2) {
    groups.push((((bytes[i] as number) << 8) | (bytes[i + 1] as number)).toString(16));
  }

  let start = -1;
  let length = 0;

  for (let i = 0; i < 8; i++) {
    let end = i;

    while (end < 8 && groups[end] === '0') end++;

    if (end - i > length) {
      start = i;
      length = end - i;
    }

    i = end;
  }

  if (length < 2) return groups.join(':');

  return `${groups.slice(0, start).join(':')}::${groups.slice(start + length).join(':')}`;
}

/** The bytes with every bit past `prefix` cleared. */
function maskTo(bytes: readonly number[], prefix: number): number[] {
  return bytes.map((byte, i) => {
    const bits = Math.min(8, Math.max(0, prefix - i * 8));

    return byte & (0xff << (8 - bits)) & 0xff;
  });
}

/**
 * One spelling for each address: IPv4 in dotted decimal, an IPv4-mapped IPv6
 * address as the IPv4 address it maps, any other IPv6 address in RFC 5952
 * form with its zone id dropped. Undefined when the text is not exactly one
 * address. Never throws.
 */
export function canonicalIp(text: string): string | undefined {
  if (typeof text !== 'string') return undefined;

  const bytes = addressBytes(text);

  if (!bytes) return undefined;

  return bytes.length === 4 ? bytes.join('.') : formatV6(bytes);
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
  const bytes = typeof ip === 'string' ? addressBytes(ip) : null;

  if (!bytes) return `?${sha256Hex(String(ip))}`;

  if (bytes.length === 4) return bytes.join('.');

  return `${formatV6(maskTo(bytes, ipv6Prefix))}/${ipv6Prefix}`;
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
