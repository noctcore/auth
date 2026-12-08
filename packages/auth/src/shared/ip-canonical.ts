/**
 * One spelling for each IP address.
 *
 * An address has many spellings: `::1` and `0:0:0:0:0:0:0:1`, upper and
 * lower case hex, `::ffff:203.0.113.9` and `203.0.113.9`, a zone id on a
 * link-local peer. Anything that compares or counts addresses reads them in
 * this form, so two spellings of one address are never told apart: the
 * per-IP counter keys (`throttle/ip-key.ts`) and the device login's
 * same-address check.
 */
import { parseIp, type IpBytes } from './ip-address';

/** The 12 bytes in front of an IPv4 address mapped into IPv6 (`::ffff:0:0/96`). */
const MAPPED = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] as const;

/** Text before an IPv6 zone id: `fe80::1%eth0` is the address `fe80::1`. */
function withoutZone(text: string): string {
  const zone = text.indexOf('%');

  return zone > 0 && text.includes(':') ? text.slice(0, zone) : text;
}

/**
 * The bytes of an address, its zone id dropped and an IPv4-mapped IPv6
 * address read as the IPv4 address it maps; null when the text is not
 * exactly one address.
 */
export function canonicalIpBytes(text: string): IpBytes | null {
  const bytes = parseIp(withoutZone(text));

  if (bytes?.length === 16 && MAPPED.every((byte, i) => bytes[i] === byte)) return bytes.slice(12);

  return bytes;
}

/**
 * Sixteen bytes as RFC 5952 text: lowercase, no leading zeros, and the
 * longest run of two or more zero groups (the first, on a tie) as `::`.
 */
export function formatIpv6(bytes: IpBytes): string {
  const groups: string[] = [];

  for (let i = 0; i < 16; i += 2) {
    groups.push((((bytes[i] as number) << 8) | (bytes[i + 1] as number)).toString(16));
  }

  let start = 0;
  let length = 0;
  let run = 0;

  for (const [i, group] of groups.entries()) {
    run = group === '0' ? run + 1 : 0;

    if (run > length) {
      length = run;
      start = i - run + 1;
    }
  }

  if (length < 2) return groups.join(':');

  return `${groups.slice(0, start).join(':')}::${groups.slice(start + length).join(':')}`;
}

/**
 * One spelling for each address: IPv4 in dotted decimal, an IPv4-mapped IPv6
 * address as the IPv4 address it maps, any other IPv6 address in RFC 5952
 * form with its zone id dropped. Undefined when the text is not exactly one
 * address. Never throws.
 */
export function canonicalIp(text: string): string | undefined {
  if (typeof text !== 'string') return undefined;

  const bytes = canonicalIpBytes(text);

  if (!bytes) return undefined;

  return bytes.length === 4 ? bytes.join('.') : formatIpv6(bytes);
}

/**
 * Whether two texts name the same address in any spelling (no network
 * grouping). Text that is not an address matches only the same text.
 */
export function sameIp(a: string, b: string): boolean {
  return (canonicalIp(a) ?? a) === (canonicalIp(b) ?? b);
}
