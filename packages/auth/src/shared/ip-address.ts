/**
 * Strict IPv4 and IPv6 address parsing, shared by the proxy trust checks
 * (`http/ip-ranges.ts`) and the per-IP counter keys (`throttle/ip-key.ts`).
 *
 * Parsing is strict on purpose: these strings come from configuration and
 * from headers, and a lenient parser (octal octets, zone ids, ports) is where
 * two components start disagreeing about which address a string names.
 */

/** A parsed address: 4 bytes for IPv4, 16 for IPv6. */
export type IpBytes = readonly number[];

const V4 = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/u;
const GROUP = /^[0-9a-f]{1,4}$/iu;

function parseV4(text: string): [number, number, number, number] | null {
  const match = V4.exec(text);

  if (!match) return null;

  const [, a, b, c, d] = match.map(Number) as [number, number, number, number, number];

  return a <= 255 && b <= 255 && c <= 255 && d <= 255 ? [a, b, c, d] : null;
}

/**
 * The 16-bit groups of one side of an IPv6 address. `endsAddress` is true
 * only for the part that ends the whole address: an IPv4 tail
 * ("::ffff:192.0.2.1") is allowed there and nowhere else, so "1.2.3.4::" and
 * "1:1.2.3.4::5" are refused, as Node refuses them.
 */
function parseGroups(text: string, endsAddress: boolean): number[] | null {
  if (text === '') return [];

  const parts = text.split(':');
  const out: number[] = [];

  for (const [i, part] of parts.entries()) {
    // An IPv4 tail counts as the last two groups.
    if (endsAddress && i === parts.length - 1 && part.includes('.')) {
      const v4 = parseV4(part);

      if (!v4) return null;

      const [a, b, c, d] = v4;

      out.push((a << 8) | b, (c << 8) | d);
      continue;
    }

    if (!GROUP.test(part)) return null;

    out.push(Number.parseInt(part, 16));
  }

  return out;
}

function parseV6(text: string): IpBytes | null {
  const gap = text.indexOf('::');

  // At most one "::" (":::" counts as two).
  if (gap !== text.lastIndexOf('::')) return null;

  const head = parseGroups(gap === -1 ? text : text.slice(0, gap), gap === -1);
  const tail = gap === -1 ? [] : parseGroups(text.slice(gap + 2), true);

  if (!head || !tail) return null;

  const missing = 8 - head.length - tail.length;

  if (gap === -1 ? missing !== 0 : missing < 1) return null;

  const groups = [...head, ...Array<number>(missing).fill(0), ...tail];

  return groups.flatMap((g) => [g >> 8, g & 0xff]);
}

/** The bytes of an IPv4 or IPv6 address, or null when the text is not exactly one. */
export function parseIp(text: string): IpBytes | null {
  return text.includes(':') ? parseV6(text) : parseV4(text);
}
