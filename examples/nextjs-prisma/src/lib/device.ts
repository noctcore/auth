// A readable name for a session's user agent and a relative time for its
// last activity. Rough on purpose: enough to tell your own devices apart.
const BROWSERS: readonly [RegExp, string][] = [
  [/Edg\//u, 'Edge'],
  [/Firefox\//u, 'Firefox'],
  [/Chrome\//u, 'Chrome'],
  [/Safari\//u, 'Safari'],
];

const SYSTEMS: readonly [RegExp, string][] = [
  [/iPhone|iPad/u, 'iOS'],
  [/Android/u, 'Android'],
  [/Windows/u, 'Windows'],
  [/Mac OS X|Macintosh/u, 'macOS'],
  [/Linux/u, 'Linux'],
];

const pick = (table: readonly [RegExp, string][], text: string): string | undefined =>
  table.find(([pattern]) => pattern.test(text))?.[1];

export function deviceName(userAgent: string): string {
  const browser = pick(BROWSERS, userAgent);
  const system = pick(SYSTEMS, userAgent);

  if (browser !== undefined && system !== undefined) return `${browser} on ${system}`;

  return browser ?? system ?? 'Unknown device';
}

const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });

const STEPS: readonly [number, Intl.RelativeTimeFormatUnit][] = [
  [60, 'second'],
  [60, 'minute'],
  [24, 'hour'],
  [7, 'day'],
  [Number.POSITIVE_INFINITY, 'week'],
];

export function timeAgo(at: number, now: number): string {
  let amount = Math.round((at - now) / 1000);

  if (Math.abs(amount) < 30) return 'just now';

  for (const [size, unit] of STEPS) {
    if (Math.abs(amount) < size) return relative.format(amount, unit);

    amount = Math.round(amount / size);
  }

  return relative.format(amount, 'week');
}

const day = new Intl.DateTimeFormat('en', { day: 'numeric', month: 'short', year: 'numeric' });

/** A date as people read it: Dec 9, 2026. */
export const formatDay = (at: Date | number): string => day.format(at);
