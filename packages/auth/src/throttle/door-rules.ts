/**
 * The rule each door counts by (`throttle.doors`): the app's rule or the
 * default, the mode it runs in, and the limit for a named client address.
 * Checked once at startup, so a bad rule fails `createAuth`, not the first
 * request at that door.
 */
import { assertWindowRule, type DoorMode, type DoorRule } from './rules';
import { assertCount, assertOneOf } from '../shared/config-checks';
import { toMilliseconds, type Duration } from '../shared/duration';
import { AuthConfigError } from '../shared/errors';
import { canonicalIpBytes } from '../shared/ip-canonical';

/** One door's rule as a request reads it. */
export interface ResolvedDoorRule {
  readonly limit: number;
  readonly window: Duration;
  readonly mode: DoorMode;
}

/** What `DoorRules` is built from. */
export interface DoorRulesInput<D extends string> {
  /** Every door's default rule. */
  readonly defaults: Readonly<Record<D, DoorRule>>;
  /** The app's rules (`throttle.doors`); a door left out or null keeps its default. */
  readonly doors: Partial<Record<D, DoorRule | null | undefined>>;
  /** The doors that take `perAddress`. */
  readonly perAddressDoors: readonly D[];
  /**
   * The throttle's per-IP key (`Throttle.ipKey`), so a `perAddress` entry
   * names the same caller the door counts.
   */
  readonly ipKey: (ip: string) => string;
}

export class DoorRules<D extends string> {
  readonly #rules = new Map<D, ResolvedDoorRule>();
  /** Per door, the limit for each named caller, under its per-IP key. */
  readonly #perAddress = new Map<D, ReadonlyMap<string, number>>();

  constructor({ defaults, doors, perAddressDoors, ipKey }: DoorRulesInput<D>) {
    // Every rule the app set is checked, under a key that names no door (a
    // misspelling, never read) too. Left out or null: nothing to check.
    for (const [door, set] of Object.entries(doors) as [D, DoorRule | null | undefined][]) {
      if (set !== undefined && set !== null) checkRule(door, set, perAddressDoors);
    }

    for (const door of Object.keys(defaults) as D[]) {
      const fallback = defaults[door];
      // Left out or null: the door reads its default.
      const set = doors[door] ?? undefined;

      const rule = set ?? fallback;

      this.#rules.set(door, {
        limit: rule.limit,
        window: rule.window,
        mode: set?.mode ?? 'enforce',
      });

      if (set?.perAddress !== undefined && set.perAddress !== null)
        this.#perAddress.set(door, perAddressLimits(door, set.perAddress, ipKey));
    }
  }

  /** The rule `door` counts `key` by: its own limit when `key` is a named address. */
  for(door: D, key: string): ResolvedDoorRule {
    // Every door has an entry: the constructor walks the defaults.
    const rule = this.#rules.get(door) as ResolvedDoorRule;
    const named = this.#perAddress.get(door)?.get(key);

    return named === undefined ? rule : { ...rule, limit: named };
  }
}

/** Refuses a rule that would never count or never refuse, or names a mode or option the door does not have. */
function checkRule<D extends string>(door: D, rule: DoorRule, perAddressDoors: readonly D[]): void {
  const name = `throttle.doors.${door}`;
  let windowMs: number;

  try {
    windowMs = toMilliseconds(rule.window);
  } catch {
    throw new AuthConfigError(`${name}.window must be a duration`);
  }

  // A door rule has no default limit to fall back on: a missing one is refused too.
  assertWindowRule(name, { limit: rule.limit ?? Number.NaN, windowMs });
  assertOneOf(`${name}.mode`, rule.mode, ['enforce', 'log']);

  if (rule.perAddress !== undefined && rule.perAddress !== null && !perAddressDoors.includes(door))
    throw new AuthConfigError(`${name}.perAddress is only for ${perAddressDoors.join(' and ')}`);
}

/**
 * The `perAddress` limits keyed by the caller each address is counted as.
 * Refuses an entry that is not an IP address or whose limit is not a count,
 * and two entries that name one caller (two addresses of one IPv6 network,
 * or two spellings of one address), since one of them would be ignored.
 */
function perAddressLimits(
  door: string,
  perAddress: Readonly<Record<string, number>>,
  ipKey: (ip: string) => string,
): ReadonlyMap<string, number> {
  const name = `throttle.doors.${door}.perAddress`;

  if (typeof perAddress !== 'object')
    throw new AuthConfigError(`${name} must map client addresses to limits`);

  const limits = new Map<string, number>();

  for (const [address, limit] of Object.entries(perAddress)) {
    if (canonicalIpBytes(address) === null)
      throw new AuthConfigError(`${name}: '${address}' is not an IP address`);

    assertCount(`${name}['${address}']`, limit ?? Number.NaN);

    const key = ipKey(address);

    if (limits.has(key))
      throw new AuthConfigError(`${name}: '${address}' names a caller another entry already names`);

    limits.set(key, limit);
  }

  return limits;
}
