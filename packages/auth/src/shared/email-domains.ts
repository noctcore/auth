/**
 * Which domains may bring an address in. One decision, made once and the same
 * at every door that introduces an address to an account: sign-up, an email
 * change request, creating an invitation, accepting one (into an account or by
 * signing up) and a first sign-in through an OAuth provider. Signing in, a
 * password reset and everything else an existing address does are not doors:
 * an account whose domain is denied later keeps working.
 *
 * The decision reads the domain of the address AFTER the configured
 * `email.normalize` policy, then compares it in one canonical spelling
 * (lowercase ASCII, punycode for a Unicode label, ideographic and fullwidth
 * full stops read as dots, no trailing dots; `canonicalDomain`), so
 * `Example.COM` and `example.com`, a Unicode spelling and its punycode, and
 * `example.com。` are one domain even under a custom normaliser that keeps
 * case or accepts both IDN forms. A domain with no such spelling (the URL
 * parser refuses it, or a label is empty) is refused by every policy. The
 * rule entries go through the same normaliser at startup, then the same
 * canonical spelling, and an entry with no such spelling is refused there.
 *
 * Rule syntax (`allow` and `deny` entries):
 *
 * - `example.com` matches that domain only, never a subdomain.
 * - `*.example.com` matches every subdomain of `example.com`, at any depth
 *   (`mail.example.com`, `a.b.example.com`), never `example.com` itself:
 *   list both to cover both. `*.` is the only wildcard, and only in front.
 *
 * Matching is by whole labels: `evilexample.com` is not a subdomain of
 * `example.com`, and `example.com.evil.net` is not `example.com`.
 *
 * Guide: Build, "Email domains".
 */
import {
  isCustomPolicy,
  type EmailVerdict,
  type NormalizedEmail,
  type ResolvedEmailNormalizer,
} from './email';
import { errorClassName } from './describe-error';
import { AuthConfigError } from './errors';
import { decodePunycode } from './punycode';

/** What a domain policy function answers for a domain. */
export type EmailDomainDecision = 'allow' | 'deny';

/**
 * Decides a domain yourself. Gets the domain of the normalised address in one
 * canonical spelling, whatever `email.normalize` kept: lowercase, without
 * trailing dots, and in its ASCII (punycode) form, so a Unicode domain arrives
 * as `xn--bcher-kva.de`, never `bücher.de` (decode it yourself if you
 * need the Unicode form). The ideographic, fullwidth and halfwidth full stops
 * count as dots and trailing dots are removed, so `evil.com。` arrives as
 * `evil.com`. A domain the URL parser refuses or reads as more than a host, a
 * domain with nothing left once its dots are removed and one with an empty
 * label are denied without asking. It must answer `'allow'` or `'deny'` synchronously. A throw
 * or any other answer (a Promise included) denies the address and is logged
 * with a fixed message, never the domain.
 */
export type EmailDomainDecider = (domain: string) => EmailDomainDecision;

/**
 * Lists of domain rules (see the rule syntax above). With `allow`, only a
 * domain that matches it gets in; `deny` wins over `allow`.
 */
export interface EmailDomainRules {
  readonly allow?: readonly string[];
  readonly deny?: readonly string[];
}

/** `email.domainPolicy`: rule lists, or a function that decides. */
export type EmailDomainPolicy = EmailDomainRules | EmailDomainDecider;

/** The policy `createAuth` resolved: true when the address's domain may come in. */
export type ResolvedEmailDomainPolicy = (email: NormalizedEmail) => boolean;

/** Hears about a policy function that throws or answers something else. */
export type EmailDomainPolicyErrorHandler = (
  message: string,
  details?: { readonly errorName: string },
) => void;

const WILDCARD = '*.';
// The mailbox every host must have (RFC 5321), so a normaliser that checks
// the local part has no reason to refuse the probe address.
const PROBE_LOCAL = 'postmaster';
// The label put in front of a wildcard entry, so `*.com` is probed as a host
// name (`a.com`) rather than a bare top-level domain no policy accepts.
const PROBE_LABEL = 'a.';
const KEYS: ReadonlySet<string> = new Set(['allow', 'deny']);
// What the URL parser reads as more than a host, or strips without a word.
const NOT_HOST = /[\p{Cc}\p{White_Space}/\\?#:@%[\]]/u;

/**
 * The domain of a normalised address, without trailing dots. Every built-in
 * policy refuses a trailing dot already; a custom normaliser could keep one,
 * and `example.com.` names the same host as `example.com`.
 */
function domainOf(email: string): string {
  return email.slice(email.lastIndexOf('@') + 1).replace(/\.+$/u, '');
}

// The full stops UTS 46 maps to `.`: ideographic, fullwidth, halfwidth.
const FOREIGN_FULL_STOP = /[\u3002\uFF0E\uFF61]/gu;

/**
 * The one spelling a domain is compared and decided in, whatever the
 * normaliser kept, or null when it has none. A custom `email.normalize` may
 * keep a domain's case or accept both IDN spellings; both sides (rule entries
 * and addresses) go through this, so `EVIL.com`, `evil.com`, `BÜCHER.de`,
 * `bücher.de` and `xn--bcher-kva.de` each match one rule.
 *
 * In order: A to Z lowercased and the ideographic, fullwidth and halfwidth
 * full stops (`。`, `．`, `｡`) turned into `.`, then the URL parser's ASCII
 * (punycode) form, which also folds Unicode case, maps a Unicode label to its
 * `xn--` label and drops ignorable characters such as a soft hyphen, then
 * without trailing dots (stripped after the conversion, since `evil.com.`
 * followed by U+00AD only ends in a dot once converted).
 *
 * Null, refused by every policy: a name the URL parser refuses or would read
 * as more than a host (a bidi or joiner failure, a `%`; a malformed `xn--` label
 * on runtimes whose parser refuses it, while workerd reads it as a label),
 * since its labels cannot be told apart reliably; a domain with nothing left
 * once its trailing dots are removed; and an empty label anywhere
 * (`.evil.com`, `evil..com`).
 */
function canonicalDomain(domain: string): string | null {
  const name = domain.replace(/[A-Z]/gu, (c) => c.toLowerCase()).replace(FOREIGN_FULL_STOP, '.');

  if (NOT_HOST.test(name)) return null;

  let host: string;

  try {
    host = new URL(`http://${name}/`).hostname.replace(/\.+$/u, '');
  } catch {
    return null;
  }

  return host.split('.').includes('') ? null : host;
}

/** Exact domains, and the parents whose every subdomain matches. */
interface RuleSet {
  readonly exact: ReadonlySet<string>;
  readonly below: ReadonlySet<string>;
}

function matches(rules: RuleSet, domain: string): boolean {
  if (rules.exact.has(domain)) return true;

  // Every parent, whole labels only: `a.b.example.com` checks `b.example.com`,
  // `example.com` and `com`.
  for (let dot = domain.indexOf('.'); dot !== -1; dot = domain.indexOf('.', dot + 1))
    if (rules.below.has(domain.slice(dot + 1))) return true;

  return false;
}

/**
 * The ASCII (punycode) form of a host name. A name the URL parser would read
 * as more than a host (credentials, a port, a path, whitespace it strips) is
 * returned as it is, for the normaliser to judge: `a@example.com` or
 * `exa\tmple.com` must not become `example.com` here.
 */
function asciiForm(name: string): string {
  if (NOT_HOST.test(name)) return name;

  try {
    return new URL(`http://${name}/`).hostname;
  } catch {
    return name;
  }
}

/** Every `xn--` label decoded to its Unicode form (a label that does not decode is kept). */
function unicodeForm(name: string): string {
  return name
    .split('.')
    .map((label) =>
      label.toLowerCase().startsWith('xn--') ? (decodePunycode(label.slice(4)) ?? label) : label,
    )
    .join('.');
}

/**
 * The domain an entry names, as the normaliser spells it. The entry is tried
 * as typed, then in its punycode form, then in its Unicode form, so a rule
 * written either way matches the one form the policy stores (punycode under
 * `standard` and `ascii`, Unicode under `unicode`).
 */
function resolveEntry(
  emails: ResolvedEmailNormalizer,
  key: string,
  entry: unknown,
): { readonly below: boolean; readonly domain: string } {
  if (typeof entry !== 'string')
    throw new AuthConfigError(`email.domainPolicy.${key} must list domains as strings`);

  const below = entry.startsWith(WILDCARD);
  const name = below ? entry.slice(WILDCARD.length) : entry;

  for (const spelling of [name, asciiForm(name), unicodeForm(name)]) {
    const verdict: EmailVerdict = emails(`${PROBE_LOCAL}@${below ? PROBE_LABEL : ''}${spelling}`);

    if (!verdict.ok) continue;

    const domain = domainOf(verdict.email);

    if (!below) return { below, domain };
    if (domain.startsWith(PROBE_LABEL)) return { below, domain: domain.slice(PROBE_LABEL.length) };
  }

  throw new AuthConfigError(
    `email.domainPolicy.${key} has an entry that is not a domain email.normalize accepts: ${JSON.stringify(entry)} (write a host name such as example.com, or *.example.com for its subdomains)`,
  );
}

function resolveRules(
  emails: ResolvedEmailNormalizer,
  key: string,
  entries: readonly unknown[],
): RuleSet {
  const exact = new Set<string>();
  const below = new Set<string>();

  for (const entry of entries) {
    const rule = resolveEntry(emails, key, entry);

    const domain = canonicalDomain(rule.domain);

    if (domain === null)
      throw new AuthConfigError(
        `email.domainPolicy.${key} has an entry the URL parser does not read as a host name, or with an empty label: ${JSON.stringify(entry)}`,
      );

    (rule.below ? below : exact).add(domain);
  }

  return { exact, below };
}

/** A resolved list, with a copy of its entries when the list could still change. */
interface CachedRules {
  readonly entries?: readonly unknown[];
  readonly rules: RuleSet;
}

// Per rule array, then per normaliser; weak on both.
const cache = new WeakMap<readonly unknown[], WeakMap<ResolvedEmailNormalizer, CachedRules>>();

/**
 * A frozen array of own data properties, iterated by the array iterator:
 * every later read gives the same entries. Frozen alone is not enough, since
 * a getter or an own iterator can still answer differently.
 */
function cannotChange(list: readonly unknown[]): boolean {
  if (!Object.isFrozen(list)) return false;
  if (Reflect.get(list, Symbol.iterator) !== Reflect.get(Array.prototype, Symbol.iterator))
    return false;

  for (let index = 0; index < list.length; index += 1) {
    const property = Object.getOwnPropertyDescriptor(list, index);

    if (!property || !('value' in property)) return false;
  }

  return true;
}

function sameEntries(a: readonly unknown[], b: readonly unknown[]): boolean {
  return a.length === b.length && a.every((entry, index) => entry === b[index]);
}

/**
 * The rule set of one list, resolved once for each pair of rule array and
 * built-in normaliser: `disposableDomainRules` is over 20,000 entries. The
 * array need not be frozen: the entries of a list that could change are
 * copied and compared, so a changed one is resolved again; one that cannot
 * change (`cannotChange`) is neither. The rules of a long-lived list stay
 * cached for the life of the process, at most one set for each built-in
 * policy. A custom `email.normalize` is wrapped anew by every `createAuth`,
 * so nothing is stored for it. A list that is refused is not cached.
 */
function ruleSet(emails: ResolvedEmailNormalizer, key: string, list: unknown): RuleSet {
  if (!Array.isArray(list))
    throw new AuthConfigError(`email.domainPolicy.${key} must be an array of domains`);

  const rulesList = list as readonly unknown[];

  if (isCustomPolicy(emails)) return resolveRules(emails, key, rulesList);

  const byNormalizer = cache.get(rulesList) ?? new WeakMap<ResolvedEmailNormalizer, CachedRules>();
  const hit = byNormalizer.get(emails);

  if (hit && !hit.entries) return hit.rules;

  const fixed = cannotChange(rulesList);
  const entries = fixed ? rulesList : [...rulesList];

  if (hit?.entries && sameEntries(hit.entries, entries)) return hit.rules;

  const rules = resolveRules(emails, key, entries);
  const cached = fixed ? { rules } : { entries, rules };

  cache.set(rulesList, byNormalizer.set(emails, cached));

  return rules;
}

function deciderPolicy(
  decide: EmailDomainDecider,
  onError: EmailDomainPolicyErrorHandler,
): ResolvedEmailDomainPolicy {
  return (email) => {
    try {
      const domain = canonicalDomain(domainOf(email));

      if (domain === null) return false;

      const decision: unknown = decide(domain);

      if (decision === 'allow') return true;

      if (decision !== 'deny')
        onError("email.domainPolicy returned neither 'allow' nor 'deny'; refusing the address");

      return false;
    } catch (error) {
      onError('email.domainPolicy threw; refusing the address', {
        errorName: errorClassName(error),
      });

      return false;
    }
  };
}

const allowEvery: ResolvedEmailDomainPolicy = () => true;

/**
 * Resolves `email.domainPolicy` against the resolved normaliser. Throws
 * `AuthConfigError` for a value that is neither rule lists nor a function, an
 * unknown key, an empty `allow` (it would refuse every address: leave it out
 * to allow every domain), and an entry the normaliser does not accept as a
 * domain in any spelling. `onError` hears about a function that throws or
 * answers something else: a fixed message and at most the error's class name.
 */
export function resolveEmailDomainPolicy(
  option: EmailDomainPolicy | undefined,
  emails: ResolvedEmailNormalizer,
  onError: EmailDomainPolicyErrorHandler,
): ResolvedEmailDomainPolicy {
  if (option === undefined) return allowEvery;

  if (typeof option === 'function') return deciderPolicy(option, onError);

  if (typeof option !== 'object' || option === null || Array.isArray(option))
    throw new AuthConfigError(
      'email.domainPolicy must be { allow?, deny? } lists of domains or a function',
    );

  for (const key of Object.keys(option))
    if (!KEYS.has(key))
      throw new AuthConfigError(
        `email.domainPolicy has an unknown key ${JSON.stringify(key)}: use allow or deny`,
      );

  if (Array.isArray(option.allow) && option.allow.length === 0)
    throw new AuthConfigError(
      'email.domainPolicy.allow is empty, which refuses every address: leave it out to allow every domain',
    );

  const allow = option.allow === undefined ? null : ruleSet(emails, 'allow', option.allow);
  const deny = option.deny === undefined ? null : ruleSet(emails, 'deny', option.deny);

  return (email) => {
    const domain = canonicalDomain(domainOf(email));

    if (domain === null || (deny && matches(deny, domain))) return false;

    return allow ? matches(allow, domain) : true;
  };
}
