/**
 * A list of disposable (throwaway) email domains for `email.domainPolicy`,
 * shipped as its own entry so the core stays small: about 10,800 domains, read
 * from the disposable-email-domains project (CC0 1.0) at the commit in
 * `disposableDomainsSource`. Nothing is fetched at runtime; the list changes
 * only with a package release (`scripts/refresh-disposable-domains.ts`).
 *
 * The source lists registrable domains and means them to cover their
 * subdomains too, so deny `disposableDomainRules` (each domain and
 * `*.domain`), not the bare list:
 *
 * ```ts
 * import { disposableDomainRules } from '@noctcore/auth/disposable-domains';
 *
 * createAuth({ ...config, email: { domainPolicy: { deny: disposableDomainRules } } });
 * ```
 *
 * A list like this is always behind: new throwaway domains appear daily, and
 * it never names a provider's custom domains. It raises the cost of throwaway
 * sign-ups; it does not stop them.
 *
 * @module
 */
import { LIST, SOURCE_COMMIT, SOURCE_DATE } from './list';

/** The disposable domains as the source lists them, lowercase, sorted, no duplicates. */
export const disposableDomains: readonly string[] = Object.freeze(LIST.trim().split('\n'));

/** Every disposable domain and its subdomains (`domain`, `*.domain`), ready for `email.domainPolicy.deny`. */
export const disposableDomainRules: readonly string[] = Object.freeze(
  disposableDomains.flatMap((domain) => [domain, `*.${domain}`]),
);

/** Where the list comes from: the source, the commit read, its date, the license. */
export const disposableDomainsSource = Object.freeze({
  url: 'https://github.com/disposable-email-domains/disposable-email-domains',
  commit: SOURCE_COMMIT,
  date: SOURCE_DATE,
  license: 'CC0-1.0',
} as const);
