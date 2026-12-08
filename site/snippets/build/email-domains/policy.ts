import type { EmailDomainDecider, EmailDomainPolicy } from '@noctcore/auth';
import { disposableDomainRules } from '@noctcore/auth/disposable-domains';

/**
 * Throwaway mail services out, plus a domain denied after an incident. The
 * shipped list names registrable domains; `disposableDomainRules` adds a
 * `*.` rule for each, so their subdomains are denied too.
 */
export const noThrowaways: EmailDomainPolicy = {
  deny: [...disposableDomainRules, 'spam-wave.example', '*.spam-wave.example'],
};

/** An internal tool: only the company's own domains, minus one subdomain. */
export const companyOnly: EmailDomainPolicy = {
  allow: ['acme.com', '*.acme.com', 'acme.co.uk'],
  deny: ['contractors.acme.com'],
};

/**
 * Your own decision, from a set you keep up to date in memory. It must answer
 * at once: a throw, a Promise or any other answer denies the address.
 */
const blocked = new Set<string>(['spam-wave.example']);

export const fromYourList: EmailDomainDecider = (domain) =>
  blocked.has(domain) ? 'deny' : 'allow';
