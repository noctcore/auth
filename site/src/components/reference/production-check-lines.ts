/**
 * Where each production check stands on the "Going to production" checklist
 * (start/going-to-production.mdx): the section of its line, as inline
 * Markdown for the last cell of the checks table (production-check-table.ts). The `satisfies` fails
 * the site typecheck when a check has no entry, and
 * site/scripts/production-checks.test.ts fails when a checklist line does
 * not link its check, or a check other than `auth-source` has no line.
 */
import type { ProductionCheckId } from '../../../../packages/auth/src/core/production-checks';

const under = (section: string, anchor: string) => `Checklist: [${section}](#${anchor}).`;

export const productionCheckLines = {
  'auth-source': 'Not a checklist line: it says the checks that read the config could not run.',
  'cookie-secure': under('Network and cookies', 'network-and-cookies'),
  'trusted-hops': under('Network and cookies', 'network-and-cookies'),
  'csrf-origins': under('Network and cookies', 'network-and-cookies'),
  secret: under('Secrets', 'secrets'),
  'previous-secret': under('Secrets', 'secrets'),
  'secret-distinct': under('Secrets', 'secrets'),
  'user-store': under('Stores', 'stores'),
  'session-store': under('Stores', 'stores'),
  'token-store': under('Stores', 'stores'),
  'throttle-store': under('Stores', 'stores'),
  'plugin-store': under('Stores', 'stores'),
  'password-hasher': under('Passwords and abuse limits', 'passwords-and-abuse-limits'),
  mailer: under('Mail and background work', 'mail-and-background-work'),
  'breach-check': under('Passwords and abuse limits', 'passwords-and-abuse-limits'),
  'audit-sink': under('Records', 'records'),
} satisfies Record<ProductionCheckId, string>;
