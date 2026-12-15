import type { AuthMailEvent } from '@noctcore/auth';
import { MAIL_EVENTS, type MailTemplates } from '@noctcore/auth/messages';

// The defaults are a starting point: copy them into your own templates, one
// map per language, each checked by `satisfies MailTemplates` so a new event
// type fails the build until it has a template.
const en = MAIL_EVENTS satisfies MailTemplates;

/** A field as text: dates in the reader's language, an absent field as empty. */
function text(value: unknown, locale: string): string {
  if (value instanceof Date) return value.toLocaleString(locale, { timeZone: 'UTC' });
  if (value === undefined || value === null) return '';

  return String(value);
}

/**
 * Fills `{field}` from the event. Plain text only: escape every field before
 * it goes into an HTML mail.
 */
function fill(template: string, event: AuthMailEvent, locale: string): string {
  const fields = event as unknown as Record<string, unknown>;

  return template.replace(/\{(\w+)\}/gu, (_, name: string) => text(fields[name], locale));
}

export function renderDefault(
  event: AuthMailEvent,
  locale = 'en',
): { subject: string; text: string } {
  const template = en[event.type];

  return { subject: template.subject, text: fill(template.body, event, locale) };
}
