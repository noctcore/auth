// A743: a refused credential copied into a log line, an audit row or an error.
//
// A door that refuses a value still sees it. If it logged what it was shown,
// wrote it into the audit row of the failure, or echoed it in the error it
// answers with, every refusal would copy a live secret into places with wider
// readers and longer lives than the token store: log pipelines, the audit
// table, error trackers, the client. A value presented at the wrong door is
// often a real one (a leaked reset link pasted into the wrong form), so the
// copy would be a working credential.
//
// Every credential of A742 is minted and presented at every door made for
// another; then every log line, every audit row and every answer and thrown
// error of the run is searched for each credential, and for its secret part
// (the longest segment of a dotted or underscored value, a code without its
// dashes). None appears.
//
// Stopped by: core/auth-core.ts (audit rows carry ids and reasons, never the
//   value), shared/describe-error.ts (a logged error is named, not quoted),
//   each door's refusal (a code and a reason, never the input); per-kind
//   checks: A154 (API keys), A173 (device logins).
// Learn: Why tokens are hashed (/auth/learn/why-tokens-are-hashed/); core attacks A154, A173, A742
import { describe, expect, it } from 'vitest';

import { DOORS, knockEverywhere, purposeWorld } from './purpose-world';

/** The strings that would give the credential away: whole, without dashes, and its secret part. */
function needles(value: string): string[] {
  const longest = value.split(/[._]/u).reduce((a, b) => (b.length > a.length ? b : a), '');

  return [value, value.replaceAll('-', ''), ...(longest.length >= 32 ? [longest] : [])];
}

const text = (value: unknown) => {
  if (value instanceof Error) return `${value.name}: ${value.message}`;

  return JSON.stringify(value) ?? String(value);
};

describe('A743: a refused credential copied into a log line, an audit row or an error', () => {
  it('appears in no log line, audit row, answer or thrown error', async () => {
    const w = await purposeWorld();
    const { credentials, knocks } = await knockEverywhere(w);

    const places = [
      ...w.lines.map((line) => ({ where: `log: ${line.message}`, text: text(line) })),
      ...w.audit.events.map((event) => ({ where: `audit: ${event.type}`, text: text(event) })),
      ...knocks.map(({ credential, door, answer, thrown }) => ({
        where: `${credential} at ${DOORS[door].name}`,
        text: `${text(answer)} ${thrown === null ? '' : text(thrown)}`,
      })),
    ];

    const leaks = Object.entries(credentials).flatMap(([name, { value }]) =>
      places
        .filter((place) => needles(value).some((needle) => place.text.includes(needle)))
        .map((place) => `${name} in ${place.where}`),
    );

    expect(leaks).toEqual([]);

    // The scan looked at something: refusals were logged or audited, and every knock answered.
    expect(w.audit.events.length).toBeGreaterThan(50);
    expect(knocks.every((knock) => knock.thrown === null)).toBe(true);
  });
});
