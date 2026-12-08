// Every per-IP counter keys on `throttle.ipKey(meta.ip)`, never on the address
// as written: a door that keyed on the raw text would give each spelling of
// an address, and each address of an IPv6 /64, a budget of its own (A179).
//
// This reads every source file of the core and the adapters and fails on any
// read of a request IP that is neither passed through `ipKey` (or
// `rateLimitIpKey`, a stand-in throttle's fallback) nor one of
// the uses listed below, which keep the full address on purpose (a record
// shown to people, the captcha check) or hand it to the throttle, which keys
// it itself. A new door that reads `meta.ip` must take one side or the other.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const PACKAGES = join(import.meta.dirname, '..', '..', '..');
const SOURCES = ['auth/src', 'auth-trpc/src', 'auth-nestjs/src', 'auth-nextjs/src'];

/** The reads that are not counter keys, as file and line text. */
const KEPT: readonly (readonly [string, RegExp])[] = [
  // The captcha provider checks the address its widget saw.
  ['auth/src/core/auth-core.ts', /captcha\.verify\(token, \{ ip: meta\.ip, door \}\)/u],
  // The device login record and its location, shown to the approving user.
  ['auth/src/plugins/device-code/start.ts', /^\s*ip: meta\.ip,$/u],
  ['auth/src/plugins/device-code/start.ts', /locate\(r, meta\.ip\)/u],
  ['auth/src/plugins/device-code/runtime.ts', /sameAddress: login\.ip === meta\.ip/u],
  // Mail and reset job metadata, and the session record.
  ['auth/src/ports/mail.ts', /\{ ip: meta\.ip \} : \{ ip: meta\.ip, userAgent/u],
  ['auth/src/flows/password-reset-request.ts', /^\s*ip: meta\.ip,$/u],
  ['auth/src/session/session-manager.ts', /^\s*ip: input\.meta\.ip,$/u],
  // The lockout keys the address itself (`Throttle.gateLogin`, `loginSucceeded`).
  ['auth/src/flows/login.ts', /core\.throttle\.(gateLogin|loginSucceeded)\(account, meta\.ip,/u],
  [
    'auth/src/flows/password-change.ts',
    /core\.throttle\.(gateLogin|loginSucceeded)\(account, meta\.ip,/u,
  ],
];

const READ = /\bmeta\??\.ip\b/u;
const KEYED = /\b(?:ipKey|rateLimitIpKey)\([\w.?]*meta\??\.ip\)/gu;

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);

    if (entry.isDirectory()) return files(path);

    return entry.name.endsWith('.ts') ? [path] : [];
  });
}

/** Every line that reads a request IP without keying it, as `file: text`. */
function unkeyedReads(): { file: string; text: string }[] {
  return SOURCES.flatMap((dir) => files(join(PACKAGES, dir))).flatMap((path) => {
    const file = relative(PACKAGES, path).replaceAll('\\', '/');

    return readFileSync(path, 'utf8')
      .split('\n')
      .filter((line) => !/^\s*(\*|\/\/)/u.test(line))
      .filter((line) => READ.test(line.replaceAll(KEYED, '')))
      .map((text) => ({ file, text }));
  });
}

describe('per-IP counter keys', () => {
  const reads = unkeyedReads();

  it('pass every request IP through ipKey, apart from the reads that keep it whole', () => {
    const stray = reads.filter(
      ({ file, text }) => !KEPT.some(([where, pattern]) => where === file && pattern.test(text)),
    );

    expect(stray).toEqual([]);
  });

  it('lists only reads that are still in the code', () => {
    const unused = KEPT.filter(
      ([where, pattern]) => !reads.some(({ file, text }) => file === where && pattern.test(text)),
    );

    expect(unused).toEqual([]);
  });

  it('catches a door that keys on the raw address', () => {
    const line = "  const limited = await core.rateLimit('new-door', meta.ip, meta);";

    expect(READ.test(line.replaceAll(KEYED, ''))).toBe(true);

    expect(
      READ.test(line.replace('meta.ip,', 'core.throttle.ipKey(meta.ip),').replaceAll(KEYED, '')),
    ).toBe(false);
  });
});
