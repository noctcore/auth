// A213: a plugin write for the user of a session that skips the acting-user guard.
//
// Every plugin method that takes a session and writes for its user (a key, a
// factor, a step-up proof, a link, an invitation, a member, an approval) has
// to read that session live and the account's disabled state before it writes.
// One method that forgets, today or in a plugin added later, lets a revoked
// session, or a session of a disabled account its revocation missed, write
// for the account: a factor or a key it holds once the account is opened
// again, a member it added while closed.
//
// Stopped by: core/auth-core.ts (`requireActingSession`: the session read live,
//   then the disabled state, then freshness when asked; it writes nothing), and
//   every plugin method marked `guarded` below, which reads its session through
//   it before any store write, throttle count or audit row of its own, but the
//   ones its case declares with a reason (a per-IP count every call makes, the
//   OAuth callback's one-time state and its provider identity count), checked
//   on each case's successful call. The table classifies every method of
//   every plugin under src/plugins: a new plugin or method fails this test
//   until it is classified, a method whose input has a `session` field or is
//   a session object cannot be filed as taking none (a type check; a session
//   passed under another name or a narrower shape is not caught), and a method left out of the guard is
//   listed with the reason it may act for a disabled account (it only reads,
//   or only takes away).
// Learn: Revocation races and the epoch fence (/auth/learn/revocation-races/)
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, expectTypeOf, it, vi } from 'vitest';

import type { StoredSession } from '../../src/ports/stores';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';
import { PACKAGE_DIR } from './package-dir';
import {
  CASES,
  installedFlows,
  isWrite,
  isWriteOrAudit,
  methodsOf,
  PLUGIN_KEYS,
  record,
  RULES,
  type Flows,
} from './plugin-doors';

afterEach(() => {
  vi.restoreAllMocks();
});

/** Whether one argument type is a session, or an input object with a `session`. */
type SessionArg<T> =
  T extends Omit<StoredSession, 'attributes'>
    ? true
    : T extends object
      ? 'session' extends keyof T
        ? true
        : false
      : false;

/** Whether any argument of a flows method takes a session. */
type TakesSession<F> = F extends (...args: infer P) => unknown
  ? true extends SessionArg<P[number]>
    ? true
    : false
  : false;

/** The methods of `R` classified as `K`. */
type Classified<R, K> = { [M in keyof R]: R[M] extends { readonly kind: K } ? M : never }[keyof R];

/** Methods filed as `no-session` whose input names a session, as `plugin.method`. */
type MisfiledNoSession = {
  [P in keyof typeof RULES]: {
    [M in Classified<(typeof RULES)[P], 'no-session'> & keyof Flows[P]]: TakesSession<
      Flows[P][M]
    > extends true
      ? `${P}.${M & string}`
      : never;
  }[Classified<(typeof RULES)[P], 'no-session'> & keyof Flows[P]];
}[keyof typeof RULES];

/** Methods filed as `guarded` or `allowed` whose input takes no session, as `plugin.method`. */
type MisfiledSession = {
  [P in keyof typeof RULES]: {
    [M in Classified<(typeof RULES)[P], 'guarded' | 'allowed'> & keyof Flows[P]]: TakesSession<
      Flows[P][M]
    > extends true
      ? never
      : `${P}.${M & string}`;
  }[Classified<(typeof RULES)[P], 'guarded' | 'allowed'> & keyof Flows[P]];
}[keyof typeof RULES];

const GUARDED = Object.entries(RULES).flatMap(([plugin, methods]) =>
  Object.entries(methods)
    .filter(([, rule]) => rule.kind === 'guarded')
    .map(([method]) => `${plugin}.${method}`),
);

describe('A213: a plugin write for the user of a session that skips the acting-user guard', () => {
  // workerd has no file system to list the plugin directories from.
  it.skipIf(!hasLocalFilesAndSockets)('classifies every plugin directory', () => {
    const dirs = readdirSync(join(PACKAGE_DIR, 'src/plugins'), {
      withFileTypes: true,
    })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort();

    expect(dirs).toEqual(Object.keys(PLUGIN_KEYS).sort());
  });

  it('classifies the same plugins in the key map, the rules and the installed apps', async () => {
    const flows: Record<string, unknown> = await installedFlows();
    const keys = Object.values(PLUGIN_KEYS).sort();

    expect(Object.keys(RULES).sort()).toEqual(keys);
    expect(Object.keys(flows).sort()).toEqual(keys);

    // Each plugin's flows are installed and have methods to classify.
    for (const key of keys) {
      const installed = flows[key];

      expect({ [key]: typeof installed }).toEqual({ [key]: 'object' });
      expect({ [key]: methodsOf(installed as object).length > 0 }).toEqual({ [key]: true });
    }
  });

  it('classifies every method each plugin installs', async () => {
    const flows: Record<string, object> = await installedFlows();
    const rules: Record<string, object> = RULES;

    for (const key of Object.values(PLUGIN_KEYS))
      expect({ [key]: methodsOf(flows[key] ?? {}) }).toEqual({
        [key]: Object.keys(rules[key] ?? {}).sort(),
      });
  });

  it('files a method as no-session only when its input names no session', () => {
    expectTypeOf<MisfiledNoSession>().toEqualTypeOf<never>();
    expectTypeOf<MisfiledSession>().toEqualTypeOf<never>();
  });

  it('gives every method left out of the guard its reason, and every guarded one a case', () => {
    const unexplained = Object.entries(RULES).flatMap(([plugin, methods]) =>
      Object.entries(methods)
        .filter(([, rule]) => rule.kind === 'allowed' && rule.why.trim() === '')
        .map(([method]) => `${plugin}.${method}`),
    );

    expect(unexplained).toEqual([]);

    expect(Object.keys(CASES).sort()).toEqual([...GUARDED].sort());
  });

  it.each(GUARDED)(
    '%s reads its session through the guard before its first write',
    async (name) => {
      const setup = CASES[name];

      if (!setup) throw new Error(`no case for ${name}`);

      const scenario = await setup();
      const events = record();
      const result = await scenario.call();

      // The case is a real success, so the writes it records are the ones
      // the method makes for an open account.
      expect(result).toMatchObject({ ok: true });

      const guardAt = events.indexOf(`guard:${scenario.session.id}`);

      expect(guardAt).toBeGreaterThanOrEqual(0);

      expect(events.slice(0, guardAt).filter(isWriteOrAudit)).toEqual(
        scenario.before?.events ?? [],
      );
    },
  );

  it.each(GUARDED)(
    '%s writes nothing for a session of a disabled account the revocation missed',
    async (name) => {
      const setup = CASES[name];

      if (!setup) throw new Error(`no case for ${name}`);

      const scenario = await setup();

      await scenario.disable();

      const events = record();
      const result = await scenario.call();

      expect(result).toMatchObject({
        ok: false,
        code: 'session_expired',
        reason: 'disabled_account',
      });

      // Only the writes the case declares before the guard; the refusal's
      // own audit row is not a write for the account.
      expect(events).toContain(`guard:${scenario.session.id}`);
      expect(events.filter(isWrite)).toEqual((scenario.before?.events ?? []).filter(isWrite));
    },
  );
});
