// A241: reading a secret from an account export.
//
// An export is a file that leaves the app: it is mailed, downloaded to a
// shared computer, attached to a support ticket, kept in a downloads folder.
// Anything in it is read by whoever holds the file. If it carries the
// password hash, a session's store key, a token or its hash, the TOTP seed
// or a recovery code hash, the file is a way into the account: an offline
// crack of the hash, a session cookie rebuilt from its key, a second factor
// copied to another phone.
//
// Stopped by: src/ports/account-export.ts (the document type names no
//   secret: sessions by their public handle, the second factor by whether it
//   is set up and how many codes are left, provider tokens by whether they
//   are kept, API keys by their public prefix), flows/account-export.ts
//   (every section, the plugins' and the app's hooks' included, is copied
//   field by field from the names the type declares, so a field a store or a
//   hook adds never reaches the document; audit rows lose their reason and
//   data). The walk (tests/attacks/export-walk.ts) checks the type by field
//   name and the real export of an account with every feature enrolled by
//   field name, by value shape and against every secret the stores hold for
//   it.
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { EMAIL, exportApp } from '../flows/export-setup';
import { meta, setup } from '../flows/setup';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';
import { deniedValue, walkDocument, walkType } from './export-walk';
import { PACKAGE_DIR } from './package-dir';

const LEAKY = join(PACKAGE_DIR, 'tests/attacks/export-leaky-types.ts');

describe('A241: reading a secret from an account export', () => {
  // The compiler reads the types from disk: only where files can be read.
  // A compiler run takes seconds on a loaded machine, hence the timeouts.
  it.skipIf(!hasLocalFilesAndSockets)(
    'the document type names no secret field',
    { timeout: 60_000 },
    async () => {
      const { EXPORT_TYPES, typeTrees } = await import('./export-type-tree');
      const [tree] = typeTrees(EXPORT_TYPES, ['AccountExport']);

      expect(tree && walkType(tree)).toEqual([]);
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'the type walk fails for a document type with a secret field added',
    { timeout: 60_000 },
    async () => {
      const { typeTrees } = await import('./export-type-tree');

      const names = [
        'WithPasswordHash',
        'WithSessionId',
        'WithRecoveryCodes',
        'WithAccessToken',
        'WithTotpSeed',
      ];

      expect(typeTrees(LEAKY, names).map((tree) => walkType(tree))).toEqual([
        ['$.profile.passwordHash: names password'],
        ['$.sessions[].sessionId: ends in sessionid'],
        ['$.twoFactor.recoveryCodes: ends in codes'],
        ['$.providerAccounts[].accessToken: ends in token'],
        ['$.twoFactor.factor.seed: names seed'],
      ]);
    },
  );

  it('the value walk knows each shape of secret, and passes the public values an export holds', () => {
    const shapes = [
      'f'.repeat(64),
      '$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA',
      '$scrypt$ln=17,r=8,p=1$c2FsdA$aGFzaA',
      '$2b$12$abcdefghijklmnopqrstuv',
      '$pbkdf2-sha256$600000$c2FsdA$aGFzaA',
      'plain$v1$abc',
      'otpauth://totp/Acme:ada?secret=JBSWY3DP',
      'JBSWY3DPEHPK3PXPJBSWY3DPEH',
    ];

    expect(shapes.filter((value) => deniedValue(value, []) === null)).toEqual([]);

    const publicValues = [
      'Y2FsbGVkLWEtaGFuZGxlLW5vdC1hLWtleS0xMjM0NTY',
      `acme_${'0'.repeat(24)}`,
      'accept-terms',
      EMAIL,
      'login.success',
      'JBSWY3DPEHPK3PXP',
    ];

    expect(publicValues.filter((value) => deniedValue(value, []) !== null)).toEqual([]);

    expect(deniedValue('name held-secret inside', ['held-secret'])).toBe(
      'holds a secret the stores keep',
    );
  });

  it('the export of an account with every feature enrolled holds no secret, from either door', async () => {
    const t = await exportApp();
    const account = await t.enrolledEverywhere({ pendingAction: false });
    const support = await t.auth.accounts.exportData({ userId: account.userId });
    const own = await t.auth.accounts.exportOwnData({ session: account.session, meta: meta() });

    if (support.result !== 'exported' || !own.ok) throw new Error('no export');

    // Every section is there to walk.
    expect(support.data.profile.email).toBe(EMAIL);
    expect(support.data.sessions).toHaveLength(2);
    expect(support.data.twoFactor?.trustedDevices).toHaveLength(1);
    expect(support.data.providerAccounts).toHaveLength(1);
    expect(support.data.apiKeys).toHaveLength(1);
    expect(support.data.memberships).toHaveLength(1);
    expect(support.data.invitations?.sent).toHaveLength(1);
    expect(support.data.invitations?.received).toHaveLength(1);
    expect(support.data.lock.locked).toBe(true);
    expect(support.data.audit?.events.length).toBeGreaterThan(10);

    expect(walkDocument(support.data, account.secrets)).toEqual([]);
    expect(walkDocument(own.value, account.secrets)).toEqual([]);
  });

  it('the output walk fails for an export with a secret added, by name or by value', async () => {
    const t = await exportApp();
    const account = await t.enrolledEverywhere({ pendingAction: false });
    const answer = await t.auth.accounts.exportData({ userId: account.userId });

    if (answer.result !== 'exported') throw new Error('no export');

    const { data } = answer;
    const credential = await t.stores.users.findCredentialById(account.userId);
    const [stored] = await t.stores.sessions.listByUser(account.userId);

    expect(
      walkDocument(
        { ...data, profile: { ...data.profile, passwordHash: credential?.passwordHash } },
        account.secrets,
      ),
    ).toEqual([
      '$.profile.passwordHash: names password',
      '$.profile.passwordHash: is a SHA-256 in hex',
    ]);

    // A store key under a harmless name, and a secret inside a longer value.
    const [first, ...rest] = data.sessions;

    expect(
      walkDocument(
        {
          ...data,
          sessions: [{ ...first, handle: stored?.id }, ...rest],
          profile: { ...data.profile, email: `${account.totpSecret} <${EMAIL}>` },
        },
        account.secrets,
      ),
    ).toEqual([
      '$.profile.email: holds a secret the stores keep',
      '$.sessions[0].handle: is a SHA-256 in hex',
    ]);
  });

  it('a hook that hands over whole stored rows gets only the fields the type names', async () => {
    const t = setup({
      hooks: {
        accountExport: () => ({
          twoFactor: {
            enrolled: true,
            method: 'totp',
            createdAt: 1,
            recoveryCodesLeft: 9,
            trustedDevices: [
              { createdAt: 2, expiresAt: 3, hash: 'c'.repeat(64), userId: 'u', tokenHash: 'x' },
            ],
            secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
            recoveryCodes: ['abcd-efgh'],
          } as never,
          apiKeys: [
            {
              prefix: 'acme_0123',
              name: 'CI',
              createdAt: 1,
              expiresAt: null,
              lastUsedAt: null,
              hash: 'd'.repeat(64),
              key: 'acme_0123_secret',
            } as never,
          ],
        }),
      },
    });

    const { session } = await t.signedInUser();
    const answer = await t.auth.accounts.exportData({ userId: session.userId });

    if (answer.result !== 'exported') throw new Error('no export');

    expect(walkDocument(answer.data, [])).toEqual([]);
    expect(answer.data.twoFactor?.trustedDevices).toEqual([{ createdAt: 2, expiresAt: 3 }]);

    expect(Object.keys(answer.data.apiKeys?.[0] ?? {}).sort()).toEqual([
      'createdAt',
      'expiresAt',
      'lastUsedAt',
      'name',
      'prefix',
    ]);
  });

  it('audit rows reach the export without their reason or data, even with their request data', async () => {
    const t = setup({ accounts: { export: { auditRequestMeta: 'all' } } });
    const { session } = await t.signedInUser();

    await t.audit.emit(
      {
        type: 'login.failure',
        userId: session.userId,
        reason: 'wrong_password',
        data: { tokenHash: 'e'.repeat(64) },
      },
      meta(),
    );

    const answer = await t.auth.accounts.exportData({ userId: session.userId });

    if (answer.result !== 'exported') throw new Error('no export');

    expect(answer.data.audit?.events[0]).toEqual({
      type: 'login.failure',
      at: t.clock.now(),
      ip: '203.0.113.7',
      userAgent: 'vitest',
    });

    expect(walkDocument(answer.data, [])).toEqual([]);
  });
});
