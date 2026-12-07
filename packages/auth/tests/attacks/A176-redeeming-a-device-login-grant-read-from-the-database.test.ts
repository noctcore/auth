// A176: redeeming a device login's API key grant read from the database.
//
// Between the approval and the poll, the approved login waits in the token
// store. If its row held the creation grant itself, anyone who reads the
// database or a backup (and can reach `createFromGrant`) could mint the key
// before the CLI does, for an owner who approved it moments ago.
//
// Stopped by: plugins/device-code/codes.ts (the grant token is derived from
//   the device code, and only its SHA-256 is kept), plugins/api-keys/create.ts
//   (`authorizeCreation` issues the grant to that hash and hands back the key
//   id alone), ports/device-logins.ts (the decision row keeps the key id),
//   plugins/device-code/poll.ts (the poll rebuilds the grant from the device
//   code it was given).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import type { StoredToken, TokenStore } from '../../src';
import { cliMeta, deviceApp } from '../device-code/setup';

const TOKEN = /^[0-9a-f]{64}$/u;
const KEY_ID = /[0-9a-f]{24}/gu;

/** Every row written to these stores from now on, as written. */
function recordRows(stores: readonly TokenStore[]): StoredToken[] {
  const rows: StoredToken[] = [];

  for (const store of stores) {
    const put = store.put.bind(store);

    store.put = async (row) => {
      rows.push(structuredClone(row));

      return put(row);
    };
  }

  return rows;
}

describe('A176: a device login grant read from the database', () => {
  it('keeps no redeemable grant in any stored row', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const rows = recordRows([t.store, t.stores.tokens]);
    const { deviceCode, userCode } = await t.start();

    expect(await t.approve(owner, userCode)).toMatchObject({ ok: true });

    // What a reader of the database holds: every hash, every value, and the
    // key ids that appear anywhere (in a purpose or a value).
    const values = rows.flatMap((row) => [row.hash, ...Object.values(row.data)]);

    const keyIds = new Set(
      rows.flatMap((row) => [row.purpose, ...values].join(' ').match(KEY_ID) ?? []),
    );

    const tokens = values.filter((value) => TOKEN.test(value));

    expect(rows.some((row) => row.purpose.startsWith('api-key-grant:'))).toBe(true);
    expect(tokens.length).toBeGreaterThan(0);

    const candidates = [
      ...values,
      ...[...keyIds].flatMap((id) => tokens.map((token) => `${id}.${token}`)),
    ];

    for (const grant of candidates)
      expect(await t.auth.apiKeys.createFromGrant({ grant, meta: cliMeta() })).toMatchObject({
        ok: false,
        code: 'invalid_token',
      });

    expect(await t.keyStore.listByUser(owner.userId)).toEqual([]);

    // The CLI, holding the device code, still gets its key.
    expect(await t.poll(deviceCode)).toMatchObject({ ok: true, value: { kind: 'api-key' } });
  });
});
