// A151: reading an API key secret out of logs, audit rows or error answers.
//
// Logs and audit tables are read by more people, kept longer and shipped to
// more places than the key table. A library that logs the header it refused,
// puts the key in an audit row "for forensics", or echoes it in an error turns
// every log reader into a key holder.
//
// Stopped by: plugins/api-keys/create.ts (the secret exists only in the create
//   result; the audit row carries the public key id), plugins/api-keys/verify.ts
//   (refusals carry a fixed reason and the public key id; the stray-key warning
//   names only where the key was found), plugins/api-keys/runtime.ts (a failing
//   app check is logged with the error, never the request), ports/api-keys.ts
//   (only the SHA-256 is stored).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeyApp, bearer, meta } from '../api-keys/setup';

describe('A151: reading an API key secret out of logs, audit rows or error answers', () => {
  it('never puts the secret in a log line, an audit row, a stored row or a refusal', async () => {
    let failPermits = false;
    const t = apiKeyApp({ plugin: { perKey: { limit: 2, window: '1m' } } });

    t.permits.mockImplementation(() => {
      if (failPermits) throw new Error('permission service down');

      return true;
    });

    const owner = await t.user('admin');
    const created = await t.key(owner, { scopes: ['repo:read'], expiresIn: '1h' });
    const { token, key } = created;
    const secret = token.split('_')[2] ?? '';
    const answers: unknown[] = [];
    const near = `${token.slice(0, -1)}${token.endsWith('0') ? '1' : '0'}`;

    answers.push(
      await t.verify(token),
      await t.verify(near),
      await t.verify(`${token}x`),
      await t.verify(near),
      await t.verify(token),
      await t.auth.apiKeys.verify({ headers: bearer(token), url: `/x?k=${token}`, meta: meta() }),
      await t.auth.apiKeys.verify({ headers: { cookie: `k=${token}` }, meta: meta() }),
    );

    t.clock.advance(60_000);

    const verified = await t.verify(token);

    answers.push(verified);
    failPermits = true;

    if (verified.ok) answers.push(await t.auth.apiKeys.requireScope(verified.value, 'repo:read'));

    const grant = await t.auth.apiKeys.authorizeCreation({
      session: owner.session,
      name: 'CLI',
      scopes: [],
      expiresIn: '1d',
      meta: meta(),
    });

    answers.push(grant);

    if (grant.ok) {
      const redeemed = await t.auth.apiKeys.createFromGrant({
        grant: grant.value.grant,
        meta: meta(),
      });

      answers.push(
        await t.auth.apiKeys.createFromGrant({ grant: grant.value.grant, meta: meta() }),
      );

      if (redeemed.ok) answers.push(redeemed.value.key);
    }

    answers.push(await t.auth.apiKeys.list({ session: owner.session, meta: meta() }));
    await t.auth.apiKeys.revoke({ session: owner.session, id: key.id, meta: meta() });
    answers.push(await t.verify(token));
    t.clock.advance(2 * 60 * 60_000);

    const written = JSON.stringify({
      logs: t.lines,
      audit: t.audit.events,
      answers,
      stored: await t.store.listByUser(owner.userId),
    });

    expect(written).toContain(key.id);
    expect(written).not.toContain(secret);
    expect(written).not.toContain(secret.slice(0, 16));
    expect(written).not.toContain(near.split('_')[2]);
  });
});
