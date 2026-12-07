// What a failed statement lets out: never the statement, its parameters or
// the driver's message (a duplicate key's detail), only the SQLSTATE; an
// outage keeps its driver error as the cause.
import { DrizzleQueryError } from 'drizzle-orm';
import { describe, expect, it } from 'vitest';
import { guarded, sqlState, withoutStatement } from '../src/errors';

const HASH = '$argon2id$v=19$m=19456,t=2,p=1$secret-salt$secret-hash';

function driverError(code: string): Error {
  return Object.assign(new Error(`duplicate key value violates unique constraint`), {
    code,
    detail: 'Key (email)=(victim@example.com) already exists.',
  });
}

describe('the store error mapping', () => {
  it('finds the SQLSTATE on the error or on the driver error Drizzle wrapped', () => {
    expect(sqlState(driverError('23505'))).toBe('23505');
    expect(sqlState(new DrizzleQueryError('update', [HASH], driverError('23505')))).toBe('23505');
    expect(sqlState(Object.assign(new Error('x'), { code: 'ECONNREFUSED' }))).toBeUndefined();
    expect(sqlState('23505')).toBeUndefined();
    expect(sqlState(null)).toBeUndefined();
    expect(sqlState(new Error('no code'))).toBeUndefined();

    // Three levels deep at most: an error is not walked for ever.
    const deep = new Error('a', {
      cause: new Error('b', { cause: new Error('c', { cause: driverError('23505') }) }),
    });

    expect(sqlState(deep)).toBeUndefined();
    expect(sqlState(deep.cause)).toBe('23505');
  });

  it('rethrows a refused statement with the SQLSTATE only: no statement, no parameters, no detail', () => {
    const failed = new DrizzleQueryError(
      'update "users" set "password_hash" = $1',
      [HASH, 'victim@example.com'],
      driverError('23514'),
    );

    const clean = withoutStatement(failed, 'user store', 'password hash write') as Error & {
      code?: string;
    };

    expect(clean.name).toBe('DrizzleAuthStoreError');
    expect(clean.code).toBe('23514');
    expect(clean.message).toContain('SQLSTATE 23514');

    const everything = JSON.stringify({
      message: clean.message,
      stack: clean.stack,
      cause: String(clean.cause),
      own: Object.entries(clean),
    });

    for (const leak of [HASH, 'victim@example.com', 'password_hash', 'duplicate key'])
      expect(everything).not.toContain(leak);
  });

  it('keeps the driver error of a statement that never reached the database, without the statement', () => {
    const refused = Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:1'), {
      code: 'ECONNREFUSED',
    });

    const clean = withoutStatement(
      new DrizzleQueryError('select 1', [HASH], refused),
      'session store',
      'lookup',
    ) as Error;

    expect(clean.message).toBe(
      'Drizzle session store: the lookup failed before the database answered',
    );

    expect(clean.cause).toBe(refused);
    expect(clean.message).not.toContain(HASH);
  });

  it('lets anything else through as it is', () => {
    const outage = new Error('socket hang up');

    expect(withoutStatement(outage, 'token store', 'consume')).toBe(outage);
  });

  it('runs a statement and maps its failure', async () => {
    await expect(guarded('token store', 'consume', () => Promise.resolve(1))).resolves.toBe(1);

    await expect(
      guarded('token store', 'consume', () =>
        Promise.reject(new DrizzleQueryError('delete', [HASH], driverError('40001'))),
      ),
    ).rejects.toMatchObject({ name: 'DrizzleAuthStoreError', code: '40001' });
  });
});
