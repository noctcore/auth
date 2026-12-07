// What a failed statement lets out: never the statement, its parameters or
// the driver's message (a duplicate key's detail), only the SQLSTATE; an
// outage gets a fresh cause holding only the driver error's system fields.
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

  it('builds a fresh cause from the system fields of a failure that never reached the database', () => {
    // postgres.js decorates the error of an in-flight query with the query
    // and its parameters, a refused connection included.
    const refused = Object.assign(new Error(`connect ECONNREFUSED 127.0.0.1:1 ${HASH}`), {
      code: 'ECONNREFUSED',
      errno: -61,
      syscall: 'connect',
      address: '127.0.0.1',
      port: 1,
      query: 'update "users" set "password_hash" = $1',
      parameters: [HASH],
      args: [HASH],
      types: [25],
    });

    const clean = withoutStatement(
      new DrizzleQueryError('select 1', [HASH], refused),
      'session store',
      'lookup',
    );

    expect(clean.message).toBe(
      'Drizzle session store: the lookup failed before the database answered',
    );

    const cause = clean.cause as Error & Record<string, unknown>;

    expect(cause).not.toBe(refused);
    expect(cause.name).toBe('DrizzleDriverError');
    expect(cause.message).toBe('connect ECONNREFUSED 127.0.0.1:1');

    expect(Object.getOwnPropertyNames(cause).sort()).toEqual(
      ['address', 'code', 'errno', 'message', 'name', 'port', 'stack', 'syscall'].sort(),
    );

    expect(JSON.stringify([cause.stack, clean.stack, Object.entries(cause)])).not.toContain(HASH);
  });

  it('never keeps a driver error, nor a field that is free text', () => {
    const outage = new Error(`socket hang up ${HASH}`);
    const clean = withoutStatement(outage, 'token store', 'consume');

    expect(clean).not.toBe(outage);
    expect(clean.name).toBe('DrizzleAuthStoreError');
    expect((clean.cause as Error).message).toBe('the driver error had no code');

    const odd = withoutStatement(
      Object.assign(new Error('x'), { code: `E ${HASH}`, syscall: { HASH } }),
      'token store',
      'consume',
    );

    expect(Object.getOwnPropertyNames(odd.cause)).not.toContain('code');
    expect(Object.getOwnPropertyNames(odd.cause)).not.toContain('syscall');

    const noPort = withoutStatement(
      Object.assign(new Error('x'), {
        code: 'ENOTFOUND',
        syscall: 'getaddrinfo',
        address: 'db.internal',
      }),
      'token store',
      'consume',
    );

    expect((noPort.cause as Error).message).toBe('getaddrinfo ENOTFOUND db.internal');

    expect(withoutStatement('not an error', 'token store', 'consume').name).toBe(
      'DrizzleAuthStoreError',
    );
  });

  it('takes no errno name for a SQLSTATE', () => {
    for (const code of ['EPIPE', 'EBADF', 'EPERM', 'ENOENT', 'EXDEV'])
      expect(sqlState(Object.assign(new Error('x'), { code }))).toBeUndefined();

    // A system error names its syscall, whatever its code looks like.
    expect(sqlState(Object.assign(new Error('x'), { code: '23505', syscall: 'read' }))).toBe(
      undefined,
    );

    for (const code of ['23505', '40001', '22P02', 'P0001', 'XX000', 'HV00B'])
      expect(sqlState(Object.assign(new Error('x'), { code }))).toBe(code);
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
