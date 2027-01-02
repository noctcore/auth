/**
 * AuditSink conformance: the read back (`forUser`) the account export relies
 * on. A user's rows come back newest first and only that user's, a page at a
 * time, and walking every page answers each row once. A sink without
 * `forUser` gets no cases: writing is all the core asks of it.
 *
 * Guide: Build, "Writing a store adapter".
 */
import assert from 'node:assert/strict';
import type { AuditRecord, AuditSink } from '../../ports/audit';
import { uniqueId, type ConformanceCase } from '../harness';

/** Writes `count` rows for the user, numbered in `data.n` from 1, oldest first. */
async function write(sink: AuditSink, userId: string, count: number): Promise<void> {
  for (let n = 1; n <= count; n++)
    await sink.emit(
      { type: 'login.success', userId, data: { n } },
      { ip: '203.0.113.7', userAgent: 'conformance' },
    );
}

const numbers = (records: readonly AuditRecord[]) => records.map((row) => row.data?.['n']);

export function auditSinkConformance(sink: AuditSink): ConformanceCase[] {
  const forUser = sink.forUser?.bind(sink);

  if (!forUser) return [];

  return [
    {
      name: "reads a user's rows back newest first, with the type, a time, and nobody else's",
      async run() {
        const userId = uniqueId('user');
        const other = uniqueId('user');

        assert.deepEqual(await forUser({ userId, limit: 10 }), { records: [], next: null });

        await write(sink, userId, 2);
        await write(sink, other, 1);
        await write(sink, userId, 1);

        const page = await forUser({ userId, limit: 10 });

        assert.equal(page.next, null);
        assert.deepEqual(numbers(page.records), [1, 2, 1]);

        for (const row of page.records) {
          assert.equal(row.userId, userId);
          assert.equal(row.type, 'login.success');
          assert.equal(typeof row.at, 'number');
          assert.ok(Number.isFinite(row.at));
        }
      },
    },
    {
      name: "walks a user's rows a page at a time, each row once, and ends with a null cursor",
      async run() {
        const userId = uniqueId('user');

        await write(sink, userId, 5);
        await write(sink, uniqueId('user'), 3);

        const seen: unknown[] = [];
        let cursor: string | undefined;
        let pages = 0;

        do {
          const page = await forUser({
            userId,
            limit: 2,
            ...(cursor === undefined ? {} : { cursor }),
          });

          assert.ok(page.records.length <= 2);

          seen.push(...numbers(page.records));
          cursor = page.next ?? undefined;
          pages++;
        } while (cursor !== undefined && pages < 10);

        assert.equal(cursor, undefined);
        assert.deepEqual(seen, [5, 4, 3, 2, 1]);
      },
    },
  ];
}
