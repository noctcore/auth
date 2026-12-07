// The package's migrations against a real PostgreSQL: they build exactly the
// tables the Drizzle definitions describe (columns, types, NOT NULL, keys and
// indexes), their rollbacks remove them, and applying them again restores them.
import { sql } from 'drizzle-orm';
import { getTableConfig } from 'drizzle-orm/pg-core';
import { afterAll, describe, expect, it } from 'vitest';
import {
  authCounters,
  authProviderAccountOwners,
  authProviderAccounts,
  authSessionEpochs,
  authSessions,
  authTokens,
  checkMigrationSql,
} from '../src';
import { databaseUrl, nodePostgres, rowsOf, runSqlFile, SCHEMA } from './support/database';
import { MIGRATION_DOWN, MIGRATION_UP } from './support/global-setup';

const TABLES = [
  authTokens,
  authSessions,
  authSessionEpochs,
  authCounters,
  authProviderAccounts,
  authProviderAccountOwners,
];

/** A type as drizzle names it and as format_type prints it, spelled alike. */
const typeName = (type: string) => type.replace(/\s+\(/gu, '(').toLowerCase();

describe.skipIf(!databaseUrl)('the auth-drizzle migration on postgres', () => {
  const open = nodePostgres();

  afterAll(async () => {
    await open.close();
  });

  const { db } = open;

  async function columnsOf(table: string) {
    return rowsOf<{ name: string; type: string; notNull: boolean }>(
      db.execute(sql`
        SELECT a.attname AS "name", format_type(a.atttypid, a.atttypmod) AS "type",
               a.attnotnull AS "notNull"
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ${SCHEMA} AND c.relname = ${table} AND a.attnum > 0 AND NOT a.attisdropped
        ORDER BY a.attnum`),
    );
  }

  async function indexesOf(table: string) {
    const rows = await rowsOf<{ name: string }>(
      db.execute(sql`
        SELECT indexname AS "name" FROM pg_indexes
        WHERE schemaname = ${SCHEMA} AND tablename = ${table} ORDER BY indexname`),
    );

    return rows.map((r) => r.name);
  }

  async function tablesPresent() {
    const rows = await rowsOf<{ name: string }>(
      db.execute(sql`
        SELECT tablename AS "name" FROM pg_tables
        WHERE schemaname = ${SCHEMA} AND tablename LIKE 'auth\\_%' ORDER BY tablename`),
    );

    return rows.map((r) => r.name);
  }

  it('builds exactly the tables the Drizzle definitions describe', async () => {
    for (const table of TABLES) {
      const config = getTableConfig(table);

      expect(await columnsOf(config.name), config.name).toEqual(
        config.columns.map((column) => ({
          name: column.name,
          type: typeName(column.getSQLType()),
          notNull: column.notNull,
        })),
      );

      const keys = [
        ...config.primaryKeys.map((k) => k.getName()),
        ...config.columns.filter((c) => c.primary).map(() => `${config.name}_pkey`),
        ...config.uniqueConstraints.map((k) => k.getName()),
        ...config.indexes.map((i) => i.config.name),
      ].sort();

      expect(await indexesOf(config.name), config.name).toEqual(keys);
    }
  });

  it('is reversible: the rollback removes the tables, the migration brings them back, and runs twice', async () => {
    expect(checkMigrationSql(MIGRATION_UP)).toEqual([]);

    expect(await tablesPresent()).toEqual([
      'auth_counter',
      'auth_provider_account',
      'auth_provider_account_owner',
      'auth_session',
      'auth_session_epoch',
      'auth_token',
    ]);

    await runSqlFile(MIGRATION_DOWN);
    expect(await tablesPresent()).toEqual([]);

    await runSqlFile(MIGRATION_UP);
    // Every statement is IF NOT EXISTS: applying it over itself changes nothing.
    await runSqlFile(MIGRATION_UP);

    expect(await tablesPresent()).toHaveLength(6);

    expect((await columnsOf('auth_counter')).map((c) => c.name)).toEqual([
      'key',
      'count',
      'valid_until',
    ]);
  });
});
