/**
 * The database the stores take: any Drizzle PostgreSQL database, on
 * node-postgres (`drizzle-orm/node-postgres`) or postgres.js
 * (`drizzle-orm/postgres-js`), with or without your schema. The stores only
 * use the query builder, whose results have one shape on every driver, so
 * nothing here depends on the driver's raw result type.
 *
 * It names the query builder's methods, not the whole database type: a
 * database typed with your schema differs from one without it only in its
 * relational query API (`db.query`), its schema fields and the schema its
 * transaction hands over, none of which the stores touch. So both fit,
 * without widening anything to `any`.
 */
import type { PgDatabase, PgQueryResultHKT, PgTransactionConfig } from 'drizzle-orm/pg-core';

/** The query builder of a database or a transaction: what a statement is built from. */
type QueryBuilder = Pick<
  PgDatabase<PgQueryResultHKT>,
  'select' | 'selectDistinct' | 'insert' | 'update' | 'delete' | 'execute'
>;

/** A database, or a transaction (which can open a nested one, a savepoint). */
export interface AuthDrizzleDatabase extends QueryBuilder {
  transaction<T>(
    run: (tx: AuthDrizzleDatabase) => Promise<T>,
    config?: PgTransactionConfig,
  ): Promise<T>;
}
