/**
 * The database the stores take: any Drizzle PostgreSQL database, on
 * node-postgres (`drizzle-orm/node-postgres`) or postgres.js
 * (`drizzle-orm/postgres-js`), with or without your schema. The stores only
 * use the query builder, whose results have one shape on every driver, so
 * nothing here depends on the driver's raw result type.
 */
import type { PgDatabase, PgQueryResultHKT } from 'drizzle-orm/pg-core';

// The schema generics are `any` on purpose: your database carries your own
// schema type, and the stores never use the relational query API that reads it.
export type AuthDrizzleDatabase = PgDatabase<PgQueryResultHKT, any, any>;
