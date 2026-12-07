// The stores take any Drizzle PostgreSQL database: with or without the app's
// schema (relations included), on node-postgres or postgres.js. Checked by
// the compiler; the assertions only keep the test runner honest.
import { relations } from 'drizzle-orm';
import { drizzle as drizzlePg } from 'drizzle-orm/node-postgres';
import { pgTable, text } from 'drizzle-orm/pg-core';
import { drizzle as drizzlePostgresJs } from 'drizzle-orm/postgres-js';
import { Pool } from 'pg';
import postgres from 'postgres';
import { describe, expect, it } from 'vitest';
import {
  type AuthDrizzleDatabase,
  DrizzleCounterStore,
  DrizzleSessionStore,
  DrizzleTokenStore,
  authUserColumns,
} from '../src';

const people = pgTable('people', { ...authUserColumns(), teamId: text('team_id') });
const teams = pgTable('teams', { id: text('id').primaryKey() });

const peopleRelations = relations(people, ({ one }) => ({
  team: one(teams, { fields: [people.teamId], references: [teams.id] }),
}));

const schema = { people, teams, peopleRelations };

describe('the database the stores take', () => {
  it('is any Drizzle PostgreSQL database, with or without a schema, on either driver', () => {
    // Never connected: building a client opens no connection.
    const pool = new Pool();
    const client = postgres({ max: 1 });

    const databases = [
      drizzlePg({ client: pool }),
      drizzlePg({ client: pool, schema }),
      drizzlePostgresJs({ client }),
      drizzlePostgresJs({ client, schema }),
    ];

    for (const db of databases) {
      const typed: AuthDrizzleDatabase = db;

      expect(typed).toBe(db);
      expect(new DrizzleTokenStore({ db })).toBeInstanceOf(DrizzleTokenStore);
      expect(new DrizzleSessionStore({ db })).toBeInstanceOf(DrizzleSessionStore);
      expect(new DrizzleCounterStore({ db })).toBeInstanceOf(DrizzleCounterStore);
    }
  });
});
