// How DATABASE_URL becomes a connection string and a schema. No database
// needed: nothing here connects.
import { describe, expect, it } from 'vitest';
import { readDatabaseUrl } from '../src/server/db';

describe('readDatabaseUrl', () => {
  it('keeps the tables in public without a schema parameter', () => {
    expect(readDatabaseUrl('postgresql://u:p@h:1/db')).toEqual({
      connectionString: 'postgresql://u:p@h:1/db',
      schema: 'public',
    });
  });

  it('takes the schema parameter off the URL the driver sees', () => {
    expect(readDatabaseUrl('postgresql://u:p@h:1/db?schema=app&sslmode=require')).toEqual({
      connectionString: 'postgresql://u:p@h:1/db?sslmode=require',
      schema: 'app',
    });
  });

  it('refuses a schema name that is not a plain name', () => {
    expect(() => readDatabaseUrl('postgresql://u:p@h:1/db?schema=a%20-c%20x%3Dy')).toThrow(
      /plain name/u,
    );
  });

  it('refuses a schema parameter next to options, which would override its search_path', () => {
    expect(() =>
      readDatabaseUrl('postgresql://u:p@h:1/db?schema=app&options=-c%20search_path%3Dother'),
    ).toThrow(/not options/u);
  });

  it('refuses options alone too, since the kit always sets the search_path', () => {
    expect(() =>
      readDatabaseUrl('postgresql://u:p@h:1/db?options=-c%20search_path%3Dmine'),
    ).toThrow(/not options/u);
  });
});
