import type { NormalizedEmail, UserStore } from '@noctcore/auth';

/** One user of the old system, read from its export or its table. */
export interface ExportedUser {
  /** The id the old system used. Keep it: the later steps need it to find the new id. */
  readonly sourceId: string;
  readonly email: string;
  readonly emailVerified: boolean;
  /** The old hash as it was stored, or null when the export has none. */
  readonly passwordHash: string | null;
}

/** `auth.normalizeEmail` from `createAuth`: the one spelling every flow and store write uses. */
export type Normalize = (email: unknown) => NormalizedEmail | null;

export interface ImportPlan {
  readonly importable: { readonly row: ExportedUser; readonly email: NormalizedEmail }[];
  /** The normaliser refuses the address: fix or drop these before importing. */
  readonly refused: ExportedUser[];
  /** Another row already has the same normalised address: decide which account stays. */
  readonly duplicates: ExportedUser[];
}

/** A dry run: nothing is written, every row lands in exactly one list. */
export function planImport(rows: readonly ExportedUser[], normalize: Normalize): ImportPlan {
  const seen = new Set<string>();
  const plan: ImportPlan = { importable: [], refused: [], duplicates: [] };

  for (const row of rows) {
    const email = normalize(row.email);

    if (email === null) {
      plan.refused.push(row);
    } else if (seen.has(email)) {
      plan.duplicates.push(row);
    } else {
      seen.add(email);
      plan.importable.push({ row, email });
    }
  }

  return plan;
}

export interface ImportResult {
  /** Old id to new id, for importing second factors and linked accounts next. */
  readonly ids: Map<string, string>;
  /** Rows whose address the store already holds: not written, not overwritten. */
  readonly taken: ExportedUser[];
}

/** Writes the planned rows through the user store, keeping the old hash as it is. */
export async function importUsers(
  users: UserStore,
  importable: ImportPlan['importable'],
): Promise<ImportResult> {
  const result: ImportResult = { ids: new Map(), taken: [] };

  for (const { row, email } of importable) {
    const created = await users.create({ email, passwordHash: row.passwordHash });

    if (created === null) {
      result.taken.push(row);
      continue;
    }

    // `create` leaves the address unverified: carry the old flag over only when it was true.
    if (row.emailVerified) await users.markEmailVerified(created.id, email);

    result.ids.set(row.sourceId, created.id);
  }

  return result;
}
