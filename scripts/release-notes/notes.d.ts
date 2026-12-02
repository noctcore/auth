export type Kind = 'behaviour' | 'new' | 'fix' | 'docs';
export type Bump = 'patch' | 'minor' | 'major';

export interface EntryFields {
  readonly summary: string;
  readonly behaviourChange: string | null;
  readonly actionNeeded: string | null;
  readonly docs: string | null;
  readonly body: string;
}

export interface Entry extends EntryFields {
  readonly kind: Kind;
  readonly packages: readonly string[];
  readonly bump: Bump | null;
  readonly pr: number | null;
  readonly issues: readonly number[];
  readonly commit: string | null;
}

export interface VersionRecord {
  readonly version: string;
  readonly date: string;
  readonly entries: readonly Entry[];
}

export interface ReleaseData {
  readonly versions: readonly VersionRecord[];
  readonly summarised: { readonly from: string; readonly to: string; readonly text: string } | null;
}

export interface ChangesetRelease {
  readonly name: string;
  readonly type: Bump | 'none';
}

export interface Changeset {
  readonly releases: readonly ChangesetRelease[];
  readonly body: string;
}

export interface Origin {
  readonly pr?: number | null;
  readonly issues?: readonly number[];
  readonly commit?: string | null;
}

export declare const REPO: string;
export declare const REPO_URL: string;
export declare const SITE_URL: string;
export declare const SUMMARY_MAX: number;
export declare const PRE_1_0_WARNING: string;
export declare const KINDS: readonly Kind[];
export declare const KIND_HEADINGS: Readonly<Record<Kind, string>>;

export declare function splitParagraphs(text: string): string[];
export declare function firstSentence(paragraph: string): string;
export declare function parseEntryBody(
  body: string,
  options?: { readonly strict?: boolean },
): { fields: EntryFields; problems: string[] };
export declare function highestBump(releases: readonly ChangesetRelease[]): Bump | null;
export declare function classify(input: {
  readonly packages: readonly string[];
  readonly bump: Bump | null;
  readonly behaviourChange: string | null;
  readonly actionNeeded: string | null;
}): Kind;
export declare function buildEntry(
  changeset: Changeset,
  origin?: Origin,
  options?: { readonly strict?: boolean },
): Entry | null;
export declare function sortEntries(entries: readonly Entry[]): Entry[];
export declare function isPrerelease(version: string): boolean;
export declare function isBelowOne(version: string): boolean;
export declare function compareVersions(a: string, b: string): number;
export declare function upsertVersion(data: ReleaseData, record: VersionRecord): ReleaseData;
export declare function renderEntry(entry: Entry): string;
export declare function renderSections(entries: readonly Entry[], level?: string): string;
export declare function renderReleaseNotes(
  record: VersionRecord,
  options: { readonly packages: readonly string[] },
): string;
export declare function renderRootChangelog(data: ReleaseData): string;
export declare function renderPackageLine(
  fields: EntryFields,
  options?: { readonly pr?: number | null },
): string;
export declare function packagePointer(version: string): string;
export declare function packageNotesPointer(version: string): string;
