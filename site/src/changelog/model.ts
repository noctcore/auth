// The changelog page's model: the release data (`changelog/releases.json`,
// written by the release tooling) checked and arranged for display. The page
// is generated from this at build time; nothing here is hand-maintained.
//
// Anchors (stable, safe to link):
//   v0.12.0               the version heading
//   upgrading-to-v0.12.0  what an app must read or do to upgrade to it
//   v0.2.0-to-v0.4.0      the block that sums up the earliest releases
// Explicit ids, because Markdown heading ids can collide across versions
// (`0.1.10` and `0.11.0`) or lose their dots (`## 0.2.0` becomes `#020`).

export type Kind = 'behaviour' | 'new' | 'fix' | 'docs';

export interface Entry {
  kind: Kind;
  packages: string[];
  bump: 'major' | 'minor' | 'patch' | null;
  summary: string;
  behaviourChange: string | null;
  actionNeeded: string | null;
  docs: string | null;
  body: string;
  pr: number | null;
  issues: number[];
  commit: string | null;
}

export interface Version {
  version: string;
  date: string;
  entries: Entry[];
}

export interface ReleasesData {
  versions: Version[];
  summarised: { from: string; to: string; text: string } | null;
}

/** The five packages, which share one version (the `fixed` group). */
export const PACKAGES = [
  '@noctcore/auth',
  '@noctcore/auth-redis',
  '@noctcore/auth-prisma',
  '@noctcore/auth-nestjs',
  '@noctcore/auth-trpc',
] as const;

/** Groups in display order. */
export const GROUPS: readonly { kind: Kind; title: string }[] = [
  { kind: 'behaviour', title: 'Behaviour changes and actions needed' },
  { kind: 'new', title: 'New' },
  { kind: 'fix', title: 'Fixes' },
  { kind: 'docs', title: 'Docs' },
];

export const versionId = (version: string) => `v${version}`;
export const upgradeId = (version: string) => `upgrading-to-v${version}`;
export const summaryId = (from: string, to: string) => `v${from}-to-v${to}`;

const SEMVER = /^\d+\.\d+\.\d+$/u;
const KINDS = new Set<string>(GROUPS.map((group) => group.kind));
const DOCS_PATH = /^\/(?!\/)[^\s]*$/u;

function parts(version: string): number[] {
  return version.split('.').map(Number);
}

/** Positive when `a` is newer than `b`. */
export function compareVersions(a: string, b: string): number {
  const [pa, pb] = [parts(a), parts(b)];

  for (let i = 0; i < 3; i += 1) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);

    if (diff !== 0) return diff;
  }

  return 0;
}

export interface VersionView {
  version: string;
  date: string;
  id: string;
  upgradeId: string;
  /** The version before this one in the data, or the one the summary ends at. */
  previous: string | null;
  groups: { kind: Kind; title: string; entries: Entry[] }[];
  /** The entries an app has to read before upgrading. */
  upgrade: Entry[];
}

export interface ChangelogView {
  versions: VersionView[];
  summarised: (ReleasesData['summarised'] & { id: string }) | null;
  /** Every id the page defines, in page order. */
  ids: string[];
}

function checkEntry(entry: Entry, where: string): void {
  if (!KINDS.has(entry.kind)) throw new Error(`${where}: unknown kind "${entry.kind}"`);
  if (entry.summary.trim() === '') throw new Error(`${where}: empty summary`);
  if (entry.summary.includes('\n')) throw new Error(`${where}: the summary must be one line`);

  for (const name of entry.packages) {
    if (!(PACKAGES as readonly string[]).includes(name)) {
      throw new Error(`${where}: unknown package "${name}"`);
    }
  }

  if (entry.docs !== null && !DOCS_PATH.test(entry.docs)) {
    throw new Error(`${where}: docs must be a path under the site base, got "${entry.docs}"`);
  }

  if (entry.kind === 'behaviour' && !entry.behaviourChange && !entry.actionNeeded) {
    throw new Error(`${where}: a behaviour entry needs a behaviour change or an action`);
  }
}

/** Checks the data and arranges it for display. Throws on anything unusable. */
export function buildChangelog(data: ReleasesData): ChangelogView {
  const ids: string[] = [];
  const claim = (id: string) => {
    if (ids.includes(id)) throw new Error(`duplicate changelog anchor "${id}"`);
    ids.push(id);
  };
  const seen = new Set<string>();

  const versions = data.versions.map((release, index): VersionView => {
    const { version } = release;

    if (!SEMVER.test(version)) throw new Error(`"${version}" is not a x.y.z version`);
    if (seen.has(version)) throw new Error(`duplicate changelog version ${version}`);
    seen.add(version);

    const older = data.versions[index + 1];

    if (older && compareVersions(version, older.version) < 0) {
      throw new Error(`versions must run newest first: ${version} comes before ${older.version}`);
    }

    claim(versionId(version));
    claim(upgradeId(version));
    release.entries.forEach((entry, at) => checkEntry(entry, `${version} entry ${at + 1}`));

    return {
      version,
      date: release.date,
      id: versionId(version),
      upgradeId: upgradeId(version),
      previous: older?.version ?? data.summarised?.to ?? null,
      groups: GROUPS.map((group) => ({
        ...group,
        entries: release.entries.filter((entry) => entry.kind === group.kind),
      })).filter((group) => group.entries.length > 0),
      upgrade: release.entries.filter((entry) => entry.kind === 'behaviour'),
    };
  });

  const { summarised } = data;
  const block = summarised
    ? { ...summarised, id: summaryId(summarised.from, summarised.to) }
    : null;

  if (block) claim(block.id);

  return { versions, summarised: block, ids };
}

/** "2026-12-02" as "2 December 2026". The date is read as UTC so no zone shifts it. */
export function formatDate(iso: string): string {
  const date = new Date(`${iso}T00:00:00Z`);

  return date.toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'long',
    year: 'numeric',
    timeZone: 'UTC',
  });
}
