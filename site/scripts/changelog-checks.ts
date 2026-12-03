// What the changelog page must hold, shared by changelog.test.ts (against the
// data the page renders) and check-build.ts (against the built HTML). Not a
// test file: bun only runs *.test.ts.
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  idsIn,
  loadReleaseNotesConfig,
  pageProblems,
  publishedVersions,
  requiredAnchors,
} from '@noctcore/harness/release-notes';

export const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const config = loadReleaseNotesConfig(REPO);

/**
 * Versions before these are one summarised block, not a section each: the
 * release data starts at auth 0.5.0, the first release with changesets.
 */
export const FIRST_IN_FULL: Readonly<Record<string, string>> = { '@noctcore/auth': '0.5.0' };

/** The anchors the page must define: one per published version of the first package (the others share its version). */
export function requiredIds(): string[] {
  return requiredAnchors(publishedVersions(REPO, config), config, FIRST_IN_FULL);
}

/** What is wrong with a built changelog page: a published version missing, or an id used twice. */
export function changelogProblems(html: string, required = requiredIds()): string[] {
  return pageProblems(idsIn(html), required);
}
