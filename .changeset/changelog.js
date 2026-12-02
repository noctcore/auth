// The changelog function `changeset version` loads (`changelog` in config.json)
// to write each package's own CHANGELOG.md.
//
// It renders an entry the way the combined notes do (summary, behaviour change,
// action needed, PR and docs links) through the same module, with no commit
// hash and no author line. It writes no "Updated dependencies" lines: every
// package is in one fixed group, so the version bump of a dependency says
// nothing an npm reader needs. A package with no change of its own gets a
// pointer to the combined notes from `scripts/release-notes.ts` instead.
//
// PR numbers come from the version step (`bun run version-packages`), which
// looks them up before changesets runs and hands them over in the file named
// by RELEASE_NOTES_META. Run without it, entries carry no PR link.
import { readFileSync } from 'node:fs';
import process from 'node:process';

import { parseEntryBody, renderPackageLine } from '../scripts/release-notes/notes.js';

let origins;

function originOf(id) {
  if (origins === undefined) {
    const file = process.env.RELEASE_NOTES_META;

    origins = file ? JSON.parse(readFileSync(file, 'utf8')) : {};
  }

  return origins[id] ?? {};
}

export async function getReleaseLine(changeset) {
  const { fields } = parseEntryBody(changeset.summary);

  return renderPackageLine(fields, { pr: originOf(changeset.id).pr ?? null });
}

export async function getDependencyReleaseLine() {
  return '';
}
