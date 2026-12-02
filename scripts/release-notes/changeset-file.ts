/**
 * Reads a changeset file with changesets' own parser, so the notes accept
 * exactly the front matter `changeset version` accepts (quoted values, YAML
 * comments) and refuse what it refuses. A file it refuses throws, so a broken
 * changeset stops the version step instead of vanishing from the notes.
 */
import { parseChangesetFile as parse } from '@changesets/parse';

import type { Changeset } from './notes.js';

export function parseChangesetFile(text: string): Changeset {
  const { releases, summary } = parse(text);

  return { releases: releases.map(({ name, type }) => ({ name, type })), body: summary };
}
