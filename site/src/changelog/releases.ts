// The release data the page renders: `changelog/releases.json` at the repo
// root, written by the release tooling and the same file the GitHub release
// notes are rendered from.
import data from '../../../changelog/releases.json';
import { buildChangelog, type ReleasesData } from './model';

export const releaseData = data as ReleasesData;
export const changelog = buildChangelog(releaseData);
