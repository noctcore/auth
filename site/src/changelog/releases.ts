// The release data the page renders. Swap the import when the file moves.
import data from './fixture.json';
import { buildChangelog, type ReleasesData } from './model';

export const changelog = buildChangelog(data as ReleasesData);
export const releaseData = data as ReleasesData;
