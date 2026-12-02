// Parses changeset bodies into release note entries and renders them.
//
// One module for every reader of the notes, so they cannot drift apart: the
// changelog function changesets loads (`.changeset/changelog.js`, run by Node),
// the version step and the release step (`scripts/release-notes.ts`, run by
// Bun), and the tests. It is plain JavaScript with its types beside it in
// `notes.d.ts`, because Node loads it without a build step. It reads no files,
// no environment and no network; the callers do that.
//
// The entry format (see `.changeset/README.md`): the first paragraph is a
// one-line summary. Optional paragraphs start with `Behaviour change:`,
// `Action needed:` or `Docs:` (a site path). Every other paragraph is the
// entry's full text.

export const REPO = 'noctcore/auth';
export const REPO_URL = `https://github.com/${REPO}`;
export const SITE_URL = 'https://noctcore.github.io/auth';
export const SUMMARY_MAX = 200;

export const PRE_1_0_WARNING = [
  '> [!WARNING]',
  '> Early 0.x releases are not meant for production apps yet. The API may have breaking changes before 1.0.',
].join('\n');

export const KINDS = ['behaviour', 'new', 'fix', 'docs'];

export const KIND_HEADINGS = {
  behaviour: 'Behaviour changes and actions needed',
  new: 'New',
  fix: 'Fixes',
  docs: 'Docs',
};

// The labels a new changeset may use, and the field each one fills.
const LABELS = new Map([
  ['Behaviour change', 'behaviourChange'],
  ['Action needed', 'actionNeeded'],
  ['Docs', 'docs'],
]);

// Spellings older changesets used. Accepted when reading history, refused in a
// new changeset so the format stays one format.
const LEGACY_LABELS = new Map([
  ['Behavior change', 'behaviourChange'],
  ['Upgrade note', 'actionNeeded'],
]);

const PLAIN_LABEL = /^([A-Z][a-z]+(?: [a-z]+)?):[ \t]+/u;
const BOLD_LABEL = /^\*\*([A-Z][a-z]+(?: [a-z]+)?)(?:[:.]\*\*|\*\*[:.])[ \t]*/u;
const SITE_PATH = /^\/[\w\-./#~%]*$/u;
const BUMPS = ['patch', 'minor', 'major'];

/**
 * Splits Markdown into paragraphs on blank lines, keeping a fenced code block
 * (which may hold blank lines) in one piece.
 */
export function splitParagraphs(text) {
  const paragraphs = [];
  let current = [];
  let fence = null;

  for (const line of text.replace(/\r\n?/gu, '\n').split('\n')) {
    const marker = /^\s*(```+|~~~+)/u.exec(line);

    if (marker) {
      if (fence === null) fence = marker[1];
      else if (marker[1].startsWith(fence)) fence = null;
    }

    if (fence === null && line.trim() === '') {
      if (current.length > 0) paragraphs.push(current.join('\n'));

      current = [];
    } else current.push(line);
  }

  if (current.length > 0) paragraphs.push(current.join('\n'));

  return paragraphs.map((paragraph) => paragraph.trimEnd()).filter((p) => p.trim() !== '');
}

/**
 * The first sentence of a paragraph: up to the first full stop, question mark
 * or exclamation mark that ends a sentence, outside code spans. A stop ends a
 * sentence when whitespace and a capital letter, a code span, a link or the
 * end of the text follow it, and it does not close an abbreviation such as
 * `e.g.`.
 */
export function firstSentence(paragraph) {
  const text = paragraph.replace(/\s+/gu, ' ').trim();
  let inCode = false;

  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];

    if (char === '`') inCode = !inCode;
    if (inCode || (char !== '.' && char !== '?' && char !== '!')) continue;

    const rest = text.slice(index + 1);

    if (rest === '') return text;
    if (!/^ [A-Z`*[]/u.test(rest)) continue;
    if (/\b(?:e\.g|i\.e|etc|vs|cf)\.$/iu.test(text.slice(0, index + 1))) continue;

    return text.slice(0, index + 1);
  }

  return text;
}

function readLabel(paragraph) {
  const plain = PLAIN_LABEL.exec(paragraph);

  if (plain) return { name: plain[1], bold: false, rest: paragraph.slice(plain[0].length) };

  const bold = BOLD_LABEL.exec(paragraph);

  if (bold) return { name: bold[1], bold: true, rest: paragraph.slice(bold[0].length) };

  return null;
}

function normaliseDocs(value) {
  const path = value
    .trim()
    .replace(/^`(.*)`$/u, '$1')
    .replace(SITE_URL, '');

  return SITE_PATH.test(path) ? path : null;
}

/**
 * Parses a changeset body (the text after the front matter).
 *
 * `strict: false` reads history: older changesets have no one-line summary, so
 * the summary is the first sentence and the whole first paragraph stays in the
 * body; legacy and bold label spellings are accepted. `strict: true` is the
 * format check for a new changeset: it reports every way the body departs from
 * the format in `problems`, and still returns the best reading it can.
 */
export function parseEntryBody(body, { strict = false } = {}) {
  const problems = [];
  const fields = { behaviourChange: [], actionNeeded: [], docs: null };
  const rest = [];

  for (const paragraph of splitParagraphs(body)) {
    const label = readLabel(paragraph);
    const known = label && !label.bold ? LABELS.get(label.name) : undefined;
    const legacy = label ? (LABELS.get(label.name) ?? LEGACY_LABELS.get(label.name)) : undefined;

    if (strict && label && known === undefined) {
      problems.push(
        legacy === undefined
          ? `unknown label "${label.name}:"; use Behaviour change:, Action needed: or Docs:, or reword the paragraph`
          : `write the label as plain "${[...LABELS].find(([, f]) => f === legacy)?.[0]}:" at the start of the paragraph`,
      );
    }

    const field = strict ? known : legacy;

    if (field === undefined) {
      rest.push(paragraph);
      continue;
    }

    const text = label.rest.trim();

    if (field !== 'docs') {
      if (strict && fields[field].length > 0) problems.push(`"${label.name}:" appears twice`);

      fields[field].push(text);
      continue;
    }

    const docs = normaliseDocs(text);

    if (strict && (docs === null || fields.docs !== null))
      problems.push(
        docs === null
          ? `"Docs:" must be one site path such as /learn/revocation-races/, not "${text}"`
          : '"Docs:" appears twice',
      );

    if (docs === null || fields.docs !== null) rest.push(paragraph);
    else fields.docs = docs;
  }

  const [first = '', ...others] = rest;
  const oneLine = first !== '' && !first.includes('\n') && first.length <= SUMMARY_MAX;

  if (strict && first === '' && body.trim() !== '') problems.push('no summary paragraph');
  if (strict && first !== '' && !oneLine)
    problems.push(
      `the first paragraph must be a one-line summary of at most ${SUMMARY_MAX} characters; put the detail in the paragraphs after it`,
    );

  const summary = oneLine ? first.trim() : firstSentence(first);
  const bodyParagraphs = oneLine || summary === first.replace(/\s+/gu, ' ').trim() ? others : rest;

  return {
    fields: {
      summary,
      behaviourChange:
        fields.behaviourChange.length > 0 ? fields.behaviourChange.join('\n\n') : null,
      actionNeeded: fields.actionNeeded.length > 0 ? fields.actionNeeded.join('\n\n') : null,
      docs: fields.docs,
      body: bodyParagraphs.join('\n\n'),
    },
    problems,
  };
}

/**
 * Reads a changeset file: the front matter's package bumps and the body.
 * Throws on a file that is not a changeset, so a broken one stops the version
 * step instead of vanishing from the notes.
 */
export function parseChangesetFile(text) {
  const match = /^---[ \t]*\r?\n([\s\S]*?)^---[ \t]*(?:\r?\n|$)([\s\S]*)$/mu.exec(text);

  if (!match || text.slice(0, match.index).trim() !== '')
    throw new Error('not a changeset: no front matter between --- lines');

  const releases = [];

  for (const line of match[1].split(/\r?\n/u)) {
    if (line.trim() === '') continue;

    const release = /^\s*(['"]?)([^'":]+)\1\s*:\s*(major|minor|patch|none)\s*$/u.exec(line);

    if (!release) throw new Error(`not a changeset: cannot read front matter line "${line}"`);

    releases.push({ name: release[2], type: release[3] });
  }

  return { releases, body: match[2].trim() };
}

/** The highest bump among a changeset's releases, or null when it names none. */
export function highestBump(releases) {
  let best = -1;

  for (const { type } of releases) best = Math.max(best, BUMPS.indexOf(type));

  return best < 0 ? null : BUMPS[best];
}

/** The section an entry goes in, by the owner's grouping rules. */
export function classify({ packages, bump, behaviourChange, actionNeeded }) {
  if (behaviourChange !== null || actionNeeded !== null || bump === 'major') return 'behaviour';
  if (packages.length === 0 || bump === null) return 'docs';

  return bump === 'minor' ? 'new' : 'fix';
}

/**
 * Builds the `releases.json` entry for one changeset, or null for an empty
 * changeset with no text (it records nothing for readers).
 */
export function buildEntry(changeset, origin = {}, { strict = false } = {}) {
  const released = changeset.releases.filter((release) => release.type !== 'none');
  const packages = [...new Set(released.map((release) => release.name))].sort();

  if (changeset.body.trim() === '') return null;

  const { fields } = parseEntryBody(changeset.body, { strict });
  const bump = highestBump(released);

  return {
    kind: classify({ packages, bump, ...fields }),
    packages,
    bump,
    summary: fields.summary,
    behaviourChange: fields.behaviourChange,
    actionNeeded: fields.actionNeeded,
    docs: fields.docs,
    body: fields.body,
    pr: origin.pr ?? null,
    issues: origin.issues ?? [],
    commit: origin.commit ?? null,
  };
}

/** Entries in section order; within a section the input order is kept. */
export function sortEntries(entries) {
  return KINDS.flatMap((kind) => entries.filter((entry) => entry.kind === kind));
}

function parseVersion(version) {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/u.exec(version);

  if (!match) throw new Error(`not a version: ${version}`);

  return { core: match.slice(1, 4).map(Number), pre: match[4] ?? null };
}

export function isPrerelease(version) {
  return parseVersion(version).pre !== null;
}

export function isBelowOne(version) {
  return parseVersion(version).core[0] < 1;
}

/** Semver order; prerelease identifiers compare as in semver 2.0.0. */
export function compareVersions(a, b) {
  const left = parseVersion(a);
  const right = parseVersion(b);

  for (let index = 0; index < 3; index += 1) {
    const diff = left.core[index] - right.core[index];

    if (diff !== 0) return diff;
  }

  if (left.pre === right.pre) return 0;
  if (left.pre === null) return 1;
  if (right.pre === null) return -1;

  const leftIds = left.pre.split('.');
  const rightIds = right.pre.split('.');

  for (let index = 0; index < Math.max(leftIds.length, rightIds.length); index += 1) {
    const l = leftIds[index];
    const r = rightIds[index];

    if (l === undefined) return -1;
    if (r === undefined) return 1;
    if (l === r) continue;

    const ln = /^\d+$/u.test(l);
    const rn = /^\d+$/u.test(r);

    if (ln && rn) return Number(l) - Number(r);
    if (ln !== rn) return ln ? -1 : 1;

    return l < r ? -1 : 1;
  }

  return 0;
}

/** Adds or replaces one version in the data, newest first. */
export function upsertVersion(data, record) {
  const versions = data.versions.filter((existing) => existing.version !== record.version);

  versions.push(record);
  versions.sort((a, b) => compareVersions(b.version, a.version));

  return { ...data, versions };
}

function indent(text, prefix = '  ') {
  return text
    .split('\n')
    .map((line) => (line.trim() === '' ? '' : `${prefix}${line}`))
    .join('\n');
}

function prLink(pr) {
  return `[#${pr}](${REPO_URL}/pull/${pr})`;
}

function docsLink(docs) {
  return `[docs](${SITE_URL}${docs})`;
}

function links(entry) {
  const parts = [];

  if (entry.pr !== null) parts.push(prLink(entry.pr));
  if (entry.docs !== null) parts.push(docsLink(entry.docs));

  return parts.length > 0 ? ` (${parts.join(', ')})` : '';
}

/** One entry of the combined notes: the summary line, then its labeled paragraphs and details. */
export function renderEntry(entry) {
  const names = entry.packages.map((name) => `\`${name}\``).join(', ');
  const blocks = [`- ${names === '' ? '' : `${names}: `}${entry.summary}${links(entry)}`];

  if (entry.behaviourChange !== null)
    blocks.push(indent(`**Behaviour change:** ${entry.behaviourChange}`));
  if (entry.actionNeeded !== null) blocks.push(indent(`**Action needed:** ${entry.actionNeeded}`));
  if (entry.body !== '')
    blocks.push(indent(`<details><summary>Details</summary>\n\n${entry.body}\n\n</details>`));

  return blocks.join('\n\n');
}

/** The grouped sections of one version, with headings at the given level. */
export function renderSections(entries, level = '###') {
  const sections = KINDS.map((kind) => {
    const inKind = entries.filter((entry) => entry.kind === kind);

    if (inKind.length === 0) return null;

    return [`${level} ${KIND_HEADINGS[kind]}`, ...inKind.map(renderEntry)].join('\n\n');
  }).filter((section) => section !== null);

  return sections.length > 0 ? sections.join('\n\n') : 'No changes in this release.';
}

/**
 * The body of the combined GitHub release for one version: the pre-1.0
 * warning while the version is below 1.0.0, the packages it covers, the
 * grouped entries and a pointer to the full history.
 */
export function renderReleaseNotes(record, { packages }) {
  const names = packages.map((name) => `\`${name}\``).join(', ');
  const parts = [];

  if (isBelowOne(record.version)) parts.push(PRE_1_0_WARNING);

  parts.push(
    `Every package is released at ${record.version}, and they are meant to be upgraded together: ${names}.`,
    renderSections(record.entries),
    `The full history is on the [changelog page](${SITE_URL}/changelog/) and in [CHANGELOG.md](${REPO_URL}/blob/main/CHANGELOG.md).`,
  );

  return `${parts.join('\n\n')}\n`;
}

/** The combined root `CHANGELOG.md`, rendered from the whole data file. */
export function renderRootChangelog(data) {
  const newest = data.versions[0]?.version;
  const parts = [
    '# Changelog',
    '<!-- Generated from changelog/releases.json by scripts/release-notes.ts. Edit the changesets, not this file. -->',
    'Every `@noctcore/auth*` package shares one version, so one section covers all of them. The same notes are on the [docs site](' +
      `${SITE_URL}/changelog/) and in the GitHub release of each version.`,
  ];

  if (newest !== undefined && isBelowOne(newest)) parts.push(PRE_1_0_WARNING);

  for (const record of data.versions) {
    parts.push(`## ${record.version} (${record.date})`, renderSections(record.entries));
  }

  if (data.summarised !== null && data.summarised !== undefined) {
    parts.push(`## ${data.summarised.from} to ${data.summarised.to}`, data.summarised.text);
  }

  return `${parts.join('\n\n')}\n`;
}

/**
 * One entry of a package's own `CHANGELOG.md` (what the changelog function
 * returns to changesets): the summary with its links, then the behaviour
 * change and the action needed. No commit hash, no author line.
 */
export function renderPackageLine(fields, { pr = null } = {}) {
  const lines = [`- ${fields.summary}${links({ pr, docs: fields.docs })}`];

  if (fields.behaviourChange !== null)
    lines.push(indent(`**Behaviour change:** ${fields.behaviourChange}`));
  if (fields.actionNeeded !== null) lines.push(indent(`**Action needed:** ${fields.actionNeeded}`));

  return `\n\n${lines.join('\n\n')}\n`;
}

/** The line a package with no change of its own gets in its `CHANGELOG.md`. */
export function packagePointer(version) {
  return `No changes of its own: every \`@noctcore/auth*\` package is released together. See the [${version} release notes](${REPO_URL}/releases/tag/v${version}).`;
}
