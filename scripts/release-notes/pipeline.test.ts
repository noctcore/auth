/**
 * The parts around the format: PR and issue lookups (offline, through fakes),
 * the release step's decisions, the package changelog pointer and the
 * changelog function changesets loads.
 */
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import { githubApi, resolveOrigins, type FetchResponse, type GitHubApi } from './origins.js';
import { decideRecovery, publishedVersion, releaseArgs } from './release.js';
import { pointPackagesToNotes } from './repo.js';
import { getDependencyReleaseLine, getReleaseLine } from '../../.changeset/changelog.js';

const scratch = mkdtempSync(join(tmpdir(), 'release-notes-test-'));

void after(() => rmSync(scratch, { recursive: true, force: true }));

void describe('resolveOrigins', () => {
  const github: GitHubApi = {
    pullForCommit: (sha) => Promise.resolve(sha === 'c1' ? 41 : null),
    closingIssues: (pr) => Promise.resolve(pr === 41 ? [7, 8] : []),
    releaseDate: () => Promise.resolve(null),
  };

  void test('finds the PR of the adding commit and the issues it closes', async () => {
    const warnings: string[] = [];

    const origins = await resolveOrigins(['a', 'b', 'c'], {
      addingCommit: (id) => ({ a: 'c1', b: 'c2' })[id] ?? null,
      github,
      warn: (message) => warnings.push(message),
    });

    assert.deepEqual(origins, {
      a: { pr: 41, issues: [7, 8], commit: 'c1' },
      b: { pr: null, issues: [], commit: 'c2' },
      c: { pr: null, issues: [], commit: null },
    });

    assert.deepEqual(warnings, []);
  });

  void test('warns and leaves the PR empty when a lookup fails or there is no token', async () => {
    const warnings: string[] = [];
    const failing: GitHubApi = { ...github, pullForCommit: () => Promise.reject(new Error('503')) };
    const deps = { addingCommit: () => 'c1', warn: (message: string) => warnings.push(message) };

    assert.deepEqual(await resolveOrigins(['a'], { ...deps, github: failing }), {
      a: { pr: null, issues: [], commit: 'c1' },
    });

    assert.deepEqual(await resolveOrigins(['a'], { ...deps, github: null }), {
      a: { pr: null, issues: [], commit: 'c1' },
    });

    assert.equal(warnings.length, 2);
    assert.match(warnings[0] ?? '', /503/u);
    assert.match(warnings[1] ?? '', /no GITHUB_TOKEN/u);
  });
});

void describe('githubApi', () => {
  void test('asks the commit pulls endpoint and GraphQL with the token, and reads merged PRs only', async () => {
    const calls: Array<{ url: string; auth: string | undefined; body: string | undefined }> = [];

    const respond = (status: number, body: unknown): FetchResponse => ({
      ok: status < 400,
      status,
      json: () => Promise.resolve(body),
    });

    const api = githubApi({
      token: 't0k',
      repo: 'noctcore/auth',
      fetch: (url, init) => {
        calls.push({ url, auth: init.headers['Authorization'], body: init.body });

        if (url.endsWith('/pulls'))
          return Promise.resolve(
            respond(200, [
              { number: 1, merged_at: null },
              { number: 2, merged_at: 'x' },
            ]),
          );

        if (url.endsWith('/graphql'))
          return Promise.resolve(
            respond(200, {
              data: {
                repository: {
                  pullRequest: {
                    closingIssuesReferences: { nodes: [{ number: 9 }, { number: 3 }] },
                  },
                },
              },
            }),
          );

        return Promise.resolve(respond(404, null));
      },
    });

    assert.equal(await api.pullForCommit('abc'), 2);
    assert.deepEqual(await api.closingIssues(2), [3, 9]);
    assert.equal(await api.releaseDate('@noctcore/auth@9.9.9'), null);
    assert.equal(calls[0]?.url, 'https://api.github.com/repos/noctcore/auth/commits/abc/pulls');
    assert.equal(calls[0]?.auth, 'Bearer t0k');

    assert.deepEqual((JSON.parse(calls[1]?.body ?? '{}') as { variables: unknown }).variables, {
      owner: 'noctcore',
      name: 'auth',
      pr: 2,
    });

    assert.equal(
      calls[2]?.url,
      'https://api.github.com/repos/noctcore/auth/releases/tags/%40noctcore%2Fauth%409.9.9',
    );
  });

  void test('gives up on a call that hangs, so the lookup warns instead of waiting', async () => {
    const api = githubApi({
      token: 't',
      repo: 'noctcore/auth',
      timeoutMs: 20,
      fetch: (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal.addEventListener('abort', () => reject(new Error('aborted')));
        }),
    });

    const warnings: string[] = [];

    const origins = await resolveOrigins(['a'], {
      addingCommit: () => 'c1',
      github: api,
      warn: (message) => warnings.push(message),
    });

    assert.deepEqual(origins, { a: { pr: null, issues: [], commit: 'c1' } });
    assert.match(warnings[0] ?? '', /aborted/u);
  });

  void test('throws on a server error so the caller can warn', async () => {
    const api = githubApi({
      token: 't',
      repo: 'noctcore/auth',
      fetch: () => Promise.resolve({ ok: false, status: 500, json: () => Promise.resolve(null) }),
    });

    await assert.rejects(api.pullForCommit('abc'), /500/u);
  });
});

void describe('release step', () => {
  void test('confirms the publish from published-packages and nothing else', () => {
    const output = JSON.stringify([{ name: '@noctcore/auth', version: '0.13.0' }]);

    assert.equal(publishedVersion(output, '0.13.0'), '0.13.0');
    assert.equal(publishedVersion(output, '0.14.0'), null);
    assert.equal(publishedVersion('[]', '0.13.0'), null);
    assert.equal(publishedVersion('not json', '0.13.0'), null);
  });

  void test('creates a stable release as latest and a prerelease never as latest', () => {
    assert.deepEqual(releaseArgs({ version: '0.13.0', commit: 'sha', notesFile: 'n.md' }), [
      'release',
      'create',
      'v0.13.0',
      '--target',
      'sha',
      '--title',
      'v0.13.0',
      '--notes-file',
      'n.md',
      '--latest',
    ]);

    assert.deepEqual(
      releaseArgs({ version: '1.0.0-rc.0', commit: 'sha', notesFile: 'n.md' }).slice(-2),
      ['--prerelease', '--latest=false'],
    );
  });
});

void describe('recovery', () => {
  const npm = (answer: boolean | null) => () => Promise.resolve(answer);
  const base = { version: '0.13.0', explicit: false };

  void test('creates the release on the tag commit when the tag exists', async () => {
    assert.deepEqual(await decideRecovery({ ...base, tagCommit: 'abc', onNpm: npm(null) }), {
      action: 'create',
      commit: 'abc',
    });
  });

  void test('fails without a tag when a person asked, or when the version is on npm or npm cannot answer', async () => {
    const asked = await decideRecovery({
      ...base,
      explicit: true,
      tagCommit: null,
      onNpm: npm(false),
    });

    const published = await decideRecovery({ ...base, tagCommit: null, onNpm: npm(true) });
    const unknown = await decideRecovery({ ...base, tagCommit: null, onNpm: npm(null) });

    assert.equal(asked.action, 'fail');
    assert.equal(published.action, 'fail');
    assert.equal(unknown.action, 'fail');
    assert.ok('message' in published && published.message.includes('is on npm'));
  });

  void test('does nothing without a tag when the version is not on npm', async () => {
    assert.equal(
      (await decideRecovery({ ...base, tagCommit: null, onNpm: npm(false) })).action,
      'noop',
    );
  });
});

void describe('pointPackagesToNotes', () => {
  void test('points every package section of the new version at the combined notes, once', () => {
    const root = join(scratch, 'repo');

    mkdirSync(join(root, 'packages', 'auth-redis'), { recursive: true });
    mkdirSync(join(root, 'packages', 'auth'), { recursive: true });

    writeFileSync(
      join(root, 'packages', 'auth-redis', 'CHANGELOG.md'),
      '# @noctcore/auth-redis\n\n## 0.13.0\n\nNo changes in this release.\n\n## 0.12.0\n\nNo changes in this release.\n',
    );

    writeFileSync(
      join(root, 'packages', 'auth', 'CHANGELOG.md'),
      '# @noctcore/auth\n\n## 0.13.0\n\n### Minor Changes\n',
    );

    const changed = pointPackagesToNotes(root, '0.13.0');
    const redis = readFileSync(join(root, 'packages', 'auth-redis', 'CHANGELOG.md'), 'utf8');
    const core = readFileSync(join(root, 'packages', 'auth', 'CHANGELOG.md'), 'utf8');

    assert.equal(changed.length, 2);
    assert.match(redis, /## 0\.13\.0\n\nNo changes of its own: .*releases\/tag\/v0\.13\.0\)\./u);
    assert.match(redis, /## 0\.12\.0\n\nNo changes in this release\./u);

    assert.match(
      core,
      /## 0\.13\.0\n\nRelease notes for every .*\[v0\.13\.0\]\(.*releases\/tag\/v0\.13\.0\)\.\n\n### Minor Changes\n/u,
    );

    assert.deepEqual(pointPackagesToNotes(root, '0.13.0'), []);
  });
});

void describe('changelog function', () => {
  void test('renders the entry with the PR from the version step and writes no dependency lines', async () => {
    const meta = join(scratch, 'origins.json');

    writeFileSync(meta, JSON.stringify({ 'my-change': { pr: 77 } }));
    process.env['RELEASE_NOTES_META'] = meta;

    const line = await getReleaseLine({
      id: 'my-change',
      summary: 'Add a thing.\n\nBehaviour change: old ones go.\n\nThe long story.',
    });

    assert.equal(
      line,
      '\n\n- Add a thing. ([#77](https://github.com/noctcore/auth/pull/77))\n\n  **Behaviour change:** old ones go.\n',
    );

    assert.equal(await getDependencyReleaseLine(), '');
  });
});
