/**
 * The format check's edges: mislabeled paragraphs that would otherwise hide a
 * behaviour change, labels before the summary, CRLF line endings, and the
 * front matter changesets itself accepts.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { parseChangesetFile } from './changeset-file.js';
import { buildEntry, parseEntryBody } from './notes.js';

const strict = (body: string): string[] => parseEntryBody(body, { strict: true }).problems;

void describe('strict labels', () => {
  const mislabeled = [
    'Behaviour change:\nthe text on the next line.',
    'Behaviour change:old cookies are refused.',
    'behaviour change: old cookies are refused.',
    'Behaviour  change: two spaces.',
    'BEHAVIOUR CHANGE: shouting.',
    'Breaking Change: old cookies are refused.',
    'Breaking change: old cookies are refused.',
    'Behavior change: old cookies are refused.',
    'action needed: rotate the secret.',
    'Docs : /learn/x/',
    '**Behaviour change:** bold.',
    'Note: something.',
    'Heads Up: something.',
  ];

  for (const paragraph of mislabeled) {
    void test(`flags ${JSON.stringify(paragraph)}`, () => {
      assert.equal(strict(`A one-line summary.\n\n${paragraph}`).length, 1);
    });
  }

  void test('accepts the three labels as written in the format', () => {
    assert.deepEqual(
      strict(
        'Summary.\n\nBehaviour change: one.\n\nAction needed: two.\n\nDocs: /learn/x/\n\nA body paragraph: with a colon later.',
      ),
      [],
    );
  });

  void test('does not take a URL at the start of a paragraph for a label', () => {
    assert.deepEqual(strict('Summary.\n\nhttps://example.com/ explains it.'), []);
  });

  void test('history still files every spelling of a behaviour change as one', () => {
    for (const lead of [
      'Behaviour change:\nnext line.',
      'behaviour change:old.',
      'Breaking Change: x.',
      'Behavior change: x.',
    ]) {
      const entry = buildEntry({
        releases: [{ name: '@noctcore/auth', type: 'minor' }],
        body: `Summary.\n\n${lead}`,
      });

      assert.equal(entry?.kind, 'behaviour', lead);
      assert.notEqual(entry?.behaviourChange, null, lead);
    }
  });

  void test('flags a labeled paragraph placed before the summary', () => {
    const problems = strict('Behaviour change: first.\n\nThe summary comes second.');

    assert.equal(problems.length, 1);
    assert.match(problems[0] ?? '', /summary must come first/u);
  });
});

void describe('CRLF', () => {
  void test('reads a body with Windows line endings like one with LF', () => {
    const body =
      'Summary line.\r\n\r\nBehaviour change: old ones go.\r\n\r\nDetail one\r\ncontinues.\r\n';

    const { fields, problems } = parseEntryBody(body, { strict: true });

    assert.deepEqual(problems, []);
    assert.equal(fields.summary, 'Summary line.');
    assert.equal(fields.behaviourChange, 'old ones go.');
    assert.equal(fields.body, 'Detail one\ncontinues.');
  });

  void test('reads a changeset file with Windows line endings', () => {
    const file = "---\r\n'@noctcore/auth': patch\r\n---\r\n\r\nFixed.\r\n";

    assert.deepEqual(parseChangesetFile(file).releases, [
      { name: '@noctcore/auth', type: 'patch' },
    ]);
  });
});

void describe('front matter, as changesets reads it', () => {
  void test('accepts quoted values and comments', () => {
    const file = [
      '---',
      "'@noctcore/auth': 'minor' # the core",
      '"@noctcore/auth-trpc": "patch"',
      '# a comment line',
      '---',
      '',
      'Text.',
    ].join('\n');

    assert.deepEqual(parseChangesetFile(file), {
      releases: [
        { name: '@noctcore/auth', type: 'minor' },
        { name: '@noctcore/auth-trpc', type: 'patch' },
      ],
      body: 'Text.',
    });
  });

  void test('refuses what changesets refuses', () => {
    assert.throws(() => parseChangesetFile('Just text.'));
    assert.throws(() => parseChangesetFile("---\n'@noctcore/auth': huge\n---\n"));
  });
});
