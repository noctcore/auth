# Changesets

This folder holds [changesets](https://github.com/changesets/changesets): one Markdown file per pending
change, recording which packages bump and why. Add one with `bun run changeset` and commit it with the
change. Every `@noctcore/auth*` package is in one fixed group, so they always share a version.

A change that weakens a default or removes a check is `major`. A change that strengthens a default in a
way that can log users out or refuse old input is `minor`, with a "Behaviour change" paragraph. Fixes
are `patch`. See `SECURITY.md`.

## Entry format

The text of a changeset becomes its entry in the release notes: the GitHub release, the root
`CHANGELOG.md`, each package's `CHANGELOG.md` and the changelog page on the docs site. Write it for
someone deciding whether and how to upgrade.

1. **The first paragraph is a one-line summary** of at most 200 characters: what changed, in one
   sentence. Inline Markdown only (code spans, links).
2. **Optional labeled paragraphs**, each starting with its label:
   - `Behaviour change:` what an app that upgrades will see differently without changing its code.
   - `Action needed:` what an app has to do (a new required field, a migration, a renamed option).
   - `Docs:` one site path, such as `/learn/revocation-races/` or
     `/reference/configuration/#session`, linked from the entry.
3. **Every other paragraph is the full text**, shown collapsed under the summary.

Where the entry goes:

| Changeset | Section |
| --- | --- |
| has `Behaviour change:` or `Action needed:`, or bumps `major` | Behaviour changes and actions needed |
| bumps `minor` | New |
| bumps `patch` | Fixes |
| empty (`bun run changeset --empty`) with text | Docs |
| empty with no text | not in the notes |

The PR link and the issues it closes are added from the commit that added the changeset, so do not
write them in. `bun run check:changesets` checks every pending changeset against this format (the
`changeset status` job runs it). It refuses any paragraph that leads with one or two words and a
colon unless it is exactly `Behaviour change: `, `Action needed: ` or `Docs: ` followed by text on
the same line: so `behaviour change:`, `Behavior change:`, `Breaking change:`, `Behaviour change:`
with the text on the next line, a bold `**Behaviour change:**` and `Note:` all fail. A labeled
paragraph before the summary fails too.

```md
---
'@noctcore/auth': minor
---

`auth.reauthenticate` now reports the session it ends to the `onSessionsRevoked` hooks.

Behaviour change: the `onSessionsRevoked` hooks now run on every reauthentication, with the reason `reauthenticate`.

Action needed: a hook that deletes data for every reason it does not list should add `reauthenticate` to that list.

Docs: /learn/revocation-races/

The hooks run right after the revoke, whether or not the reissue then succeeds, and a session.revoked
audit event is written with the same reason. A hook that throws is logged and cannot fail the step-up.
```

The `@noctcore/harness/changesets-changelog` hook (set in `config.json`) renders the package changelog
entries, and `harness release-notes` (`bun run release-notes`) the rest, both from this format. See
`RELEASING.md`.
