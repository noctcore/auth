Fixtures for the pairing of A211's reason walk (`../../audit-reasons.ts`):
each file writes a failure whose code is chosen or changed away from where
its reason is written. The A211 test loads them with the source and checks
the exact pairs the walk records for each `recode-*` file (the reasons are
`fixture_*`), and that it reports each `unpaired-*` file as unpaired, the
walk cannot follow it. `recode-hook-conditional.ts` checks that a spread of
`a ? { ... } : {}` in a hook list registers the hooks of its literals and is
not reported. `recode-spread-held.ts` and `recode-refusal-held.ts` build
the re-coded failure in an untyped `const` where no failure is expected and
only then return it. Nothing imports them.
