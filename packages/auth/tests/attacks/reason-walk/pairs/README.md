Fixtures for the pairing of A211's reason walk (`../../audit-reasons.ts`):
each file writes a failure whose code is chosen or changed away from where
its reason is written. The A211 test loads them with the source and checks
the pairs the walk records for each one (the reasons are `fixture_*`), or
that it reports the failure as unpaired when the walk cannot follow it.
Nothing imports them.
