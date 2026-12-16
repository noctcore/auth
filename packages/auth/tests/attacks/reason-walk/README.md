Fixtures for the reason walk of A211 (`../audit-reasons.ts`). Each file writes
one audit reason in a way the walk once skipped. The A211 test loads them next
to `src` and fails unless the walk flags every one of them: the reason here is
spelled like a result code, so a walk that reaches it reports a collision, and
a shape it cannot follow is reported as unresolved. Nothing imports them.

The fixtures in `pairs/` are for the pairing of reasons with result codes; see
`pairs/README.md`.
