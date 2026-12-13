---
'@noctcore/auth-drizzle': patch
---

`@noctcore/auth-drizzle` ships drizzle-kit snapshots in `migrations/meta`, so a copied migrations folder is one `drizzle-kit generate` can continue from.

Docs: /build/drizzle/

Copy `migrations/` with its `meta/` folder (`_journal.json`, `0000_snapshot.json`, `0001_snapshot.json`). The SQL files are unchanged. `drizzle-kit generate` against a schema that exports the library tables writes nothing until that schema changes, and then only the change.
