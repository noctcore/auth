---
'@noctcore/auth-drizzle': minor
---

`@noctcore/auth-drizzle` ships drizzle-kit snapshots in `migrations/meta`, so a copied migrations folder is one `drizzle-kit generate` can continue from.

Docs: /build/drizzle/

Copy `migrations/` with its `meta/` folder (`_journal.json`, `0000_snapshot.json`, `0001_snapshot.json`) into a fresh migrations folder. Copying over an existing `drizzle/meta` overwrites the app's own snapshots and journal. The schema file then exports every table the latest snapshot holds, the two OAuth tables included. An app without OAuth that skips `0001_provider_accounts.sql` also removes that journal tag and deletes `0001_snapshot.json`. A schema that leaves a snapshotted table out makes `drizzle-kit generate` write `DROP TABLE ... CASCADE`. The SQL files are unchanged.
