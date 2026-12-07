-- Reverses 0001_provider_accounts.sql: drops the OAuth plugin's tables and
-- every link in them. No one can sign in through a provider until the accounts
-- are linked again. The migration check refuses this file on purpose; run it by
-- hand, before down/0000_auth_tables.down.sql when you undo both.
DROP TABLE IF EXISTS "auth_provider_account_owner";
--> statement-breakpoint
DROP TABLE IF EXISTS "auth_provider_account";
