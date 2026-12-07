-- @noctcore/auth-drizzle: the OAuth plugin's tables (PostgreSQL). New tables
-- only; down/0001_provider_accounts.down.sql removes them again. Leave them out
-- if the app does not use @noctcore/auth/oauth.
--
-- auth_provider_account.access_token and refresh_token hold a provider's
-- tokens only when the app keeps them, as its cipher wrote them. No foreign key
-- to your user table: call unlinkAll(userId) on the store when you delete a user.
-- An auth_provider_account_owner row is written when an unlink finds an account
-- of the user to remove, and stays after the last one goes: delete it with the
-- user if you want none left.

CREATE TABLE IF NOT EXISTS "auth_provider_account" (
	"provider" text NOT NULL,
	"subject" text NOT NULL,
	"user_id" text NOT NULL,
	"issuer" text,
	"created_at" timestamp (3) with time zone NOT NULL,
	"access_token" text,
	"refresh_token" text,
	"access_token_expires_at" timestamp (3) with time zone,
	CONSTRAINT "auth_provider_account_pkey" PRIMARY KEY("provider","subject"),
	CONSTRAINT "auth_provider_account_user_id_provider_key" UNIQUE("user_id","provider")
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "auth_provider_account_owner" (
	"user_id" text PRIMARY KEY NOT NULL,
	"version" integer DEFAULT 0 NOT NULL
);
