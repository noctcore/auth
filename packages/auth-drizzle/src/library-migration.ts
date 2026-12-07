// The package's own migrations, as text, by file name: the check compares a
// CREATE TABLE of a library table with the definitions here. A test keeps them
// equal to the files in migrations/, the files an app applies.
export const LIBRARY_MIGRATIONS: Readonly<Record<string, string>> = {
  '0000_auth_tables.sql': `-- @noctcore/auth-drizzle: the library's tables (PostgreSQL). New tables only;
-- down/0000_auth_tables.down.sql removes them again. Your user table is not here:
-- it stays yours (spread authUserColumns() into it, or map your columns).
-- Leave out auth_session, auth_session_epoch and auth_counter if sessions and
-- counters live in Redis.
--
-- No column holds a secret in the clear: auth_token.hash is a SHA-256 or an
-- HMAC of the token, auth_session.id the SHA-256 of the session token. Your
-- own queries should not select those two columns, nor the password hash.

CREATE TABLE IF NOT EXISTS "auth_token" (
	"purpose" text NOT NULL,
	"user_id" text NOT NULL,
	"hash" text NOT NULL,
	"expires_at" timestamp (3) with time zone NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"data" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"created_at" timestamp (3) with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "auth_token_pkey" PRIMARY KEY("user_id","purpose"),
	CONSTRAINT "auth_token_purpose_hash_key" UNIQUE("purpose","hash")
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "auth_token_expires_at_idx" ON "auth_token" USING btree ("expires_at");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "auth_session" (
	"id" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"epoch" integer NOT NULL,
	"created_at" double precision NOT NULL,
	"authenticated_at" double precision NOT NULL,
	"last_active_at" double precision NOT NULL,
	"expires_at" double precision NOT NULL,
	"idle_timeout_ms" double precision NOT NULL,
	"remember_me" boolean NOT NULL,
	"persistent_cookie" boolean NOT NULL,
	"ip" text NOT NULL,
	"user_agent" text NOT NULL,
	"attributes" jsonb,
	"valid_until" timestamp (6) with time zone NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "auth_session_user_id_created_at_idx" ON "auth_session" USING btree ("user_id","created_at");
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "auth_session_valid_until_idx" ON "auth_session" USING btree ("valid_until");
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "auth_session_epoch" (
	"user_id" text PRIMARY KEY NOT NULL,
	"epoch" integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS "auth_counter" (
	"key" text PRIMARY KEY NOT NULL,
	"count" integer NOT NULL,
	"valid_until" timestamp (6) with time zone NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS "auth_counter_valid_until_idx" ON "auth_counter" USING btree ("valid_until");
`,
  '0001_provider_accounts.sql': `-- @noctcore/auth-drizzle: the OAuth plugin's tables (PostgreSQL). New tables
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
`,
};
