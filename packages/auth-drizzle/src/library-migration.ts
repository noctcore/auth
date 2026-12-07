// The package's own migration, as text: the check compares a CREATE TABLE of a
// library table with the definitions here. A test keeps it equal to
// migrations/0000_auth_tables.sql, the file an app applies.
export const LIBRARY_MIGRATION = `-- @noctcore/auth-drizzle: the library's tables (PostgreSQL). New tables only;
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
`;
