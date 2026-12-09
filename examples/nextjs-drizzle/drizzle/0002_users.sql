-- The app's own user table (src/lib/schema.ts). The user store reads and writes
-- id, email, email_verified, password_hash and deleted_at through the column
-- map in src/lib/auth.ts; role and created_at are the app's.
CREATE TABLE "users" (
	"id" text PRIMARY KEY NOT NULL,
	"email" text NOT NULL,
	"email_verified" boolean DEFAULT false NOT NULL,
	"password_hash" text,
	"role" text DEFAULT 'member' NOT NULL,
	"deleted_at" timestamp (3) with time zone,
	"created_at" timestamp (3) with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "users_email_unique" UNIQUE("email")
);
