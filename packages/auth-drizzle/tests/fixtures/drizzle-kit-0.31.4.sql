CREATE TABLE "auth_counter" (
	"key" text PRIMARY KEY NOT NULL,
	"count" integer NOT NULL,
	"valid_until" timestamp (6) with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "auth_provider_account_owner" (
	"user_id" text PRIMARY KEY NOT NULL,
	"version" integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE TABLE "auth_provider_account" (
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
CREATE TABLE "auth_session_epoch" (
	"user_id" text PRIMARY KEY NOT NULL,
	"epoch" integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE TABLE "auth_session" (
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
CREATE TABLE "auth_token" (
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
CREATE INDEX "auth_counter_valid_until_idx" ON "auth_counter" USING btree ("valid_until");--> statement-breakpoint
CREATE INDEX "auth_session_user_id_created_at_idx" ON "auth_session" USING btree ("user_id","created_at");--> statement-breakpoint
CREATE INDEX "auth_session_valid_until_idx" ON "auth_session" USING btree ("valid_until");--> statement-breakpoint
CREATE INDEX "auth_token_expires_at_idx" ON "auth_token" USING btree ("expires_at");