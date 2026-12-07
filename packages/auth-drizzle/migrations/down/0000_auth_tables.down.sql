-- Reverses 0000_auth_tables.sql: drops the library's tables and every row in
-- them. Every user is signed out and every pending link and code stops
-- working. The migration check refuses this file on purpose; run it by hand.
DROP TABLE IF EXISTS "auth_counter";
--> statement-breakpoint
DROP TABLE IF EXISTS "auth_session_epoch";
--> statement-breakpoint
DROP TABLE IF EXISTS "auth_session";
--> statement-breakpoint
DROP TABLE IF EXISTS "auth_token";
