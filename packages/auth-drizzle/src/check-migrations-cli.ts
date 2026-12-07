#!/usr/bin/env node
// The `auth-drizzle-check-migrations` command; what it checks is in migration-cli.ts.
import { run } from './migration-cli';

process.exitCode = run(process.argv.slice(2), (line) => process.stdout.write(`${line}\n`));
