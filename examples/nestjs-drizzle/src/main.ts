// Runs the example against docker-compose.yml's PostgreSQL (or the
// DATABASE_URL in the environment or .env). Run `npm run db:migrate` first.
import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { configureTrustProxy, csrfGate } from '@noctcore/auth-nestjs';
import { AppModule } from './app.module';
import { readConfig } from './config';

const config = readConfig(process.env);
const app = await NestFactory.create(AppModule.withConfig(config));

// #region boot
// The CSRF check, ahead of the body parsers Nest adds when the app starts:
// a refused request is answered before its body is read.
app.use(csrfGate(app));

// Express's own req.ip follows the same hop count the auth flows use.
configureTrustProxy(app, process.env);
app.enableShutdownHooks();
// #endregion boot

const port = Number(process.env['PORT'] ?? 3000);

await app.listen(port);
process.stdout.write(`listening on http://localhost:${port}\n`);
