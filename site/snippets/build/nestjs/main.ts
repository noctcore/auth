import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { configureTrustProxy, csrfGate } from '@noctcore/auth-nestjs';
import { AppModule } from './app.module';

const app = await NestFactory.create(AppModule);

// The CSRF check, ahead of the body parsers Nest adds when the app starts:
// a refused request is answered before its body is read.
app.use(csrfGate(app));

// Express's req.ip now counts the same hops as the auth flows.
configureTrustProxy(app, process.env);
app.enableShutdownHooks();

await app.listen(Number(process.env.PORT ?? 3000));
