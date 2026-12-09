import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { configureTrustProxy, csrfGate } from '@noctcore/auth-nestjs';
import { AppModule } from './app.module';

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create(AppModule);

  // The CSRF check, ahead of the body parsers Nest adds when the app starts:
  // a refused request is answered before its body is read.
  app.use(csrfGate(app));

  // Express's own req.ip follows the same hop count the auth flows use.
  configureTrustProxy(app, process.env);

  await app.listen(Number(process.env.PORT ?? 3000));
}

void bootstrap();
