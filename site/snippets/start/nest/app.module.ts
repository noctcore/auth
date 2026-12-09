import { Module } from '@nestjs/common';
import { AuthModule, trustedHopsFromEnv } from '@noctcore/auth-nestjs';
import { auth } from './auth';
import { AuthController } from './auth.controller';

const csrfSecret = process.env.CSRF_SECRET;

if (!csrfSecret) throw new Error('Set CSRF_SECRET to 32 random bytes or more');

@Module({
  imports: [
    AuthModule.forRoot({
      auth,
      // TRUST_PROXY: the number of proxies in front of the server that append
      // to X-Forwarded-For. Unset is 0 here and refused in production.
      trustedHops: trustedHopsFromEnv(process.env),
      csrf: {
        // Not the auth secret: a different value of 32 bytes or more.
        secrets: [csrfSecret],
        allowedOrigins: [process.env.APP_ORIGIN ?? 'http://localhost:3000'],
      },
    }),
  ],
  controllers: [AuthController],
})
export class AppModule {}
