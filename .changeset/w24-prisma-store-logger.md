---
'@noctcore/auth-prisma': patch
---

A `logger` given to `PrismaUserStore` that throws or rejects no longer fails the sign-up or ends the process: its error is ignored.
