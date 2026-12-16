// A refusal written as a literal where `Refusal | null` is expected.
import type { Refusal } from '../../../src/core/hooks';

export const refusalOrNull = (): Refusal | null => ({
  refuse: true,
  code: 'forbidden',
  reason: 'invalid_credentials',
});
