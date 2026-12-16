// A door called through `Function.prototype.apply`.
import { refuse, type Refusal } from '../../../src/core/hooks';

export function doorApply(): Refusal {
  return refuse.apply(undefined, ['invalid_credentials', 'forbidden']);
}
