/**
 * The bound on legacy verifies in one process, for `migratingHasher`. Each
 * verify of an old format costs its format's CPU (a cost 12 bcrypt verify
 * about 0.3 s of JavaScript), and login pays it on every attempt against an
 * imported account, a locked one included. Without a bound, every verify
 * started runs at once and shares the event loop with every other request.
 *
 * At most `active` verifies run; the rest wait in lines keyed by the stored
 * hash, served in turn, so a flood against one account holds at most one
 * place at a time ahead of the others waiting. Login takes a place with
 * `admit` before it counts the attempt: past `active + queued` verifies in
 * all, or `perHash` for one stored hash, there is no place, and login answers
 * `rate_limited` instead.
 *
 * Lines are keyed by the stored hash value, not by account: accounts whose
 * stored values are identical (imports that share one fixed salt and one
 * password) share a line and a `perHash` allowance.
 *
 * A sign-in that presents a valid trusted-device cookie for the account (the
 * owner's defence against a lockout flood) may also take a place from a small
 * reserve beyond those bounds, so a flood that fills them does not refuse the
 * owner. Each stored hash may hold one reserve place at a time, and
 * `TRUSTED_RESERVE` are held in all, so one cookie, or a copy of it, cannot
 * use up the reserve: it takes valid cookies for `TRUSTED_RESERVE` other
 * still-imported accounts to do that. The reserve is bounded, so a stolen
 * cookie cannot grow the wait past it.
 */

/**
 * Reserve places, in all, that sign-ins with a trusted-device cookie may hold
 * at once: each is past `active + queued` in all or past `perHash` for its
 * stored hash, and a stored hash holds at most one.
 */
const TRUSTED_RESERVE = 4;

export interface VerifyQueueLimits {
  /** Verifies that run at once. */
  readonly active: number;
  /** Verifies that may wait at once, over all stored hashes. */
  readonly queued: number;
  /** Verifies of one stored hash, running, waiting or admitted, at once. */
  readonly perHash: number;
}

/** A place `admit` holds for one verify: `run` it once, or `cancel` it. */
export interface VerifyPlace {
  run<T>(task: () => Promise<T>): Promise<T>;
  /** Gives the place back unused. Does nothing once `run` was called. */
  cancel(): void;
}

export class VerifyQueue {
  readonly #limits: VerifyQueueLimits;
  /** Verifies running, admitted or waiting, in all and per stored hash. */
  #held = 0;
  readonly #heldPer = new Map<string, number>();
  /** Stored hashes that hold a reserve place. */
  readonly #reserved = new Set<string>();
  #running = 0;
  /** One line per stored hash with a verify waiting; Map order is the turn order. */
  readonly #lines = new Map<string, Array<() => void>>();

  constructor(limits: VerifyQueueLimits) {
    this.#limits = limits;
  }

  /**
   * A place for one verify of `stored`, or null when there is none: the
   * verifies held in all reach `active + queued`, or those of `stored` reach
   * `perHash`. When `trusted`, a place past either bound is a reserve place,
   * given while `stored` holds none and fewer than `TRUSTED_RESERVE` are held
   * in all. Synchronous, so a burst of sign-ins cannot all pass the check
   * before any of them holds a place.
   */
  admit(stored: string, trusted = false): VerifyPlace | null {
    const full =
      this.#held >= this.#limits.active + this.#limits.queued ||
      (this.#heldPer.get(stored) ?? 0) >= this.#limits.perHash;

    const reserve = full && trusted;

    if (full) {
      if (!trusted || this.#reserved.has(stored) || this.#reserved.size >= TRUSTED_RESERVE)
        return null;
    }

    this.#hold(stored);

    if (reserve) this.#reserved.add(stored);

    let state: 'held' | 'used' = 'held';

    return {
      run: (task) => {
        if (state === 'used') return Promise.reject(new Error('VerifyPlace already used'));

        state = 'used';

        return this.#runHeld(stored, task, reserve);
      },
      cancel: () => {
        if (state === 'used') return;

        state = 'used';
        this.#unhold(stored, reserve);
      },
    };
  }

  /**
   * Runs `task` once a slot is free, without a place taken first: for the
   * verifies that wait however long it takes (a signed-in user's password
   * check). It counts toward the bound `admit` checks.
   */
  run<T>(stored: string, task: () => Promise<T>): Promise<T> {
    this.#hold(stored);

    return this.#runHeld(stored, task);
  }

  async #runHeld<T>(stored: string, task: () => Promise<T>, reserve = false): Promise<T> {
    try {
      if (this.#running < this.#limits.active) this.#running += 1;
      else await this.#wait(stored);

      try {
        return await task();
      } finally {
        this.#release();
      }
    } finally {
      this.#unhold(stored, reserve);
    }
  }

  #hold(stored: string): void {
    this.#held += 1;
    this.#heldPer.set(stored, (this.#heldPer.get(stored) ?? 0) + 1);
  }

  #unhold(stored: string, reserve: boolean): void {
    this.#held -= 1;

    if (reserve) this.#reserved.delete(stored);

    const left = (this.#heldPer.get(stored) as number) - 1;

    if (left > 0) this.#heldPer.set(stored, left);
    else this.#heldPer.delete(stored);
  }

  /** Waits in `stored`'s line until a finishing verify hands its slot over. */
  #wait(stored: string): Promise<void> {
    return new Promise((resolve) => {
      const line = this.#lines.get(stored);

      if (line) line.push(resolve);
      else this.#lines.set(stored, [resolve]);
    });
  }

  /**
   * Hands the slot to the first line in turn, which then goes to the back if
   * it still has a verify waiting; with nobody waiting, frees the slot.
   */
  #release(): void {
    const first = this.#lines.entries().next();

    if (first.done) {
      this.#running -= 1;

      return;
    }

    const [stored, line] = first.value;
    const next = line.shift() as () => void;

    this.#lines.delete(stored);

    if (line.length > 0) this.#lines.set(stored, line);

    next();
  }
}
