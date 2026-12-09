// What every Server Action of the app answers. Shared by the actions and
// the client forms, so it holds types only.

/** The proof an action asks for before it runs: a recent password, or a second-factor code. */
export type Proof = 'password' | 'code';

/** `code` is the public refusal code; `needs` opens the matching prompt in the form. */
export interface Refused {
  readonly ok: false;
  readonly code: string;
  readonly needs?: Proof;
}

export type ActionState<T = undefined> =
  { readonly ok: true; readonly message?: string; readonly value?: T } | Refused | null;

/** The form fields a proof prompt adds to its form. */
export const PROOF_FIELDS = { password: 'proofPassword', code: 'proofCode' } as const;
