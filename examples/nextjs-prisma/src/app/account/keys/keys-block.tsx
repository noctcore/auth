'use client';

import { useCallback, useId, useState } from 'react';
import type { ActionState } from '@/lib/action-state';
import { ActionForm, type Csrf } from '../../ui/action-form';
import { Block } from '../../ui/block';
import { CopyButton } from '../../ui/copy-button';
import { CheckField, Field } from '../../ui/field';
import { focusOnMount } from '../../ui/focus';
import type { MintedKey } from './actions';

type Action<T = undefined> = (previous: ActionState<T>, form: FormData) => Promise<ActionState<T>>;

/** A key as the list shows it: never the secret, which the store does not have. */
export interface ListedKey {
  readonly id: string;
  readonly prefix: string;
  readonly name: string;
  readonly scopes: readonly string[];
  /** Already formatted on the server, so server and browser render the same text. */
  readonly expires: string;
  readonly lastUsed: string;
}

interface KeysBlockProps {
  readonly keys: readonly ListedKey[];
  readonly scopes: readonly string[];
  readonly csrf: Csrf;
  readonly createKey: Action<MintedKey>;
  readonly revokeKey: Action;
}

/** Making a key (shown once), the keys already made, and revoking one. */
export function KeysBlock({ keys, scopes, csrf, createKey, revokeKey }: KeysBlockProps) {
  const [minted, setMinted] = useState<MintedKey | null>(null);
  const lifetime = useId();

  const onMinted = useCallback((value: MintedKey | undefined) => {
    if (value !== undefined) setMinted(value);
  }, []);

  return (
    <Block
      title="API keys"
      description="A key lets a script call /api/v1/account as you, with only the scopes it holds. It outlives this session, so making one needs a recent password."
    >
      {minted === null ? null : (
        <div className="stack minted" data-testid="minted-key">
          <p>
            <strong>{minted.name}</strong>: copy the key now. Only its hash is stored, so it is
            shown only once.
          </p>
          <code ref={focusOnMount} tabIndex={-1} className="secret" data-testid="api-key">
            {minted.token}
          </code>
          <p className="hint">
            Try it from the kit folder: <code>API_KEY=… npm run whoami</code>
          </p>
          <div className="row">
            <CopyButton label="Copy the key" text={minted.token} />
            <button type="button" className="button secondary" onClick={() => setMinted(null)}>
              Done
            </button>
          </div>
        </div>
      )}
      <ActionForm
        action={createKey}
        csrf={csrf}
        label="Make a key"
        submit="Make a key"
        busy="Making the key…"
        purpose="make an API key"
        resetOnSuccess
        onSuccess={onMinted}
      >
        <Field
          name="name"
          label="Name"
          hint="What uses it: CI deploy, a laptop script."
          maxLength={64}
        />
        <div className="field">
          <label htmlFor={lifetime}>Expires after</label>
          <select id={lifetime} name="expiresIn" defaultValue="30d">
            <option value="7d">7 days</option>
            <option value="30d">30 days</option>
            <option value="90d">90 days</option>
          </select>
        </div>
        {scopes.map((scope) => (
          <CheckField key={scope} name="scope" value={scope} label={scope} defaultChecked />
        ))}
      </ActionForm>
      {keys.length === 0 ? (
        <p className="hint">No keys yet.</p>
      ) : (
        <ul className="sessions" aria-label="API keys">
          {keys.map((key) => (
            <li key={key.id} className="session">
              <div>
                <p className="session-name">
                  {key.name} <code className="badge">{key.prefix}</code>
                </p>
                <p className="session-meta">
                  {key.scopes.join(', ')} · {key.expires} · {key.lastUsed}
                </p>
              </div>
              <ActionForm
                action={revokeKey}
                csrf={csrf}
                label={`Revoke ${key.name}`}
                submit="Revoke"
                busy="Revoking…"
                tone="danger"
                className="form inline"
              >
                <input type="hidden" name="id" value={key.id} />
              </ActionForm>
            </li>
          ))}
        </ul>
      )}
    </Block>
  );
}
