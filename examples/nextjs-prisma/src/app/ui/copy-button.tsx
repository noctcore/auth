'use client';

import { useState } from 'react';

/** Copies a one-time value to the clipboard and says whether it worked. */
export function CopyButton({ label, text }: { readonly label: string; readonly text: string }) {
  const [said, setSaid] = useState('');

  const copy = () => {
    navigator.clipboard.writeText(text).then(
      () => setSaid('Copied.'),
      () => setSaid('Copying did not work here: select the text and copy it instead.'),
    );
  };

  return (
    <span className="copy">
      <button type="button" className="button secondary" onClick={copy}>
        {label}
      </button>
      <span className="form-status" role="status">
        {said}
      </span>
    </span>
  );
}
