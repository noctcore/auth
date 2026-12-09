// The two ends of a mailed link: what the mailer prints, and how the page
// reads the token back out of the fragment.
import type { Mailer } from '@noctcore/auth';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { tokenFromFragment } from '../src/app/ui/fragment';
import { createMailer } from '../src/lib/mailer';

describe('tokenFromFragment', () => {
  it('reads and decodes the token', () => {
    expect(tokenFromFragment('#abc123')).toBe('abc123');
    expect(tokenFromFragment('#a%2Bb')).toBe('a+b');
  });

  it('answers null for no token or one that does not decode', () => {
    expect(tokenFromFragment('')).toBeNull();
    expect(tokenFromFragment('#')).toBeNull();
    expect(tokenFromFragment('#%zz')).toBeNull();
  });
});

describe('createMailer without an outbox', () => {
  const event: Parameters<Mailer['send']>[0] = {
    type: 'verify-email',
    to: 'ada@example.com',
    userId: 'u1',
    url: 'http://localhost:3300/verify-email#secret-token',
    expiresAt: new Date(0),
    dedupeKey: 'k',
  };

  const printed = async (dev: boolean): Promise<string> => {
    const write = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);

    await createMailer(undefined, dev).send(event);

    return write.mock.calls.map(([chunk]) => String(chunk)).join('');
  };

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('prints the link under next dev, labelled dev only', async () => {
    const output = await printed(true);

    expect(output).toContain('[mail] verify-email to ada@example.com');
    expect(output).toContain('dev only');
    expect(output).toContain('#secret-token');
  });

  it('never prints the link anywhere else', async () => {
    const output = await printed(false);

    expect(output).toContain('[mail] verify-email to ada@example.com');
    expect(output).not.toContain('secret-token');
  });
});
