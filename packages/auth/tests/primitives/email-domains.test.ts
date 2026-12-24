// The domain policy behind `email.domainPolicy`: the rule syntax (exact
// domains, `*.` for subdomains), matching by whole labels on the normalised
// domain, entries resolved through the same normaliser in either IDN
// spelling, the startup refusals, and a policy function that fails closed.
import { describe, expect, it, vi } from 'vitest';

import {
  resolveEmailDomainPolicy,
  type EmailDomainPolicy,
  type EmailDomainPolicyErrorHandler,
} from '../../src/shared/email-domains';
import {
  resolveEmailNormalizer,
  type EmailNormalizer,
  type EmailPolicy,
} from '../../src/shared/email';
import { setup } from '../flows/setup';
import { AuthConfigError } from '../../src/shared/errors';
import { disposableDomainRules } from '../../src/disposable-domains';

const quiet = () => undefined;

function policy(
  option: EmailDomainPolicy | undefined,
  normalize: EmailPolicy | EmailNormalizer = 'standard',
  onError: EmailDomainPolicyErrorHandler = quiet,
) {
  const emails = resolveEmailNormalizer(normalize, quiet);
  const decide = resolveEmailDomainPolicy(option, emails, onError);

  /** Whether the address (normalised first, as the flows do) may come in. */
  return (address: string): boolean => {
    const verdict = emails(address);

    if (!verdict.ok) throw new Error(`the test address ${address} is not valid`);

    return decide(verdict.email);
  };
}

const BUCHER_UNICODE = 'bücher.de';
const BUCHER_ASCII = 'xn--bcher-kva.de';

describe('no policy', () => {
  it('lets every domain in', () => {
    const admits = policy(undefined);

    expect(admits('a@example.com')).toBe(true);
    expect(admits('a@mailinator.com')).toBe(true);
  });
});

describe('an exact entry', () => {
  const admits = policy({ deny: ['example.com'] });

  it('matches that domain in any case or surrounding whitespace', () => {
    expect(admits('a@example.com')).toBe(false);
    expect(admits('A@EXAMPLE.COM')).toBe(false);
    expect(admits('  a@Example.Com ')).toBe(false);
  });

  it('never matches a subdomain, a longer name or the domain as a prefix', () => {
    expect(admits('a@mail.example.com')).toBe(true);
    expect(admits('a@evilexample.com')).toBe(true);
    expect(admits('a@example.com.evil.net')).toBe(true);
    expect(admits('a@example.co')).toBe(true);
  });

  it('is resolved through the normaliser, so its own case does not matter', () => {
    const upper = policy({ deny: ['EXAMPLE.Com'] });

    expect(upper('a@example.com')).toBe(false);
  });
});

describe('a wildcard entry', () => {
  const admits = policy({ deny: ['*.example.com'] });

  it('matches every subdomain at any depth', () => {
    expect(admits('a@mail.example.com')).toBe(false);
    expect(admits('a@a.b.c.example.com')).toBe(false);
    expect(admits('a@evil.com.example.com')).toBe(false);
  });

  it('never matches the domain itself or a name that only ends in the same letters', () => {
    expect(admits('a@example.com')).toBe(true);
    expect(admits('a@evilexample.com')).toBe(true);
    expect(admits('a@xexample.com')).toBe(true);
    expect(admits('a@mail.evilexample.com')).toBe(true);
    expect(admits('a@example.com.evil.net')).toBe(true);
  });

  it('can name a whole top-level domain', () => {
    const tld = policy({ deny: ['*.test'] });

    expect(tld('a@example.test')).toBe(false);
    expect(tld('a@a.b.test')).toBe(false);
    expect(tld('a@example.com')).toBe(true);
  });

  it('covers the domain too only when it is listed as well', () => {
    const both = policy({ deny: ['example.com', '*.example.com'] });

    expect(both('a@example.com')).toBe(false);
    expect(both('a@mail.example.com')).toBe(false);
    expect(both('a@example.org')).toBe(true);
  });
});

describe('allow and deny together', () => {
  it('with allow, only a matching domain gets in', () => {
    const admits = policy({ allow: ['acme.com', '*.acme.com'] });

    expect(admits('a@acme.com')).toBe(true);
    expect(admits('a@eu.acme.com')).toBe(true);
    expect(admits('a@acme.co')).toBe(false);
    expect(admits('a@notacme.com')).toBe(false);
    expect(admits('a@acme.com.evil.net')).toBe(false);
  });

  it('deny wins over allow', () => {
    const admits = policy({ allow: ['*.acme.com'], deny: ['contractors.acme.com'] });

    expect(admits('a@eu.acme.com')).toBe(true);
    expect(admits('a@contractors.acme.com')).toBe(false);
  });

  it('an empty deny list denies nothing', () => {
    expect(policy({ deny: [] })('a@example.com')).toBe(true);
  });
});

describe('internationalised domains', () => {
  it('under standard, an entry in Unicode matches the punycode addresses are stored in', () => {
    const admits = policy({ deny: [BUCHER_UNICODE, `*.${BUCHER_UNICODE}`] });

    expect(admits(`a@${BUCHER_ASCII}`)).toBe(false);
    expect(admits(`a@mail.${BUCHER_ASCII}`)).toBe(false);
    expect(admits('a@bucher.de')).toBe(true);
  });

  it('under standard, a punycode entry matches as written', () => {
    expect(policy({ deny: [BUCHER_ASCII] })(`a@${BUCHER_ASCII.toUpperCase()}`)).toBe(false);
  });

  it('under unicode, a punycode entry matches the Unicode form addresses are stored in', () => {
    const admits = policy({ deny: [BUCHER_ASCII, `*.${BUCHER_ASCII}`] }, 'unicode');

    expect(admits(`a@${BUCHER_UNICODE}`)).toBe(false);
    expect(admits('a@BÜCHER.DE')).toBe(false);
    expect(admits('a@bücher.de')).toBe(false);
    expect(admits(`a@mail.${BUCHER_UNICODE}`)).toBe(false);
    expect(admits('a@bucher.de')).toBe(true);
  });

  it('under unicode, an upper-case punycode entry and a Unicode entry match too', () => {
    expect(policy({ deny: ['XN--BCHER-KVA.DE'] }, 'unicode')(`a@${BUCHER_UNICODE}`)).toBe(false);
    expect(policy({ deny: ['BÜCHER.DE'] }, 'unicode')(`a@${BUCHER_UNICODE}`)).toBe(false);
  });

  it('refuses an entry whose punycode does not decode, under unicode', () => {
    expect(() => policy({ deny: ['xn--zzzzzzzzzzzzzz.de'] }, 'unicode')).toThrow(AuthConfigError);
  });
});

describe('a custom normaliser', () => {
  // Folds one provider's alias domain onto its main one and keeps a trailing dot.
  const folding: EmailNormalizer = (email) => {
    const value = email.trim().toLowerCase();

    if (!/^[a-z0-9.+-]+@[a-z0-9.-]+$/u.test(value)) return null;

    return value.replace(/@googlemail\.com(\.?)$/u, '@gmail.com$1');
  };

  it('matches the domain it produces, so an alias domain is the main one', () => {
    const admits = policy({ deny: ['gmail.com'] }, folding);

    expect(admits('a@googlemail.com')).toBe(false);
    expect(admits('a@gmail.com')).toBe(false);
  });

  it('matches a domain the normaliser keeps a trailing dot on as the same host', () => {
    expect(policy({ deny: ['gmail.com'] }, folding)('a@gmail.com.')).toBe(false);
    expect(policy({ deny: ['gmail.com.'] }, folding)('a@gmail.com')).toBe(false);
    expect(policy({ deny: ['*.example.com'] }, folding)('a@mail.example.com..')).toBe(false);
  });

  it('refuses a wildcard entry the normaliser rewrites out of its subdomain', () => {
    const flattening: EmailNormalizer = (email) =>
      /^[a-z0-9]+@[a-z0-9.]+$/u.test(email) ? email.replace(/@a\./u, '@') : null;

    expect(() => policy({ deny: ['*.example.com'] }, flattening)).toThrow(
      /email\.domainPolicy\.deny has an entry/u,
    );
  });
});

describe('a custom normaliser that keeps case and accepts both IDN spellings', () => {
  // Trims only: the domain keeps whatever case and IDN form was typed.
  const keeping: EmailNormalizer = (email) => {
    const value = email.trim();

    return /^[^\s@,;:<>()"\\[\]]+@[^\s@,;:<>()"\\[\]]+$/u.test(value) ? value : null;
  };

  it('a deny rule matches every case of the domain', () => {
    const admits = policy({ deny: ['evil.com', '*.evil.com'] }, keeping);

    expect(admits('u@EVIL.com')).toBe(false);
    expect(admits('u@Evil.Com')).toBe(false);
    expect(admits('u@MAIL.EVIL.COM')).toBe(false);
    expect(admits('u@good.com')).toBe(true);
  });

  it('a deny rule written in upper case matches too', () => {
    expect(policy({ deny: ['EVIL.COM'] }, keeping)('u@evil.com')).toBe(false);
  });

  it('a deny rule matches both IDN spellings, whichever one it was written in', () => {
    for (const rule of [BUCHER_UNICODE, BUCHER_ASCII, 'BÜCHER.DE']) {
      const admits = policy({ deny: [rule, `*.${rule}`] }, keeping);

      expect(admits(`u@${BUCHER_ASCII}`)).toBe(false);
      expect(admits(`u@${BUCHER_UNICODE}`)).toBe(false);
      expect(admits('u@BÜCHER.DE')).toBe(false);
      expect(admits('u@XN--BCHER-KVA.DE')).toBe(false);
      expect(admits(`u@mail.${BUCHER_UNICODE}`)).toBe(false);
      expect(admits('u@bucher.de')).toBe(true);
    }
  });

  it('an allow rule lets in every spelling of its domain and nothing else', () => {
    const admits = policy({ allow: ['acme.com', BUCHER_UNICODE] }, keeping);

    expect(admits('u@ACME.com')).toBe(true);
    expect(admits(`u@${BUCHER_ASCII}`)).toBe(true);
    expect(admits('u@BÜCHER.de')).toBe(true);
    expect(admits('u@acme.co')).toBe(false);
  });

  it('a policy function gets one canonical spelling: lowercase punycode', () => {
    const decide = vi.fn(() => 'allow' as const);
    const admits = policy(decide, keeping);

    admits('u@BÜCHER.DE');
    admits(`u@${BUCHER_UNICODE}`);
    admits('u@XN--BCHER-KVA.DE');
    admits('u@EVIL.com');

    expect(decide.mock.calls).toEqual([
      [BUCHER_ASCII],
      [BUCHER_ASCII],
      [BUCHER_ASCII],
      ['evil.com'],
    ]);
  });

  // Each ends in a dot only once the URL parser has converted it: the
  // ideographic, fullwidth and halfwidth full stops map to `.`, and a soft
  // hyphen after a dot is dropped.
  const DOTTED = ['evil.com。', 'evil.com．', 'evil.com｡', 'evil.com.­'];

  it('a deny rule matches a domain that ends in a dot only after conversion', () => {
    const admits = policy({ deny: ['evil.com', '*.evil.com'] }, keeping);

    for (const domain of [...DOTTED, 'mail.evil.com。'])
      expect(admits(`u@${domain}`), domain).toBe(false);

    expect(admits('u@mail。evil.com')).toBe(false);
    expect(admits('u@mail．evil｡com')).toBe(false);
    expect(admits('u@good.com。')).toBe(true);
  });

  it('an allow rule lets in its domain with such a dot, and nothing else', () => {
    const admits = policy({ allow: ['acme.com', '*.acme.com'] }, keeping);

    for (const domain of ['acme.com。', 'acme.com．', 'acme.com｡', 'acme.com.­', 'mail.acme.com。'])
      expect(admits(`u@${domain}`), domain).toBe(true);

    for (const domain of [...DOTTED, 'mail.evil.com。'])
      expect(admits(`u@${domain}`), domain).toBe(false);
  });

  it('a policy function gets the domain without the converted dot', () => {
    const decide = vi.fn(() => 'allow' as const);
    const admits = policy(decide, keeping);

    for (const domain of [...DOTTED, 'mail.evil.com。']) admits(`u@${domain}`);

    expect(decide.mock.calls).toEqual([
      ['evil.com'],
      ['evil.com'],
      ['evil.com'],
      ['evil.com'],
      ['mail.evil.com'],
    ]);
  });

  it('the disposable-domain list denies such a spelling of a listed domain', () => {
    const admits = policy({ deny: [...disposableDomainRules] }, keeping);

    for (const domain of [
      'mailinator.com。',
      'mailinator.com．',
      'mailinator.com｡',
      'mailinator.com.­',
      'a.mailinator.com。',
    ])
      expect(admits(`u@${domain}`), domain).toBe(false);

    expect(admits('u@acme.com。')).toBe(true);
  });

  it('refuses a domain with nothing left once its dots are removed, without asking a function', () => {
    const decide = vi.fn(() => 'allow' as const);

    expect(policy(decide, keeping)('u@。')).toBe(false);
    expect(decide).not.toHaveBeenCalled();
    expect(policy({ deny: ['evil.com'] }, keeping)('u@。')).toBe(false);
    expect(policy({ deny: ['evil.com'] }, keeping)('u@good.com')).toBe(true);
  });

  it.each(['。', 'a\u200D.evil.com', '*.\u05D0a.com', '.evil.com', 'evil..com', 'evil.。com'])(
    'refuses at startup the entry %j, which has no canonical spelling',
    (entry) => {
      expect(() => policy({ deny: [entry] }, keeping)).toThrow(AuthConfigError);
    },
  );

  // Names the URL parser refuses on every runtime (a right-to-left letter next
  // to a left-to-right one, a zero-width joiner, a leading combining mark) or
  // would read as more than a host (`%`), each with a full stop from another
  // script at the end or in the middle, and names with an empty label. None
  // has a reliable list of labels, so every policy refuses them.
  const UNREADABLE = [
    '\u05D0a.evil.com。',
    '\u05D0a.evil。com',
    'a\u200D.evil.com。',
    'a\u200D.evil。com',
    '\u0301a.evil.com。',
    '\u0301a.evil。com',
    'a%41.evil.com',
    'a%41.evil。com',
    '.evil.com',
    'evil..com',
    'mail.。evil.com',
  ];

  it('a wildcard and an exact deny rule refuse a name with no canonical spelling', () => {
    for (const rules of [['evil.com', '*.evil.com'], ['*.evil.com'], ['evil.com']]) {
      const admits = policy({ deny: rules }, keeping);

      for (const domain of UNREADABLE)
        expect(admits(`u@${domain}`), `${domain} ${rules.join()}`).toBe(false);

      expect(admits('u@good.com')).toBe(true);
    }
  });

  it('an allow rule never lets in a name with no canonical spelling', () => {
    const admits = policy({ allow: ['evil.com', '*.evil.com'] }, keeping);

    for (const domain of UNREADABLE) expect(admits(`u@${domain}`), domain).toBe(false);

    expect(admits('u@mail.evil.com')).toBe(true);
  });

  it('a policy function is never asked about a name with no canonical spelling', () => {
    const decide = vi.fn(() => 'allow' as const);
    const admits = policy(decide, keeping);

    for (const domain of UNREADABLE) expect(admits(`u@${domain}`), domain).toBe(false);

    expect(decide).not.toHaveBeenCalled();
    expect(admits('u@mail.evil.com')).toBe(true);
    expect(decide.mock.calls).toEqual([['mail.evil.com']]);
  });

  // A malformed `xn--` label: Node, Bun and Deno refuse it, workerd's parser
  // keeps it as a label. Either way it never slips past a rule.
  const BAD_PUNYCODE = [
    'xn--zz.evil.com',
    'xn--zz.evil.com。',
    'xn--zz.evil。com',
    'XN--ZZ.EVIL｡COM',
  ];

  it('a malformed punycode label is refused or read label by label, never let past a rule', () => {
    const wildcard = policy({ deny: ['*.evil.com'] }, keeping);
    const exactAllow = policy({ allow: ['evil.com'] }, keeping);
    const decide = vi.fn(() => 'allow' as const);
    const decider = policy(decide, keeping);

    for (const domain of BAD_PUNYCODE) {
      expect(wildcard(`u@${domain}`), domain).toBe(false);
      expect(exactAllow(`u@${domain}`), domain).toBe(false);
      decider(`u@${domain}`);
    }

    // Asked only where the runtime reads the labels, and then in canonical form.
    for (const [domain] of decide.mock.calls as unknown as [string][])
      expect(domain).toBe('xn--zz.evil.com');
  });

  it('the disposable-domain list refuses a name with no canonical spelling under a listed domain', () => {
    const admits = policy({ deny: [...disposableDomainRules] }, keeping);

    for (const domain of [
      'xn--zz.mailinator。com',
      'xn--zz.mailinator.com。',
      '\u05D0a.mailinator。com',
      'a%41.mailinator.com',
      'mailinator..com',
    ])
      expect(admits(`u@${domain}`), domain).toBe(false);

    expect(admits('u@acme.com')).toBe(true);
  });

  it('a policy function gets punycode under the unicode policy too', () => {
    const decide = vi.fn(() => 'allow' as const);

    policy(decide, 'unicode')(`u@${BUCHER_UNICODE}`);

    expect(decide).toHaveBeenCalledWith(BUCHER_ASCII);
  });
});

describe('startup refusals', () => {
  it.each([
    ['a string', 'example.com'],
    ['an array', ['example.com']],
    ['null', null],
    ['a number', 1],
  ])('refuses %s as the policy', (_, option) => {
    expect(() => policy(option as never)).toThrow(
      'email.domainPolicy must be { allow?, deny? } lists of domains or a function',
    );
  });

  it('refuses an unknown key, so a typo cannot leave a list unapplied', () => {
    expect(() => policy({ block: ['example.com'] } as never)).toThrow(
      'email.domainPolicy has an unknown key "block": use allow or deny',
    );
  });

  it('refuses an empty allow list, which would refuse every address', () => {
    expect(() => policy({ allow: [] })).toThrow(
      'email.domainPolicy.allow is empty, which refuses every address: leave it out to allow every domain',
    );
  });

  it('refuses a list that is not an array', () => {
    expect(() => policy({ deny: 'example.com' } as never)).toThrow(
      'email.domainPolicy.deny must be an array of domains',
    );

    expect(() => policy({ allow: 'example.com' } as never)).toThrow(
      'email.domainPolicy.allow must be an array of domains',
    );
  });

  it('refuses an entry that is not a string', () => {
    expect(() => policy({ allow: [42] } as never)).toThrow(
      'email.domainPolicy.allow must list domains as strings',
    );
  });

  it.each([
    'localhost',
    '*',
    '*.',
    'exa mple.com',
    'example..com',
    '*.*.example.com',
    'ex*ample.com',
    'a@example.com',
    'bücher.de@example.com',
    'bücher.de/path',
    'bücher.de:8080',
    'büch\ter.de',
    'exa\tmple.com',
    '127.0.0.1',
    '',
  ])('refuses %j, which is not a domain the normaliser accepts', (entry) => {
    expect(() => policy({ deny: [entry] })).toThrow(
      `email.domainPolicy.deny has an entry that is not a domain email.normalize accepts: ${JSON.stringify(entry)} (write a host name such as example.com, or *.example.com for its subdomains)`,
    );
  });
});

describe('a policy function', () => {
  it('gets the normalised domain and decides', () => {
    const decide = vi.fn((domain: string) => (domain === 'blocked.com' ? 'deny' : 'allow'));
    const admits = policy(decide);

    expect(admits('A@Blocked.COM')).toBe(false);
    expect(admits('a@example.com')).toBe(true);
    expect(decide.mock.calls).toEqual([['blocked.com'], ['example.com']]);
  });

  it('gets the domain without a trailing dot a custom normaliser kept', () => {
    const decide = vi.fn(() => 'allow' as const);
    const keepDot: EmailNormalizer = (email) => (/^[a-z]+@[a-z.]+$/u.test(email) ? email : null);

    policy(decide, keepDot)('a@example.com.');

    expect(decide).toHaveBeenCalledWith('example.com');
  });

  it('denies, and logs a fixed message, for any answer but allow or deny', () => {
    const onError = vi.fn();

    for (const answer of ['ALLOW', true, undefined, Promise.resolve('allow')]) {
      expect(policy(() => answer as never, 'standard', onError)('a@example.com')).toBe(false);
    }

    expect(onError).toHaveBeenCalledTimes(4);

    expect(onError).toHaveBeenLastCalledWith(
      "email.domainPolicy returned neither 'allow' nor 'deny'; refusing the address",
    );
  });

  it('denies a plain deny without logging', () => {
    const onError = vi.fn();

    expect(policy(() => 'deny', 'standard', onError)('a@example.com')).toBe(false);
    expect(onError).not.toHaveBeenCalled();
  });

  it('denies when it throws, and logs only the error class, never the domain or the message', () => {
    const onError = vi.fn();

    const admits = policy(
      () => {
        throw new RangeError('secret.example.com is down');
      },
      'standard',
      onError,
    );

    expect(admits('a@secret.example.com')).toBe(false);

    expect(onError).toHaveBeenCalledWith('email.domainPolicy threw; refusing the address', {
      errorName: 'RangeError',
    });

    expect(JSON.stringify(onError.mock.calls)).not.toContain('secret');
  });

  it('names a thrown value that is not an Error by its type', () => {
    const onError = vi.fn();

    policy(
      () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error -- the case under test
        throw 'down';
      },
      'standard',
      onError,
    )('a@example.com');

    expect(onError).toHaveBeenCalledWith('email.domainPolicy threw; refusing the address', {
      errorName: 'string',
    });
  });
});

describe('a large list', () => {
  it('loads and decides every entry', () => {
    const deny = Array.from({ length: 20_000 }, (_, i) => `d${i}.example`);
    const admits = policy({ deny });

    expect(admits('a@d0.example')).toBe(false);
    expect(admits('a@d19999.example')).toBe(false);
    expect(admits('a@d20000.example')).toBe(true);
  });
});

/** Sealed, so its length is fixed, but its entries can still be written. */
const sealedList = (first: string): string[] => Object.seal([first]);

describe('a rule list is resolved once per list and normaliser', () => {
  /** A normaliser that counts the entries it is asked to resolve. */
  const counting = (name: EmailPolicy = 'standard') => vi.fn(resolveEmailNormalizer(name, quiet));

  const resolve = (option: EmailDomainPolicy, emails: ReturnType<typeof counting>) =>
    resolveEmailDomainPolicy(option, emails, quiet);

  /** The decision for an address every policy here keeps as it is. */
  const admits = (decide: ReturnType<typeof resolve>, address: string): boolean => {
    const verdict = resolveEmailNormalizer('standard', quiet)(address);

    if (!verdict.ok) throw new Error(`the test address ${address} is not valid`);

    return decide(verdict.email);
  };

  it('reuses a frozen list for the same normaliser, as allow or as deny', () => {
    const emails = counting();
    const list = Object.freeze(['a.example', '*.b.example']);

    resolve({ deny: list }, emails);

    const asked = emails.mock.calls.length;

    expect(asked).toBe(list.length);

    const denying = resolve({ deny: list }, emails);
    const allowing = resolve({ allow: list }, emails);

    expect(emails.mock.calls.length).toBe(asked);
    expect(admits(denying, 'a@x.b.example')).toBe(false);
    expect(admits(allowing, 'a@x.b.example')).toBe(true);
    expect(admits(allowing, 'a@c.example')).toBe(false);
  });

  it('resolves the same list again for another normaliser', () => {
    const list = Object.freeze(['a.example']);
    const standard = counting('standard');
    const ascii = counting('ascii');

    resolve({ deny: list }, standard);
    resolve({ deny: list }, ascii);

    expect(standard).toHaveBeenCalledTimes(1);
    expect(ascii).toHaveBeenCalledTimes(1);
  });

  it('follows a list that changed between calls: added, replaced, removed', () => {
    const emails = counting();
    const list = ['a.example'];
    const first = resolve({ deny: list }, emails);

    list.push('b.example');

    const added = resolve({ deny: list }, emails);

    list[0] = 'c.example';

    const replaced = resolve({ deny: list }, emails);

    list.pop();

    const removed = resolve({ deny: list }, emails);

    const decisions = (decide: ReturnType<typeof resolve>) =>
      ['a.example', 'b.example', 'c.example'].map((domain) => admits(decide, `a@${domain}`));

    expect(decisions(first)).toEqual([false, true, true]);
    expect(decisions(added)).toEqual([false, false, true]);
    expect(decisions(replaced)).toEqual([true, false, false]);
    expect(decisions(removed)).toEqual([true, true, false]);
  });

  /** How many indexed reads a second resolution makes of the list. */
  const readsAgain = (entries: string[]): number => {
    let reads = 0;

    const list = new Proxy(entries, {
      get(target, property, receiver): unknown {
        if (typeof property === 'string' && /^\d+$/u.test(property)) reads += 1;

        return Reflect.get(target, property, receiver);
      },
    });

    const emails = counting();

    resolve({ deny: list }, emails);
    reads = 0;
    resolve({ deny: list }, emails);

    return reads;
  };

  it('neither copies nor compares a frozen list of plain entries again', () => {
    expect(readsAgain(Object.freeze(['a.example', 'b.example']) as string[])).toBe(0);
    expect(readsAgain(['a.example', 'b.example'])).toBeGreaterThan(0);
  });

  it.each<[string, (read: () => string) => readonly string[]]>([
    [
      'a getter',
      (read) => Object.freeze(Object.defineProperty([''], 0, { get: read, enumerable: true })),
    ],
    [
      'its own iterator',
      (read) =>
        Object.freeze(
          Object.defineProperty(['a.example'], Symbol.iterator, {
            value: () => [read()][Symbol.iterator](),
          }),
        ),
    ],
    ['only sealed entries', (read) => sealedList(read())],
  ])('does not take a list with %s for one that cannot change', (_, build) => {
    let current = 'a.example';
    const list = build(() => current);
    const emails = counting();

    resolve({ deny: list }, emails);
    current = 'b.example';

    if (!Object.isFrozen(list)) (list as string[])[0] = current;

    const decide = resolve({ deny: list }, emails);

    expect(admits(decide, 'a@a.example')).toBe(true);
    expect(admits(decide, 'a@b.example')).toBe(false);
  });

  it('stores nothing for a custom normaliser', () => {
    const standard = resolveEmailNormalizer('standard', quiet);

    const normalize = vi.fn((email: string) => {
      const verdict = standard(email);

      return verdict.ok ? verdict.email : null;
    });

    const emails = resolveEmailNormalizer(normalize, quiet);
    const list = Object.freeze(['a.example']);

    normalize.mockClear();
    resolveEmailDomainPolicy({ deny: list }, emails, quiet);

    const asked = normalize.mock.calls.length;

    expect(asked).toBeGreaterThan(0);
    resolveEmailDomainPolicy({ deny: list }, emails, quiet);
    expect(normalize).toHaveBeenCalledTimes(asked * 2);
  });

  it('keeps no result for a list it refused', () => {
    const emails = counting();
    const list = ['a.example', 'not a domain'];

    expect(() => resolve({ deny: list }, emails)).toThrow(AuthConfigError);
    expect(() => resolve({ deny: list }, emails)).toThrow(AuthConfigError);

    list.pop();

    expect(admits(resolve({ deny: list }, emails), 'a@a.example')).toBe(false);
  });

  it('spares a second createAuth the work on the same list', () => {
    const list = Object.freeze(['w14-cache.example', '*.w14-cache.example']);
    let parsed = 0;

    vi.stubGlobal(
      'URL',
      class extends URL {
        constructor(url: string | URL, base?: string | URL) {
          super(url, base);

          if (String(url).includes('w14-cache')) parsed += 1;
        }
      },
    );

    try {
      setup({ email: { domainPolicy: { deny: list } } });

      const first = parsed;

      expect(first).toBeGreaterThanOrEqual(list.length);

      setup({ email: { domainPolicy: { deny: list } } });

      expect(parsed).toBe(first);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
