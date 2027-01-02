// The walks A241 runs over an account export: the document against the deny
// list, and the type tree (read by ./export-type-tree.ts, which loads the
// compiler and so only where files can be read) against the same names.
//
// The deny list: a field name that names a secret, and a value shaped like
// one. Names are compared in lower case with everything but letters and
// digits taken out (`password_hash` is `passwordhash`):
// - denied anywhere in the name: `password`, `hash`, `secret`, `seed`,
//   `cipher`, `cookie`, `otpauth`;
// - denied as the whole name or its end: `token`, `tokens`, `code`, `codes`,
//   `key`, `sessionid`, `storekey`.
// So `recoveryCodesLeft`, `accessTokenKept` and `tokenState` pass and
// `recoveryCodes`, `accessToken` and `tokenHash` do not. Values: 64 hex
// digits in a row (a SHA-256: a session's store key, a token or key hash),
// a password hash format (`$argon2`, `$scrypt`, `$2b$`, `$pbkdf2`, the test
// hasher's `plain$v1$`), an `otpauth://` URI, a base32 TOTP secret, and any
// secret the caller names (the ones the stores and the flows hold for the
// account), anywhere inside a string.
const DENIED_ANYWHERE = ['password', 'hash', 'secret', 'seed', 'cipher', 'cookie', 'otpauth'];
const DENIED_AT_END = ['token', 'tokens', 'code', 'codes', 'key', 'sessionid', 'storekey'];

const SECRET_SHAPES: readonly (readonly [RegExp, string])[] = [
  [/[0-9a-f]{64}/iu, 'a SHA-256 in hex'],
  [/^\$(?:argon2|scrypt|2[aby]\$|pbkdf2)/u, 'a password hash'],
  [/^plain\$v\d+\$/u, 'a password hash'],
  [/otpauth:\/\//iu, 'an otpauth URI'],
  [/^[A-Z2-7]{26,}=*$/u, 'a base32 secret'],
];

/** Why a field name is on the deny list, or null. */
export function deniedName(name: string): string | null {
  const key = name.toLowerCase().replace(/[^a-z0-9]/gu, '');

  for (const part of DENIED_ANYWHERE) if (key.includes(part)) return `names ${part}`;

  for (const end of DENIED_AT_END) if (key.endsWith(end)) return `ends in ${end}`;

  return null;
}

/** Why a string value looks like a secret or holds one of `secrets`, or null. */
export function deniedValue(value: string, secrets: readonly string[]): string | null {
  for (const [shape, what] of SECRET_SHAPES) if (shape.test(value)) return `is ${what}`;

  for (const secret of secrets) if (value.includes(secret)) return 'holds a secret the stores keep';

  return null;
}

/** Every field and value of a document on the deny list, as `path: why`. */
export function walkDocument(value: unknown, secrets: readonly string[], path = '$'): string[] {
  if (typeof value === 'string') {
    const why = deniedValue(value, secrets);

    return why ? [`${path}: ${why}`] : [];
  }

  if (Array.isArray(value))
    return value.flatMap((entry: unknown, index) =>
      walkDocument(entry, secrets, `${path}[${index}]`),
    );

  if (typeof value !== 'object' || value === null) return [];

  return Object.entries(value).flatMap(([name, entry]) => {
    const why = deniedName(name);

    return [
      ...(why ? [`${path}.${name}: ${why}`] : []),
      ...walkDocument(entry, secrets, `${path}.${name}`),
    ];
  });
}

/** The shape of a type, as the schema comparison and the name walk read it. */
export type TypeNode =
  | { readonly kind: 'string' | 'number' | 'boolean' | 'null' }
  | { readonly kind: 'literal'; readonly value: string | number }
  | { readonly kind: 'array'; readonly items: TypeNode }
  | { readonly kind: 'union'; readonly of: readonly TypeNode[] }
  | {
      readonly kind: 'object';
      readonly properties: Readonly<
        Record<string, { readonly optional: boolean; readonly type: TypeNode }>
      >;
    };

/** Every field name in a type tree on the deny list, as `path: why`. */
export function walkType(node: TypeNode, path = '$'): string[] {
  switch (node.kind) {
    case 'array':
      return walkType(node.items, `${path}[]`);
    case 'union':
      return node.of.flatMap((member) => walkType(member, path));
    case 'object':
      return Object.entries(node.properties).flatMap(([name, property]) => {
        const why = deniedName(name);

        return [
          ...(why ? [`${path}.${name}: ${why}`] : []),
          ...walkType(property.type, `${path}.${name}`),
        ];
      });
    case 'string':
    case 'number':
    case 'boolean':
    case 'null':
    case 'literal':
      return [];
  }
}

/** Whether `value` is of the shape `node` describes, exactly: no field more, none less. */
export function conforms(value: unknown, node: TypeNode): boolean {
  switch (node.kind) {
    case 'string':
    case 'number':
    case 'boolean':
      return typeof value === node.kind && (node.kind !== 'number' || Number.isFinite(value));
    case 'null':
      return value === null;
    case 'literal':
      return value === node.value;
    case 'array':
      return Array.isArray(value) && value.every((entry: unknown) => conforms(entry, node.items));
    case 'union':
      return node.of.some((member) => conforms(value, member));

    case 'object': {
      if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;

      const fields = value as Record<string, unknown>;

      if (Object.keys(fields).some((name) => !(name in node.properties))) return false;

      return Object.entries(node.properties).every(([name, property]) =>
        name in fields ? conforms(fields[name], property.type) : property.optional,
      );
    }
  }
}
