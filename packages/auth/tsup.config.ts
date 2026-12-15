import { readFile, rm, writeFile } from 'node:fs/promises';
import { defineConfig } from 'tsup';

// Dual ESM and CommonJS output, each with its own declarations (.d.ts and
// .d.cts), because the apps that consume this package are CommonJS Nest builds
// (often tested under Jest, which cannot require an ES module) and ESM tools
// alike.
//
// The @oslojs primitives and arctic (the OAuth plugin's URL building and token
// response parsing) are ES modules only, so they are bundled into both outputs
// rather than required at runtime: the published package then has no runtime
// dependencies at all. @node-rs/argon2 stays external; it is an
// optional peer that only the /argon2 entry imports.
export default defineConfig({
  entry: {
    index: 'src/index.ts',
    argon2: 'src/password/argon2.ts',
    'password-policy': 'src/password/policy.ts',
    messages: 'src/messages.ts',
    cipher: 'src/cipher/aes-gcm.ts',
    // Verify-only readers of imported hashes: only apps that migrate carry them.
    'legacy-hashes': 'src/legacy-hashes/index.ts',
    testing: 'src/testing/index.ts',
    'two-factor': 'src/plugins/two-factor/index.ts',
    membership: 'src/plugins/membership/index.ts',
    invitations: 'src/plugins/invitations/index.ts',
    oauth: 'src/plugins/oauth/index.ts',
    'api-keys': 'src/plugins/api-keys/index.ts',
    'device-code': 'src/plugins/device-code/index.ts',
    // Its own entry: about 150 KB of domain names only the apps that import it carry.
    'disposable-domains': 'src/disposable-domains/index.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: true,
  target: 'es2022',
  noExternal: [/^@oslojs\//, /^arctic$/],
  external: ['@node-rs/argon2'],
  // The disposable-domain list is data: a source map of it would only repeat
  // the list (twice, with its sources), so its maps are dropped after the build.
  async onSuccess() {
    for (const file of ['dist/disposable-domains.js', 'dist/disposable-domains.cjs']) {
      await rm(`${file}.map`, { force: true });

      await writeFile(
        file,
        (await readFile(file, 'utf8')).replace(/\/\/# sourceMappingURL=\S+\s*$/u, ''),
      );
    }
  },
});
