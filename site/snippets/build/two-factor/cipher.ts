import { aesGcmCipher } from '@noctcore/auth/cipher';

// Each key is 32 random bytes as base64 (`openssl rand -base64 32`), kept with
// your other secrets, never in the database the ciphertexts live in.
export const cipher = aesGcmCipher({
  keys: {
    k1: process.env.TOTP_KEY_K1 ?? '',
    // To rotate: add a key here and make it current. Rows written under k1
    // keep decrypting for as long as k1 stays listed.
    // k2: process.env.TOTP_KEY_K2 ?? '',
  },
  current: 'k1',
});
