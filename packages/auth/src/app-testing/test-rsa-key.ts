/**
 * The test identity provider's RS256 key: a fixed RSA-2048 key, private half
 * included, published in this file on purpose. It is a test key, the same in
 * every install, so anyone can sign an ID token with it: a token it signs
 * proves nothing, and a real provider setup, whose key set is the real
 * issuer's, refuses it (A247). It signs only inside a test process, through
 * `testOidcProvider`, which refuses to run under `NODE_ENV` production.
 *
 * Generated once with node:crypto (`generateKeyPairSync('rsa', { modulusLength: 2048 })`,
 * exported as a JWK). Its key id is the RFC 7638 thumbprint, computed where
 * it is used (oidc-provider.ts).
 *
 * Guide: Build, "Testing your app".
 */
export const TEST_OIDC_RSA_KEY = {
  kty: 'RSA',
  n: 'xOv86rjfwhyrZqOk3AbZUkipUy0VmaerLw0N5sfGFnouYbZzOjMa489T3_QSt2lcI_yEAkO0To2XIyLjjZzOwLch8g6i8-XhKVnJGAWMXlXmPR6SvLgIjG4EpTC6wqxnCaQb88I9y7ml-gJoDqU268BnbmTbfCChWOC1JQVvwxj58OpZzW8ztZpfAF6Y70JOJy5PGY9c-ocfpPzTcL8-5BZ2CaJ90aGykG0vUgM-zcRPdTZvmXV98Lj_VMmNsPPeOz8qT8Sj1t8gEOoGeQUTF159zL_hhhCDd59XoNs5E7BQaiJ6a9m8onJOgVII51henafywfaxorlqh5M6cPivgQ',
  e: 'AQAB',
  d: 'W8r6xRoTM74pfQQgf8VcMv8BRG8U9-CF62jVEhQNl8IHMi_aMUb2lzq4iQHnt5dlXAuu0rS8rTaokmMGWlITY8H6ENtsb5oOBeMp2gi8EJKkwIN_4yM7g4_FRTtx0000up8aaIYi8tRB353qOOl1WxpVHHXnL0qxQLzTs8N_qsZ9YoH0WsdibDPIW3U5vM-d49yxrKsEnKzkOmMoWrMbiE-zV3B2gLS6k7lwLuOyDYWYlsZIe7mdhL8w6YRwcosiMRfdYWz-zjHH-lthcjr3vcv0d5Xm8X132_e5UbeqN6UzTeNrbfD9rhghYLec00V9q9NcIh0TH-HfQql1gekp',
  p: '7g26N64XXwnW0bMGlPGA5r1mt3uflSurcbLk78hr5253dNrQmfDOdqsoAM8kSa03OkALJ0BJ5XlIX8j_ZtKQgQJKmxBh7g6dBEivtUsecgVhjDt5UUawzSU5yl2j1yKJ1AGZy3TLIx0xCOibsyGhAiV4SkeAkdQENgybss-QpKM',
  q: '08Rx6H8FcNeOMgBQVGBb0Sv4ZSAFLXbYdDsmFB9V7SEOxdxJA3dYdTXRTixbpHJRxOFsoS4_aAiKRi1PHlz-uJsmfn_Vv0wkPyqc8cfDasjW-wM-nthGhDtLRdqVF7aQIyGM2edEC1De_ziAuW9wms4IQwZRNXbYQFSjCWmNOYs',
  dp: 'Wq2X9YW3GViiH5bWNv4XX81dxx6sFyJfWBwQ4NWzZKDLmBORylHUE5f20PgWlooIs4OZvAXdIDAmxXXG89_Zc4rv6ElBRHEElpEpfSF0I3KxSb2N5MvMpRg8_zzUICrj3YIOl1WR23pPJ1mTlZSFxE-JlqHN876TLBN5a49tRYk',
  dq: 'elRGgMmveOnsCFJKFRO8tm4yBSikFQlMLIhmjMU1O9AW2pFP1CLDBKJcEE5reelX9uVJfSpcElqslbFivOV3d2iYqgZqkSEI5zxUgQ6mgi8WkNXk_Jlu0r_10Zpc-d_KD6E33kBL_EVxK_mV0ojfgW13NFCX5MyMS00ZCTziCdU',
  qi: 'k-H4dzdtijEXch3hLQQZEBjNB9bB1HCJFja6BKomeV8Tmzxo0lqpwUHcBilCqOiuZf_zG8Xy4xsI03PgCY9Wd1USPl7l4t4NeGq4J9tSVqL-ikBBPAtAy58wpwEaUuOIMYrKTrJkSDuM8AB2h5sYwHsMpMkzEO6ArUadRm59Jk8',
} as const;
