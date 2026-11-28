// Wire constants from the IANA COSE registries (RFC 9052, RFC 9053). The only
// numbers the rest of the library uses; each table is frozen.

/** CBOR tags of the single-layer messages (RFC 9052 §2). */
export const MessageTag = Object.freeze({
  Encrypt0: 16,
  Mac0: 17,
  Sign1: 18,
} as const);

/** Common header parameter labels (RFC 9052 §3.1). */
export const HeaderLabel = Object.freeze({
  alg: 1,
  crit: 2,
  contentType: 3,
  kid: 4,
  iv: 5,
  partialIv: 6,
  counterSignature: 7,
} as const);

/** Algorithms this library implements (RFC 9053). */
export const Algorithm = Object.freeze({
  ES256: -7,
  ES384: -35,
  ES512: -36,
  EdDSA: -8,
  PS256: -37,
  PS384: -38,
  PS512: -39,
  'HS256/64': 4,
  HS256: 5,
  HS384: 6,
  HS512: 7,
  A128GCM: 1,
  A192GCM: 2,
  A256GCM: 3,
} as const);

/** COSE_Key common parameters (RFC 9052 §7.1). */
export const KeyLabel = Object.freeze({
  kty: 1,
  kid: 2,
  alg: 3,
  keyOps: 4,
  baseIv: 5,
} as const);

/** Key-type-specific parameters (RFC 9053 §7, RFC 8230 §4). Labels overlap
 * between key types: -1 is `crv` for EC2/OKP, `n` for RSA and `k` for
 * Symmetric. */
export const KeyParameter = Object.freeze({
  crv: -1,
  x: -2,
  y: -3,
  d: -4,
  // RSA
  n: -1,
  e: -2,
  rsaD: -3,
  p: -4,
  q: -5,
  dP: -6,
  dQ: -7,
  qInv: -8,
  otherPrimes: -9,
  // Symmetric
  k: -1,
} as const);

export const KeyType = Object.freeze({
  OKP: 1,
  EC2: 2,
  RSA: 3,
  Symmetric: 4,
} as const);

export const Curve = Object.freeze({
  'P-256': 1,
  'P-384': 2,
  'P-521': 3,
  X25519: 4,
  X448: 5,
  Ed25519: 6,
  Ed448: 7,
} as const);

/** COSE_Key `key_ops` values (RFC 9052 §7.1). */
export const KeyOperation = Object.freeze({
  sign: 1,
  verify: 2,
  encrypt: 3,
  decrypt: 4,
  wrapKey: 5,
  unwrapKey: 6,
  deriveKey: 7,
  deriveBits: 8,
  macCreate: 9,
  macVerify: 10,
} as const);
