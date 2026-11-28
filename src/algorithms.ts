import { fail } from './error.js';
import { Algorithm } from './labels.js';

// What each supported algorithm means in WebCrypto terms (RFC 9053, RFC 8230).

export type HashName = 'SHA-256' | 'SHA-384' | 'SHA-512';

export type SignatureAlgorithm =
  | { readonly kind: 'signature'; readonly id: number; readonly name: string; readonly family: 'ECDSA'; readonly hash: HashName }
  | { readonly kind: 'signature'; readonly id: number; readonly name: string; readonly family: 'EdDSA' }
  | { readonly kind: 'signature'; readonly id: number; readonly name: string; readonly family: 'RSA-PSS'; readonly hash: HashName; readonly saltLength: number };

export interface MacAlgorithm {
  readonly kind: 'mac';
  readonly id: number;
  readonly name: string;
  readonly hash: HashName;
  /** Bytes of the HMAC output that are sent: 8 for HS256/64 (RFC 9053 §3.1). */
  readonly tagLength: number;
}

export interface AeadAlgorithm {
  readonly kind: 'aead';
  readonly id: number;
  readonly name: string;
  readonly keyLength: number;
  /** AES-GCM in COSE: 96-bit nonce, 128-bit tag (RFC 9053 §4.1). */
  readonly ivLength: 12;
  readonly tagLength: 16;
}

export type AlgorithmEntry = SignatureAlgorithm | MacAlgorithm | AeadAlgorithm;
export type AlgorithmKind = AlgorithmEntry['kind'];

const ecdsa = (id: number, name: string, hash: HashName): SignatureAlgorithm => ({ kind: 'signature', id, name, family: 'ECDSA', hash });
const pss = (id: number, name: string, hash: HashName, saltLength: number): SignatureAlgorithm =>
  ({ kind: 'signature', id, name, family: 'RSA-PSS', hash, saltLength });
const hmac = (id: number, name: string, hash: HashName, tagLength: number): MacAlgorithm => ({ kind: 'mac', id, name, hash, tagLength });
const gcm = (id: number, name: string, keyLength: number): AeadAlgorithm => ({ kind: 'aead', id, name, keyLength, ivLength: 12, tagLength: 16 });

const ENTRIES: readonly AlgorithmEntry[] = [
  ecdsa(Algorithm.ES256, 'ES256', 'SHA-256'),
  ecdsa(Algorithm.ES384, 'ES384', 'SHA-384'),
  ecdsa(Algorithm.ES512, 'ES512', 'SHA-512'),
  { kind: 'signature', id: Algorithm.EdDSA, name: 'EdDSA', family: 'EdDSA' },
  // RFC 8230 §2: the salt is as long as the hash.
  pss(Algorithm.PS256, 'PS256', 'SHA-256', 32),
  pss(Algorithm.PS384, 'PS384', 'SHA-384', 48),
  pss(Algorithm.PS512, 'PS512', 'SHA-512', 64),
  hmac(Algorithm['HS256/64'], 'HS256/64', 'SHA-256', 8),
  hmac(Algorithm.HS256, 'HS256', 'SHA-256', 32),
  hmac(Algorithm.HS384, 'HS384', 'SHA-384', 48),
  hmac(Algorithm.HS512, 'HS512', 'SHA-512', 64),
  gcm(Algorithm.A128GCM, 'A128GCM', 16),
  gcm(Algorithm.A192GCM, 'A192GCM', 24),
  gcm(Algorithm.A256GCM, 'A256GCM', 32),
];

const TABLE: ReadonlyMap<number, AlgorithmEntry> = new Map(ENTRIES.map(entry => [entry.id, Object.freeze(entry)]));

const KIND_NAMES: Readonly<Record<AlgorithmKind, string>> = { signature: 'a signature', mac: 'a MAC', aead: 'an AEAD' };

export function lookupAlgorithm(id: unknown): AlgorithmEntry | undefined {
  return typeof id === 'number' ? TABLE.get(id) : undefined;
}

/** The entry for `id`, which must be a supported algorithm of `kind`, and in
 * `allowed` when that list is given. */
export function requireAlgorithm<Kind extends AlgorithmKind>(id: unknown, kind: Kind, allowed?: readonly number[]):
  Extract<AlgorithmEntry, { kind: Kind }> {
  const entry = lookupAlgorithm(id);
  if (entry === undefined) fail('unsupported-algorithm', `Unsupported algorithm ${String(id)}`);
  if (entry.kind !== kind) fail('unsupported-algorithm', `${entry.name} is not ${KIND_NAMES[kind]} algorithm`);
  if (allowed !== undefined && !allowed.includes(entry.id)) fail('algorithm-not-allowed', `${entry.name} is not in the allowed algorithms`);
  return entry as Extract<AlgorithmEntry, { kind: Kind }>;
}
