import type { Value } from 'pure-cbor';
import { CoseError, fail } from './error.js';
import { fromBase64Url, toBase64Url } from './bytes.js';
import { decodeStrict } from './cbor.js';
import { lookupAlgorithm } from './algorithms.js';
import { isLabel } from './headers.js';
import { Curve, KeyLabel, KeyOperation, KeyParameter, KeyType } from './labels.js';
import { resolveKey } from './key-use.js';
import type { AlgorithmEntry } from './algorithms.js';
import type { Label } from './headers.js';
import type { ImportedKey, KeyInput } from './key-use.js';

// COSE_Key (RFC 9052 §7, RFC 9053 §7, RFC 8230 §4) <-> WebCrypto CryptoKey.
// Both directions go through JWK, the one key format every WebCrypto accepts
// for every key type here.

/** A COSE_Key as a map from labels to values. */
export type CoseKeyMap = ReadonlyMap<Label, Value>;

export interface ImportOptions {
  /** The algorithm the key will be used with. Required for RSA and
   * Symmetric keys (WebCrypto binds the hash or cipher at import) unless the
   * COSE_Key has `alg`; must match it if both are given. */
  readonly algorithm?: number;
  /** Import only the public part of a private EC2, OKP or RSA key. */
  readonly publicOnly?: boolean;
  /** Allow exportKey on the result. Default false. */
  readonly extractable?: boolean;
}

export interface ExportOptions {
  /** Include `d` (and RSA's CRT parameters). Default false: public parameters
   * only. Symmetric keys always include `k`. */
  readonly includePrivate?: boolean;
  /** Written as `kid`. Defaults to the imported key's. */
  readonly keyId?: Uint8Array;
  /** Written as `alg`. Defaults to the imported key's. */
  readonly algorithm?: number;
}

interface CurveInfo { readonly id: number; readonly jwkName: string; readonly size: number }
const EC2_CURVES: ReadonlyMap<number, CurveInfo> = new Map([
  [Curve['P-256'], { id: Curve['P-256'], jwkName: 'P-256', size: 32 }],
  [Curve['P-384'], { id: Curve['P-384'], jwkName: 'P-384', size: 48 }],
  [Curve['P-521'], { id: Curve['P-521'], jwkName: 'P-521', size: 66 }],
]);

const RSA_PRIVATE: readonly (readonly [number, string])[] = [
  [KeyParameter.rsaD, 'd'], [KeyParameter.p, 'p'], [KeyParameter.q, 'q'],
  [KeyParameter.dP, 'dp'], [KeyParameter.dQ, 'dq'], [KeyParameter.qInv, 'qi'],
];

// ---------------------------------------------------------------- reading the map

function toKeyMap(coseKey: Uint8Array | CoseKeyMap): CoseKeyMap {
  const value = coseKey instanceof Uint8Array ? decodeStrict(coseKey, 'COSE_Key', 'invalid-key') : coseKey;
  if (!(value instanceof Map)) fail('invalid-key', 'A COSE_Key must be a map');
  for (const label of value.keys()) {
    if (!isLabel(label)) fail('invalid-key', 'COSE_Key labels must be integers or text strings');
  }
  return value as CoseKeyMap;
}

function optionalBytes(keyMap: CoseKeyMap, label: number, name: string): Uint8Array | undefined {
  if (!keyMap.has(label)) return undefined;
  const value = keyMap.get(label);
  if (!(value instanceof Uint8Array)) fail('invalid-key', `COSE_Key ${name} must be a byte string`);
  return value;
}

function requiredBytes(keyMap: CoseKeyMap, label: number, name: string, length?: number): Uint8Array {
  const value = optionalBytes(keyMap, label, name);
  if (value === undefined || value.length === 0) fail('invalid-key', `COSE_Key is missing ${name}`);
  if (length !== undefined && value.length !== length) fail('invalid-key', `COSE_Key ${name} must be ${length} bytes, not ${value.length}`);
  return value;
}

function optionalInteger(keyMap: CoseKeyMap, label: number, name: string): number | undefined {
  if (!keyMap.has(label)) return undefined;
  const value = keyMap.get(label);
  if (typeof value === 'string') fail('unsupported-key', `COSE_Key ${name} ${JSON.stringify(value)} is not supported`);
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) fail('invalid-key', `COSE_Key ${name} must be an integer`);
  return value;
}

function keyOperations(keyMap: CoseKeyMap): ReadonlySet<number> | undefined {
  if (!keyMap.has(KeyLabel.keyOps)) return undefined;
  const operations = keyMap.get(KeyLabel.keyOps);
  if (!Array.isArray(operations) || operations.length === 0) fail('invalid-key', 'COSE_Key key_ops must be a non-empty array');
  return new Set((operations as readonly Value[]).map(operation => {
    if (typeof operation !== 'number') fail('unsupported-key', 'COSE_Key key_ops must be integers');
    return operation;
  }));
}

/** WebCrypto usages allowed by key_ops (RFC 9052 §7.1), from the defaults. */
function allowedUsages(defaults: readonly KeyUsage[], operations: ReadonlySet<number> | undefined): KeyUsage[] {
  if (operations === undefined) return [...defaults];
  const permits: Readonly<Record<string, readonly number[]>> = {
    sign: [KeyOperation.sign, KeyOperation.macCreate],
    verify: [KeyOperation.verify, KeyOperation.macVerify],
    encrypt: [KeyOperation.encrypt],
    decrypt: [KeyOperation.decrypt],
  };
  const usages = defaults.filter(usage => (permits[usage] ?? []).some(operation => operations.has(operation)));
  if (usages.length === 0) fail('invalid-key', 'key_ops allows none of the operations this key could do');
  return usages;
}

function requireFamily(entry: AlgorithmEntry | undefined, accepts: (entry: AlgorithmEntry) => boolean, keyTypeName: string): void {
  if (entry !== undefined && !accepts(entry)) fail('key-mismatch', `${entry.name} cannot be used with a ${keyTypeName} key`);
}

// ---------------------------------------------------------------- import

interface ImportPlan {
  readonly jwk: JsonWebKey;
  readonly parameters: AlgorithmIdentifier | EcKeyImportParams | RsaHashedImportParams | HmacImportParams;
  readonly usages: readonly KeyUsage[];
}

function planEc2(keyMap: CoseKeyMap, entry: AlgorithmEntry | undefined, isPrivate: boolean): ImportPlan {
  requireFamily(entry, candidate => candidate.kind === 'signature' && candidate.family === 'ECDSA', 'EC2');
  const curveId = optionalInteger(keyMap, KeyParameter.crv, 'crv');
  const curve = curveId === undefined ? undefined : EC2_CURVES.get(curveId);
  if (curve === undefined) fail('unsupported-key', `EC2 curve ${String(curveId)} is not supported`);
  if (typeof keyMap.get(KeyParameter.y) === 'boolean') fail('unsupported-key', 'Compressed EC2 points are not supported');
  const jwk: JsonWebKey = {
    kty: 'EC', crv: curve.jwkName,
    x: toBase64Url(requiredBytes(keyMap, KeyParameter.x, 'x', curve.size)),
    y: toBase64Url(requiredBytes(keyMap, KeyParameter.y, 'y', curve.size)),
  };
  if (isPrivate) jwk.d = toBase64Url(requiredBytes(keyMap, KeyParameter.d, 'd', curve.size));
  return { jwk, parameters: { name: 'ECDSA', namedCurve: curve.jwkName }, usages: isPrivate ? ['sign'] : ['verify'] };
}

function planOkp(keyMap: CoseKeyMap, entry: AlgorithmEntry | undefined, isPrivate: boolean): ImportPlan {
  requireFamily(entry, candidate => candidate.kind === 'signature' && candidate.family === 'EdDSA', 'OKP');
  const curveId = optionalInteger(keyMap, KeyParameter.crv, 'crv');
  if (curveId !== Curve.Ed25519) fail('unsupported-key', `OKP curve ${String(curveId)} is not supported (only Ed25519)`);
  // WebCrypto needs x with d; COSE lets a private key omit it.
  const jwk: JsonWebKey = { kty: 'OKP', crv: 'Ed25519', x: toBase64Url(requiredBytes(keyMap, KeyParameter.x, 'x', 32)) };
  if (isPrivate) jwk.d = toBase64Url(requiredBytes(keyMap, KeyParameter.d, 'd', 32));
  return { jwk, parameters: { name: 'Ed25519' }, usages: isPrivate ? ['sign'] : ['verify'] };
}

function planRsa(keyMap: CoseKeyMap, entry: AlgorithmEntry | undefined, isPrivate: boolean): ImportPlan {
  if (entry === undefined) fail('invalid-key', 'RSA keys need an algorithm (alg in the key, or the algorithm option)');
  if (entry.kind !== 'signature' || entry.family !== 'RSA-PSS') fail('key-mismatch', `${entry.name} cannot be used with an RSA key`);
  if (keyMap.has(KeyParameter.otherPrimes)) fail('unsupported-key', 'Multi-prime RSA keys are not supported');
  const jwk: JsonWebKey = {
    kty: 'RSA',
    n: toBase64Url(requiredBytes(keyMap, KeyParameter.n, 'n')),
    e: toBase64Url(requiredBytes(keyMap, KeyParameter.e, 'e')),
  };
  if (isPrivate) {
    const privateFields = jwk as Record<string, unknown>;
    for (const [label, name] of RSA_PRIVATE) privateFields[name] = toBase64Url(requiredBytes(keyMap, label, name));
  }
  return { jwk, parameters: { name: 'RSA-PSS', hash: entry.hash }, usages: isPrivate ? ['sign'] : ['verify'] };
}

function planSymmetric(keyMap: CoseKeyMap, entry: AlgorithmEntry | undefined): ImportPlan {
  if (entry === undefined) fail('invalid-key', 'Symmetric keys need an algorithm (alg in the key, or the algorithm option)');
  const secret = requiredBytes(keyMap, KeyParameter.k, 'k');
  const jwk: JsonWebKey = { kty: 'oct', k: toBase64Url(secret) };
  if (entry.kind === 'mac') {
    return { jwk, parameters: { name: 'HMAC', hash: entry.hash, length: secret.length * 8 }, usages: ['sign', 'verify'] };
  }
  if (entry.kind === 'aead') {
    if (secret.length !== entry.keyLength) fail('invalid-key', `${entry.name} needs a ${entry.keyLength}-byte key, not ${secret.length}`);
    return { jwk, parameters: { name: 'AES-GCM' }, usages: ['encrypt', 'decrypt'] };
  }
  return fail('key-mismatch', `${entry.name} cannot be used with a Symmetric key`);
}

/** Import a COSE_Key (its CBOR bytes, or the decoded map) into WebCrypto. */
export async function importKey(coseKey: Uint8Array | CoseKeyMap, options?: ImportOptions): Promise<ImportedKey> {
  const keyMap = toKeyMap(coseKey);
  const keyType = optionalInteger(keyMap, KeyLabel.kty, 'kty');
  if (keyType === undefined) fail('invalid-key', 'COSE_Key is missing kty');
  const keyAlgorithm = optionalInteger(keyMap, KeyLabel.alg, 'alg');
  const requested = options?.algorithm;
  if (requested !== undefined && keyAlgorithm !== undefined && requested !== keyAlgorithm) {
    fail('key-mismatch', `The key is for algorithm ${keyAlgorithm}, not ${requested}`);
  }
  const algorithm = requested ?? keyAlgorithm;
  const entry = lookupAlgorithm(algorithm);
  if (algorithm !== undefined && entry === undefined) fail('unsupported-algorithm', `Unsupported algorithm ${algorithm}`);
  const keyId = optionalBytes(keyMap, KeyLabel.kid, 'kid');
  const baseIv = optionalBytes(keyMap, KeyLabel.baseIv, 'Base IV');
  const operations = keyOperations(keyMap);
  const privateLabel = keyType === KeyType.RSA ? KeyParameter.rsaD : KeyParameter.d;
  const isPrivate = options?.publicOnly !== true && keyType !== KeyType.Symmetric && keyMap.has(privateLabel);
  let plan: ImportPlan;
  switch (keyType) {
    case KeyType.EC2: plan = planEc2(keyMap, entry, isPrivate); break;
    case KeyType.OKP: plan = planOkp(keyMap, entry, isPrivate); break;
    case KeyType.RSA: plan = planRsa(keyMap, entry, isPrivate); break;
    case KeyType.Symmetric: plan = planSymmetric(keyMap, entry); break;
    default: return fail('unsupported-key', `Key type ${keyType} is not supported`);
  }
  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await globalThis.crypto.subtle.importKey('jwk', plan.jwk, plan.parameters, options?.extractable === true,
      allowedUsages(plan.usages, operations));
  } catch (error) {
    if (error instanceof CoseError) throw error;
    return fail('invalid-key', `WebCrypto rejected the key: ${error instanceof Error ? error.message : String(error)}`, error);
  }
  return Object.freeze({ cryptoKey, algorithm, keyId, baseIv });
}

// ---------------------------------------------------------------- export

function jwkBytes(jwk: JsonWebKey, field: string): Uint8Array {
  const text = (jwk as Record<string, unknown>)[field];
  const bytes = typeof text === 'string' ? fromBase64Url(text) : undefined;
  if (bytes === undefined) fail('invalid-key', `WebCrypto exported no valid ${field}`);
  return bytes;
}

const JWK_CURVES: Readonly<Record<string, number>> = { 'P-256': Curve['P-256'], 'P-384': Curve['P-384'], 'P-521': Curve['P-521'] };

/** Export a CryptoKey (which must be extractable) as a COSE_Key map. Encode
 * it with pure-cbor: `encode(map, { deterministic: true })`. */
export async function exportKey(key: KeyInput, options?: ExportOptions): Promise<Map<Label, Value>> {
  const resolved = resolveKey(key);
  const imported = resolved.cryptoKey === key ? undefined : key as ImportedKey;
  let jwk: JsonWebKey;
  try {
    jwk = await globalThis.crypto.subtle.exportKey('jwk', resolved.cryptoKey);
  } catch (error) {
    return fail('invalid-key', `WebCrypto could not export the key (is it extractable?): ${error instanceof Error ? error.message : String(error)}`, error);
  }
  const includePrivate = options?.includePrivate === true;
  const keyMap = new Map<Label, Value>();
  const keyId = options?.keyId ?? imported?.keyId;
  const algorithm = options?.algorithm ?? imported?.algorithm;
  const common = (keyType: number): void => {
    keyMap.set(KeyLabel.kty, keyType);
    if (keyId !== undefined) keyMap.set(KeyLabel.kid, keyId);
    if (algorithm !== undefined) keyMap.set(KeyLabel.alg, algorithm);
  };
  switch (jwk.kty) {
    case 'EC': {
      const curve = jwk.crv === undefined ? undefined : JWK_CURVES[jwk.crv];
      if (curve === undefined) fail('unsupported-key', `Curve ${String(jwk.crv)} is not supported`);
      common(KeyType.EC2);
      keyMap.set(KeyParameter.crv, curve);
      keyMap.set(KeyParameter.x, jwkBytes(jwk, 'x'));
      keyMap.set(KeyParameter.y, jwkBytes(jwk, 'y'));
      if (includePrivate && jwk.d !== undefined) keyMap.set(KeyParameter.d, jwkBytes(jwk, 'd'));
      break;
    }
    case 'OKP': {
      if (jwk.crv !== 'Ed25519') fail('unsupported-key', `Curve ${String(jwk.crv)} is not supported`);
      common(KeyType.OKP);
      keyMap.set(KeyParameter.crv, Curve.Ed25519);
      keyMap.set(KeyParameter.x, jwkBytes(jwk, 'x'));
      if (includePrivate && jwk.d !== undefined) keyMap.set(KeyParameter.d, jwkBytes(jwk, 'd'));
      break;
    }
    case 'RSA': {
      common(KeyType.RSA);
      keyMap.set(KeyParameter.n, jwkBytes(jwk, 'n'));
      keyMap.set(KeyParameter.e, jwkBytes(jwk, 'e'));
      if (includePrivate && jwk.d !== undefined) {
        for (const [label, name] of RSA_PRIVATE) keyMap.set(label, jwkBytes(jwk, name));
      }
      break;
    }
    case 'oct': {
      common(KeyType.Symmetric);
      keyMap.set(KeyParameter.k, jwkBytes(jwk, 'k'));
      break;
    }
    default:
      return fail('unsupported-key', `Key type ${String(jwk.kty)} is not supported`);
  }
  return keyMap;
}
