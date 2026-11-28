// Shared by the tests: reading the cose-wg vectors (test/vectors/cose) and
// turning their JSON keys and headers into COSE values.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { readFileSync, readdirSync } from 'node:fs';
import { Algorithm, CoseError, Curve, HeaderLabel, KeyType } from '../dist/index.js';

export const vectorPath = path => new URL(`./vectors/${path}`, import.meta.url);
export const readJson = path => JSON.parse(readFileSync(vectorPath(path), 'utf8'));
export const hex = text => Uint8Array.from(Buffer.from(text, 'hex'));
export const toHex = bytes => Buffer.from(bytes).toString('hex');
export const base64Url = text => Uint8Array.from(Buffer.from(text, 'base64url'));
export const utf8 = text => new TextEncoder().encode(text);

/** Node can sign with P-521. Deno 2.6 can generate a P-521 key but rejects
 * sign, verify and export ("unknown variant P-521"), so ES512 tests skip there. */
let p521;
export async function webCryptoHasP521() {
  if (p521 !== undefined) return p521;
  try {
    const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-521' }, true, ['sign', 'verify']);
    const data = new Uint8Array([1]);
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-512' }, privateKey, data);
    const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-512' }, publicKey, signature, data);
    if (!ok) throw new Error('P-521 verify returned false');
    await crypto.subtle.exportKey('jwk', publicKey);
    p521 = true;
  } catch {
    p521 = false;
  }
  return p521;
}

/** Every vector in the given folders, with its file name. */
export function loadVectors(folders) {
  return folders.flatMap(folder => readdirSync(vectorPath(`cose/${folder}`))
    .filter(file => file.endsWith('.json'))
    .map(file => ({ file: `${folder}/${file}`, ...readJson(`cose/${folder}/${file}`) })));
}

/** The plaintext a vector signs, MACs or encrypts. */
export const plaintextOf = vector => (vector.input.plaintext_hex !== undefined ? hex(vector.input.plaintext_hex) : utf8(vector.input.plaintext));

/** Algorithm names used in the vectors, mapped to COSE values; names this
 * library doesn't implement map to undefined. */
export const algorithmId = name => (typeof name === 'number' ? name : Algorithm[name]);

/** A vector's JSON key (JWK-like, base64url or *_hex fields) as a COSE_Key map. */
export function coseKeyFromVector(jsonKey, algorithm) {
  const field = name => (jsonKey[`${name}_hex`] !== undefined ? hex(jsonKey[`${name}_hex`])
    : jsonKey[name] !== undefined ? base64Url(jsonKey[name]) : undefined);
  const key = new Map();
  const curves = { 'P-256': Curve['P-256'], 'P-384': Curve['P-384'], 'P-521': Curve['P-521'], Ed25519: Curve.Ed25519, Ed448: Curve.Ed448 };
  if (jsonKey.kty === 'EC') {
    key.set(1, KeyType.EC2).set(-1, curves[jsonKey.crv]).set(-2, field('x')).set(-3, field('y'));
    if (field('d')) key.set(-4, field('d'));
  } else if (jsonKey.kty === 'OKP') {
    key.set(1, KeyType.OKP).set(-1, curves[jsonKey.crv]).set(-2, field('x'));
    if (field('d')) key.set(-4, field('d'));
  } else if (jsonKey.kty === 'RSA') {
    // RFC 8230: n -1, e -2, d -3, p -4, q -5, dP -6, dQ -7, qInv -8.
    key.set(1, KeyType.RSA).set(-1, field('n')).set(-2, field('e'));
    const privateFields = [['d', -3], ['p', -4], ['q', -5], ['dP', -6], ['dQ', -7], ['qi', -8]];
    if (field('d')) for (const [name, label] of privateFields) key.set(label, field(name));
  } else if (jsonKey.kty === 'oct') {
    key.set(1, KeyType.Symmetric).set(-1, field('k'));
  } else {
    throw new Error(`Unhandled vector key type ${jsonKey.kty}`);
  }
  if (jsonKey.kid !== undefined) key.set(2, utf8(jsonKey.kid));
  if (algorithm !== undefined) key.set(3, algorithm);
  return key;
}

const HEADER_NAMES = { alg: HeaderLabel.alg, crit: HeaderLabel.crit, ctyp: HeaderLabel.contentType, kid: HeaderLabel.kid };

/** A vector's JSON header bucket as a Map, leaving out `alg` (the library
 * sets it from the algorithm option). */
export function headersFromVector(jsonHeaders = {}) {
  const headers = new Map();
  for (const [name, value] of Object.entries(jsonHeaders)) {
    if (name === 'alg') continue;
    const label = HEADER_NAMES[name];
    if (label === undefined) throw new Error(`Unhandled vector header ${name}`);
    headers.set(label, name === 'kid' ? utf8(value) : value);
  }
  return headers;
}

/** Assert the promise rejects with a CoseError of this code. */
export async function rejectsWith(promiseOrFunction, code, message) {
  await assert.rejects(promiseOrFunction, error => {
    assert.ok(error instanceof CoseError, `${message ?? ''}: expected CoseError, got ${error?.name}: ${error?.message}`);
    assert.equal(error.code, code, `${message ?? ''}: ${error.message}`);
    return true;
  });
}

/** Assert the function throws a CoseError of this code synchronously. */
export function throwsWith(run, code, message) {
  assert.throws(run, error => {
    assert.ok(error instanceof CoseError, `${message ?? ''}: expected CoseError, got ${error?.name}: ${error?.message}`);
    assert.equal(error.code, code, `${message ?? ''}: ${error.message}`);
    return true;
  });
}
