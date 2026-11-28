// Every algorithm both ways with fresh WebCrypto keys, COSE_Key import and
// export, and the options: detached content, external AAD, tags, allowed
// algorithms, crit, key restrictions.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encode, decode, isTagged } from 'pure-cbor';
import {
  sign1, verifySign1, decodeSign1, mac0, verifyMac0, decodeMac0, encrypt0, decrypt0, decodeEncrypt0,
  importKey, exportKey, encStructure, Algorithm, HeaderLabel, KeyType, Curve,
} from '../dist/index.js';
import { hex, toHex, utf8, rejectsWith, webCryptoHasP521 } from './helpers.mjs';

const subtle = globalThis.crypto.subtle;
const payload = utf8('This is the content.');

const SIGNATURE_KEYS = {
  ES256: { name: 'ECDSA', namedCurve: 'P-256' },
  ES384: { name: 'ECDSA', namedCurve: 'P-384' },
  ES512: { name: 'ECDSA', namedCurve: 'P-521' },
  EdDSA: { name: 'Ed25519' },
  PS256: { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
  PS384: { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-384' },
  PS512: { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-512' },
};
const keyPairs = {};
const keyPairFor = async name => (keyPairs[name] ??= await subtle.generateKey(SIGNATURE_KEYS[name], true, ['sign', 'verify']));

test('WebCrypto ECDSA signatures are raw r||s, the COSE format', async () => {
  const curves = [['ES256', 64], ['ES384', 96]];
  if (await webCryptoHasP521()) curves.push(['ES512', 132]);
  for (const [name, size] of curves) {
    const { privateKey } = await keyPairFor(name);
    const signature = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, payload);
    assert.equal(signature.byteLength, size, name);  // DER would be variable length, starting 0x30
  }
});

for (const name of Object.keys(SIGNATURE_KEYS)) {
  test(`Sign1 ${name}: sign, verify, and through COSE_Key`, async (t) => {
    if (name === 'ES512' && !await webCryptoHasP521()) return t.skip('P-521 is not in this WebCrypto');
    const { privateKey, publicKey } = await keyPairFor(name);
    const algorithm = Algorithm[name];
    const unprotectedHeaders = new Map([[HeaderLabel.kid, utf8('key-1')]]);
    const message = await sign1({ key: privateKey, algorithm, payload, unprotectedHeaders, protectedHeaders: new Map([[HeaderLabel.contentType, 0]]) });
    assert.ok(isTagged(decode(message)) && decode(message).tag === 18);
    const verified = await verifySign1(message, publicKey);
    assert.equal(verified.algorithm, algorithm);
    assert.deepEqual(verified.payload, payload);
    assert.equal(verified.protectedHeaders.get(HeaderLabel.contentType), 0);
    assert.deepEqual(verified.unprotectedHeaders.get(HeaderLabel.kid), utf8('key-1'));

    // Public key out to a COSE_Key and back in.
    const coseKey = encode(await exportKey(publicKey, { algorithm }), { deterministic: true });
    const imported = await importKey(coseKey);
    assert.equal(imported.algorithm, algorithm);
    await verifySign1(message, imported);
    // Private key round trip, then sign with the algorithm from the key.
    const privateCoseKey = await exportKey(privateKey, { algorithm, includePrivate: true, keyId: utf8('key-1') });
    const importedPrivate = await importKey(privateCoseKey);
    assert.deepEqual(importedPrivate.keyId, utf8('key-1'));
    await verifySign1(await sign1({ key: importedPrivate, payload }), publicKey);

    // A changed payload, signature or external AAD fails.
    const tampered = Uint8Array.from(message);
    tampered[tampered.length - 1] ^= 1;
    await rejectsWith(verifySign1(tampered, publicKey), 'verification-failed');
    await rejectsWith(verifySign1(message, publicKey, { externalAad: utf8('x') }), 'verification-failed');
  });
}

test('Sign1: external AAD, detached payload, untagged', async () => {
  const { privateKey, publicKey } = await keyPairFor('ES256');
  const externalAad = utf8('context bound to the signature');
  const message = await sign1({ key: privateKey, algorithm: Algorithm.ES256, payload, externalAad, detached: true, tagged: false });
  assert.ok(Array.isArray(decode(message)));
  assert.equal(decodeSign1(message).payload, null);
  await rejectsWith(verifySign1(message, publicKey, { externalAad }), 'missing-payload');
  const verified = await verifySign1(message, publicKey, { externalAad, detachedPayload: payload });
  assert.deepEqual(verified.payload, payload);
  await rejectsWith(verifySign1(message, publicKey, { externalAad, detachedPayload: utf8('other') }), 'verification-failed');
  await rejectsWith(verifySign1(message, publicKey, { detachedPayload: payload }), 'verification-failed');
  await rejectsWith(verifySign1(message, publicKey, { externalAad, detachedPayload: payload, requireTag: true }), 'wrong-tag');
  const attached = await sign1({ key: privateKey, algorithm: Algorithm.ES256, payload });
  await rejectsWith(verifySign1(attached, publicKey, { detachedPayload: payload }), 'invalid-argument');
});

test('Sign1: Ed25519 is deterministic, so the same inputs give the same bytes', async () => {
  const { privateKey } = await keyPairFor('EdDSA');
  const first = await sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload });
  const second = await sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload });
  assert.equal(toHex(first), toHex(second));
});

test('allowed algorithms and key restrictions', async () => {
  const { privateKey, publicKey } = await keyPairFor('ES256');
  const message = await sign1({ key: privateKey, algorithm: Algorithm.ES512, payload });
  await rejectsWith(verifySign1(message, publicKey, { algorithms: [Algorithm.ES256] }), 'algorithm-not-allowed');
  await verifySign1(message, publicKey, { algorithms: [Algorithm.ES256, Algorithm.ES512] });
  // A COSE_Key with alg may only be used with that algorithm (RFC 9052 §7.1).
  const restricted = await importKey(await exportKey(publicKey, { algorithm: Algorithm.ES256 }));
  await rejectsWith(verifySign1(message, restricted), 'key-mismatch');
  // Wrong kind of key for the algorithm.
  const { publicKey: edKey } = await keyPairFor('EdDSA');
  await rejectsWith(verifySign1(message, edKey), 'key-mismatch');
  const { privateKey: pss384 } = await keyPairFor('PS384');
  await rejectsWith(sign1({ key: pss384, algorithm: Algorithm.PS256, payload }), 'key-mismatch');
  await rejectsWith(sign1({ key: privateKey, algorithm: Algorithm.HS256, payload }), 'unsupported-algorithm');
  await rejectsWith(sign1({ key: privateKey, payload }), 'missing-algorithm');
  // Verifying with a private key: WebCrypto refuses, as a typed error.
  await rejectsWith(verifySign1(message, privateKey), 'invalid-key');
});

test('crit: the sender lists labels; the receiver must understand them', async () => {
  const { privateKey, publicKey } = await keyPairFor('EdDSA');
  const protectedHeaders = new Map([[-70000, 'must understand'], [HeaderLabel.crit, [-70000]]]);
  const message = await sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload, protectedHeaders });
  await rejectsWith(verifySign1(message, publicKey), 'unknown-critical-header');
  const verified = await verifySign1(message, publicKey, { criticalHeaders: [-70000] });
  assert.equal(verified.protectedHeaders.get(-70000), 'must understand');
  // crit naming a label that isn't protected is malformed even for the sender.
  await rejectsWith(sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload, protectedHeaders: new Map([[HeaderLabel.crit, [99]]]) }), 'invalid-header');
  await rejectsWith(sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload, unprotectedHeaders: new Map([[HeaderLabel.crit, [4]]]) }), 'invalid-header');
});

test('creating: alg is set by the algorithm option, and labels may not repeat across buckets', async () => {
  const { privateKey } = await keyPairFor('EdDSA');
  await rejectsWith(sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload, unprotectedHeaders: new Map([[1, -8]]) }), 'invalid-argument');
  await rejectsWith(sign1({
    key: privateKey, algorithm: Algorithm.EdDSA, payload,
    protectedHeaders: new Map([[4, utf8('a')]]), unprotectedHeaders: new Map([[4, utf8('b')]]),
  }), 'duplicate-header');
  await rejectsWith(sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload, unprotectedHeaders: new Map([[4, 'text kid']]) }), 'invalid-header');
  await rejectsWith(sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload, unprotectedHeaders: { 4: utf8('a') } }), 'invalid-argument');
  await rejectsWith(sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload: 'text' }), 'invalid-argument');
});

// ---------------------------------------------------------------- MAC

const MAC_HASHES = { 'HS256/64': 'SHA-256', HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' };
const MAC_LENGTHS = { 'HS256/64': 8, HS256: 32, HS384: 48, HS512: 64 };

for (const [name, hash] of Object.entries(MAC_HASHES)) {
  test(`Mac0 ${name}: create, verify, truncation, tampering`, async () => {
    const key = await subtle.generateKey({ name: 'HMAC', hash }, true, ['sign', 'verify']);
    const algorithm = Algorithm[name];
    const externalAad = utf8('aad');
    const message = await mac0({ key, algorithm, payload, externalAad });
    const decoded = decodeMac0(message);
    assert.equal(decoded.tag.length, MAC_LENGTHS[name]);
    // HS256/64 sends the first 8 bytes of HMAC-SHA256 over MAC_structure.
    const full = new Uint8Array(await subtle.sign('HMAC', key, encode(['MAC0', decoded.protectedBytes, externalAad, payload])));
    assert.equal(toHex(decoded.tag), toHex(full.subarray(0, MAC_LENGTHS[name])));
    const verified = await verifyMac0(message, key, { externalAad });
    assert.deepEqual(verified.payload, payload);
    const tampered = Uint8Array.from(message);
    tampered[tampered.length - 1] ^= 0x80;
    await rejectsWith(verifyMac0(tampered, key, { externalAad }), 'verification-failed');
    await rejectsWith(verifyMac0(message, key), 'verification-failed');
    // Through COSE_Key.
    const imported = await importKey(await exportKey(key, { algorithm }));
    await verifyMac0(message, imported, { externalAad });
  });
}

test('Mac0: detached payload, and a tag of the wrong length', async () => {
  const key = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign', 'verify']);
  const message = await mac0({ key, algorithm: Algorithm.HS256, payload, detached: true });
  await rejectsWith(verifyMac0(message, key), 'missing-payload');
  await verifyMac0(message, key, { detachedPayload: payload });
  // An HS256 tag cut to 8 bytes is not an HS256/64 tag.
  const [protectedBytes, unprotected, content, tag] = decode(message, { maps: 'map' }).value;
  const cut = encode([protectedBytes, unprotected, content, tag.subarray(0, 8)]);
  await rejectsWith(verifyMac0(cut, key, { detachedPayload: payload }), 'verification-failed');
  await rejectsWith(mac0({ key, algorithm: Algorithm.HS384, payload }), 'key-mismatch');
});

// ---------------------------------------------------------------- AEAD

for (const [name, length] of [['A128GCM', 128], ['A192GCM', 192], ['A256GCM', 256]]) {
  test(`Encrypt0 ${name}: encrypt, decrypt, AAD, tampering`, async () => {
    const key = await subtle.generateKey({ name: 'AES-GCM', length }, true, ['encrypt', 'decrypt']);
    const algorithm = Algorithm[name];
    const externalAad = utf8('aad');
    const message = await encrypt0({ key, algorithm, plaintext: payload, externalAad });
    const decoded = decodeEncrypt0(message);
    assert.equal(decoded.unprotectedHeaders.get(HeaderLabel.iv).length, 12);
    assert.equal(decoded.ciphertext.length, payload.length + 16);
    const decrypted = await decrypt0(message, key, { externalAad });
    assert.deepEqual(decrypted.plaintext, payload);
    assert.equal(decrypted.algorithm, algorithm);
    await rejectsWith(decrypt0(message, key), 'decryption-failed');
    const tampered = Uint8Array.from(message);
    tampered[tampered.length - 1] ^= 1;
    await rejectsWith(decrypt0(tampered, key, { externalAad }), 'decryption-failed');
    // Random IVs differ between messages.
    const again = decodeEncrypt0(await encrypt0({ key, algorithm, plaintext: payload }));
    assert.notEqual(toHex(again.unprotectedHeaders.get(HeaderLabel.iv)), toHex(decoded.unprotectedHeaders.get(HeaderLabel.iv)));
    // Through COSE_Key.
    const imported = await importKey(await exportKey(key, { algorithm }));
    await decrypt0(message, imported, { externalAad });
  });
}

test('Encrypt0: a given IV gives the same bytes; detached ciphertext; wrong key length', async () => {
  const keyBytes = hex('849b57219dae48de646d07dbb533566e');
  const key = await importKey(new Map([[1, KeyType.Symmetric], [3, Algorithm.A128GCM], [-1, keyBytes]]));
  const iv = hex('02d1f7e6f26c43d4868d87ce');
  const first = await encrypt0({ key, plaintext: payload, iv });
  assert.equal(toHex(first), toHex(await encrypt0({ key, plaintext: payload, iv })));
  // Same as WebCrypto directly over Enc_structure.
  const [protectedBytes, , ciphertext] = decode(first, { maps: 'map' }).value;
  const expected = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encStructure({ context: 'Encrypt0', protectedBytes }) },
    key.cryptoKey, payload);
  assert.equal(toHex(ciphertext), toHex(new Uint8Array(expected)));

  const detached = await encrypt0({ key, plaintext: payload, iv, detached: true });
  await rejectsWith(decrypt0(detached, key), 'missing-payload');
  assert.deepEqual((await decrypt0(detached, key, { detachedCiphertext: ciphertext })).plaintext, payload);

  await rejectsWith(encrypt0({ key, plaintext: payload, iv: new Uint8Array(16) }), 'invalid-argument');
  await rejectsWith(encrypt0({ key, plaintext: payload, unprotectedHeaders: new Map([[HeaderLabel.iv, iv]]) }), 'invalid-argument');
  await rejectsWith(encrypt0({ key, algorithm: Algorithm.A256GCM, plaintext: payload }), 'key-mismatch');
  await rejectsWith(importKey(new Map([[1, KeyType.Symmetric], [3, Algorithm.A256GCM], [-1, keyBytes]])), 'invalid-key');
});

test('Encrypt0: Partial IV with a Base IV (RFC 9052 §3.1)', async () => {
  const keyBytes = hex('849b57219dae48de646d07dbb533566e');
  const baseIv = hex('89f52f65a1c580933b5261a7');
  const key = await importKey(new Map([[1, KeyType.Symmetric], [3, Algorithm.A128GCM], [-1, keyBytes], [5, baseIv]]));
  assert.deepEqual(key.baseIv, baseIv);
  const partialIv = hex('61a7');
  // The nonce: Partial IV left-padded with zeros, XORed into the Base IV.
  const nonce = Uint8Array.from(baseIv);
  nonce[10] ^= 0x61;
  nonce[11] ^= 0xa7;
  const protectedBytes = encode(new Map([[1, Algorithm.A128GCM]]));
  const aad = encStructure({ context: 'Encrypt0', protectedBytes });
  const ciphertext = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad }, key.cryptoKey, payload));
  const message = encode([protectedBytes, new Map([[HeaderLabel.partialIv, partialIv]]), ciphertext]);
  assert.deepEqual((await decrypt0(message, key)).plaintext, payload);
  const plainKey = key.cryptoKey;
  await rejectsWith(decrypt0(message, plainKey), 'invalid-argument');
  assert.deepEqual((await decrypt0(message, plainKey, { baseIv })).plaintext, payload);
  await rejectsWith(decrypt0(message, plainKey, { baseIv: new Uint8Array(12) }), 'decryption-failed');
});

// ---------------------------------------------------------------- COSE_Key

test('COSE_Key: EC2 export has the curve size and the COSE labels', async () => {
  const curves = [['ES256', Curve['P-256'], 32], ['ES384', Curve['P-384'], 48]];
  if (await webCryptoHasP521()) curves.push(['ES512', Curve['P-521'], 66]);
  for (const [name, curve, size] of curves) {
    const { privateKey } = await keyPairFor(name);
    const coseKey = await exportKey(privateKey, { includePrivate: true });
    assert.equal(coseKey.get(1), KeyType.EC2);
    assert.equal(coseKey.get(-1), curve);
    assert.equal(coseKey.get(-2).length, size);
    assert.equal(coseKey.get(-3).length, size);
    assert.equal(coseKey.get(-4).length, size);
    const publicOnly = await exportKey(privateKey);
    assert.equal(publicOnly.has(-4), false, 'public by default');
    const imported = await importKey(coseKey, { publicOnly: true });
    assert.equal(imported.cryptoKey.type, 'public');
  }
});

test('COSE_Key: OKP, RSA and Symmetric labels', async () => {
  const ed = await exportKey((await keyPairFor('EdDSA')).privateKey, { includePrivate: true });
  assert.deepEqual([...ed.keys()], [1, -1, -2, -4]);
  assert.equal(ed.get(-1), Curve.Ed25519);
  const rsa = await exportKey((await keyPairFor('PS256')).privateKey, { includePrivate: true, algorithm: Algorithm.PS256 });
  assert.deepEqual([...rsa.keys()], [1, 3, -1, -2, -3, -4, -5, -6, -7, -8]);
  assert.deepEqual(rsa.get(-2), new Uint8Array([1, 0, 1]));
  await rejectsWith(importKey(new Map([...rsa].filter(([label]) => label !== 3))), 'invalid-key');  // RSA needs an algorithm
  const imported = await importKey(rsa);
  assert.equal(imported.cryptoKey.type, 'private');
  assert.equal(imported.cryptoKey.algorithm.hash.name, 'SHA-256');
  const hmacKey = await importKey(new Map([[1, 4], [-1, new Uint8Array(32).fill(7)]]), { algorithm: Algorithm['HS256/64'] });
  assert.equal(hmacKey.cryptoKey.algorithm.name, 'HMAC');
  await rejectsWith(exportKey(hmacKey), 'invalid-key');  // not extractable by default
});

test('COSE_Key: key_ops limits what WebCrypto allows', async () => {
  const secret = new Uint8Array(32).fill(9);
  const verifyOnly = await importKey(new Map([[1, 4], [3, Algorithm.HS256], [4, [10]], [-1, secret]]));
  assert.deepEqual(verifyOnly.cryptoKey.usages, ['verify']);
  await rejectsWith(mac0({ key: verifyOnly, payload }), 'invalid-key');
  await rejectsWith(importKey(new Map([[1, 4], [3, Algorithm.HS256], [4, [3]], [-1, secret]])), 'invalid-key');
});
