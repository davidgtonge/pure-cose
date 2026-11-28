// Hostile input: every malformed message or key is a CoseError with a code,
// never a crash, a TypeError or an out-of-bounds read.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { encode, tagged } from 'pure-cbor';
import {
  sign1, verifySign1, decodeSign1, mac0, verifyMac0, encrypt0, decrypt0, decodeEncrypt0, importKey,
  Algorithm, CoseError, KeyType,
} from '../dist/index.js';
import { hex, utf8, rejectsWith, throwsWith } from './helpers.mjs';

const subtle = globalThis.crypto.subtle;
const payload = utf8('This is the content.');
const { privateKey, publicKey } = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const hmacKey = await subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, true, ['sign', 'verify']);
const aesKey = await subtle.generateKey({ name: 'AES-GCM', length: 128 }, true, ['encrypt', 'decrypt']);
const signed = await sign1({ key: privateKey, algorithm: Algorithm.EdDSA, payload, unprotectedHeaders: new Map([[4, utf8('11')]]) });
const maced = await mac0({ key: hmacKey, algorithm: Algorithm.HS256, payload });
const encrypted = await encrypt0({ key: aesKey, algorithm: Algorithm.A128GCM, plaintext: payload });

const ALG_EDDSA = encode(new Map([[1, Algorithm.EdDSA]]));
/** A Sign1 body built by hand (tag 18 around the elements). */
const sign1Of = (...elements) => encode(tagged(18, elements));
const signature = new Uint8Array(64);

/** Rejects with a CoseError; returns its code. */
async function rejectionCode(promise) {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof CoseError, `expected CoseError, got ${error?.name}: ${error?.message}`);
    return error.code;
  }
  assert.fail('expected a rejection');
}

test('every truncation of every message type is a CoseError', async () => {
  for (const [message, verify] of [
    [signed, bytes => verifySign1(bytes, publicKey)],
    [maced, bytes => verifyMac0(bytes, hmacKey)],
    [encrypted, bytes => decrypt0(bytes, aesKey)],
  ]) {
    for (let length = 0; length < message.length; length++) {
      const code = await rejectionCode(verify(message.subarray(0, length)));
      assert.ok(['invalid-cbor', 'verification-failed', 'decryption-failed', 'invalid-structure', 'invalid-header'].includes(code), `length ${length}: ${code}`);
    }
  }
});

test('every single-byte change is rejected with a CoseError, unless it is in the unprotected bucket', async () => {
  // The unprotected bucket isn't authenticated, so changing the kid in
  // `signed` (bytes 6–10: a1 04 42 31 31) may still verify.
  const unauthenticated = { signed: [7, 10], maced: [], encrypted: [] };
  for (const [name, message, verify] of [
    ['signed', signed, bytes => verifySign1(bytes, publicKey)],
    ['maced', maced, bytes => verifyMac0(bytes, hmacKey)],
    ['encrypted', encrypted, bytes => decrypt0(bytes, aesKey)],
  ]) {
    const [first, last] = unauthenticated[name];
    for (let index = 0; index < message.length; index++) {
      for (const mask of [0x01, 0x80, 0xff]) {
        const changed = Uint8Array.from(message);
        changed[index] ^= mask;
        if (index >= first && index <= last) {
          await verify(changed).then(() => undefined, error => assert.ok(error instanceof CoseError, error?.message));
        } else {
          await rejectionCode(verify(changed));
        }
      }
    }
  }
});

test('seeded fuzzing: random edits and random bytes only ever give CoseErrors', async () => {
  let state = 0x9e3779b9;
  const random = limit => {  // xorshift32, so failures reproduce
    state ^= state << 13; state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5; state >>>= 0;
    return state % limit;
  };
  const targets = [
    [signed, bytes => verifySign1(bytes, publicKey, { allowUnprotectedAlgorithm: true })],
    [maced, bytes => verifyMac0(bytes, hmacKey, { allowUnprotectedAlgorithm: true })],
    [encrypted, bytes => decrypt0(bytes, aesKey, { allowUnprotectedAlgorithm: true })],
  ];
  for (const [message, verify] of targets) {
    for (let round = 0; round < 1500; round++) {
      const bytes = Array.from(message);
      for (let edits = 1 + random(4); edits > 0; edits--) {
        const position = random(bytes.length + 1);
        switch (random(3)) {
          case 0: bytes[Math.min(position, bytes.length - 1)] = random(256); break;
          case 1: bytes.splice(position, 0, random(256)); break;
          default: bytes.splice(position, 1 + random(3)); break;
        }
      }
      await verify(Uint8Array.from(bytes)).then(() => undefined, error => {
        assert.ok(error instanceof CoseError, `round ${round}: ${error?.name}: ${error?.message}`);
      });
    }
    for (let round = 0; round < 500; round++) {
      const bytes = Uint8Array.from({ length: random(48) }, () => random(256));
      bytes[0] = 0xd0 + random(4);
      await verify(bytes).then(() => undefined, error => assert.ok(error instanceof CoseError, `${error?.name}: ${error?.message}`));
    }
  }
});

test('trailing bytes after the message', async () => {
  await rejectsWith(verifySign1(Uint8Array.of(...signed, 0), publicKey), 'invalid-cbor');
});

test('wrong tags: another message type, an unknown tag, a required tag missing', async () => {
  await rejectsWith(verifySign1(maced, publicKey), 'wrong-tag');
  await rejectsWith(verifyMac0(signed, hmacKey), 'wrong-tag');
  await rejectsWith(decrypt0(signed, aesKey), 'wrong-tag');
  await rejectsWith(verifySign1(encode(tagged(998, [ALG_EDDSA, new Map(), payload, signature])), publicKey), 'wrong-tag');
  // Tag 18 around tag 18.
  await rejectsWith(verifySign1(encode(tagged(18, tagged(18, [ALG_EDDSA, new Map(), payload, signature]))), publicKey), 'invalid-structure');
  await rejectsWith(verifySign1(encode([ALG_EDDSA, new Map(), payload, signature]), publicKey, { requireTag: true }), 'wrong-tag');
  // Tag 55799 (self-described CBOR) around a valid message: refused, not unwrapped.
  await rejectsWith(verifySign1(Uint8Array.of(0xd9, 0xd9, 0xf7, ...signed), publicKey), 'invalid-cbor');
  await rejectsWith(verifyMac0(Uint8Array.of(0xd9, 0xd9, 0xf7, ...maced), hmacKey), 'invalid-cbor');
  // RFC 8746 typed-array tag 64 where a byte string belongs (the signature).
  await rejectsWith(verifySign1(encode(tagged(18, [ALG_EDDSA, new Map(), payload, tagged(64, signature)])), publicKey), 'invalid-structure');
});

test('wrong top-level shapes', async () => {
  for (const [body, code] of [
    [encode(1), 'invalid-structure'],
    [encode('text'), 'invalid-structure'],
    [encode(new Map([[1, 2]])), 'invalid-structure'],
    [encode(tagged(18, 'text')), 'invalid-structure'],
    [encode(tagged(18, [])), 'invalid-structure'],
    [sign1Of(ALG_EDDSA, new Map(), payload), 'invalid-structure'],
    [sign1Of(ALG_EDDSA, new Map(), payload, signature, signature), 'invalid-structure'],
    [new Uint8Array(0), 'invalid-cbor'],
    [hex('ff'), 'invalid-cbor'],
    [hex('d2'), 'invalid-cbor'],
    [hex('d2845bffffffffffffffff'), 'invalid-cbor'],     // byte string claiming 2^64 bytes
    [hex('d29bffffffffffffffff'), 'invalid-cbor'],       // array claiming 2^64 elements
    [Uint8Array.of(0xd2, ...new Array(10_000).fill(0x81), 0), 'invalid-cbor'],  // nesting past the depth limit
  ]) {
    await rejectsWith(verifySign1(body, publicKey), code, Buffer.from(body.subarray(0, 12)).toString('hex'));
  }
});

test('element types: protected, unprotected, payload, signature', async () => {
  for (const [elements, code] of [
    [[new Map([[1, -8]]), new Map(), payload, signature], 'invalid-header'],          // protected as a bare map
    [['text', new Map(), payload, signature], 'invalid-header'],
    [[null, new Map(), payload, signature], 'invalid-header'],
    [[ALG_EDDSA, utf8('not a map'), payload, signature], 'invalid-header'],
    [[ALG_EDDSA, [], payload, signature], 'invalid-header'],
    [[ALG_EDDSA, new Map(), 'text payload', signature], 'invalid-structure'],
    [[ALG_EDDSA, new Map(), 42, signature], 'invalid-structure'],
    [[ALG_EDDSA, new Map(), payload, 'text'], 'invalid-structure'],
    [[ALG_EDDSA, new Map(), payload, null], 'invalid-structure'],
    // An RFC 8746 typed array (tag 64) is not a byte string.
    [[ALG_EDDSA, new Map(), tagged(64, payload), signature], 'invalid-structure'],
    [[tagged(64, ALG_EDDSA), new Map(), payload, signature], 'invalid-header'],
  ]) {
    await rejectsWith(verifySign1(sign1Of(...elements), publicKey), code, JSON.stringify(elements.map(String)));
  }
});

test('protected bucket contents', async () => {
  for (const [protectedBytes, code] of [
    [encode([1, -8]), 'invalid-header'],                  // an array, not a map
    [encode(-8), 'invalid-header'],
    [encode(tagged(5, new Map([[1, -8]]))), 'invalid-header'],
    [hex('a10126ff'), 'invalid-cbor'],                    // trailing byte inside the bstr
    [hex('a101'), 'invalid-cbor'],                        // truncated inside the bstr
    [hex('a2012601'), 'invalid-cbor'],                    // truncated second entry
    [hex('a201260127'), 'invalid-cbor'],                  // duplicate label 1 inside the bucket
    [hex('a1412701'), 'invalid-header'],                  // a byte-string label
    [hex('a1f527'), 'invalid-header'],                    // a boolean label
    [hex('a1fb3ff800000000000027'), 'invalid-header'],    // a float label (1.5)
    [hex('a1f93c0027'), 'invalid-header'],                // {1.0: -8}: an integral half-float label
    [hex('a1fb3ff000000000000027'), 'invalid-header'],    // {1.0: -8} as a double
  ]) {
    await rejectsWith(verifySign1(sign1Of(protectedBytes, new Map(), payload, signature), publicKey), code, Buffer.from(protectedBytes).toString('hex'));
  }
});

test('labels across buckets, alg placement and type', async () => {
  const check = (protectedHeaders, unprotectedHeaders, code, options) =>
    rejectsWith(verifySign1(sign1Of(encode(protectedHeaders), unprotectedHeaders, payload, signature), publicKey, options), code);
  await check(new Map([[1, -8], [4, utf8('a')]]), new Map([[4, utf8('b')]]), 'duplicate-header');
  await check(new Map([[1, -8]]), new Map([[1, -8]]), 'duplicate-header');
  await check(new Map([[1, -8], ['x', 1]]), new Map([['x', 2]]), 'duplicate-header');
  await check(new Map([[1, -8]]), new Map([[utf8('label'), 1]]), 'invalid-header');
  await check(new Map([[3, 0]]), new Map(), 'missing-algorithm');
  await check(new Map([[3, 0]]), new Map([[1, -8]]), 'unprotected-algorithm');
  await check(new Map([[1, 1.5]]), new Map(), 'invalid-header');
  await check(new Map([[1, 2n ** 64n]]), new Map(), 'invalid-header');
  await check(new Map([[1, null]]), new Map(), 'invalid-header');
  await check(new Map([[1, 'EdDSA']]), new Map(), 'unsupported-algorithm');
  await check(new Map([[1, -999]]), new Map(), 'unsupported-algorithm');
  await check(new Map([[1, Algorithm.HS256]]), new Map(), 'unsupported-algorithm');   // a MAC algorithm in Sign1
  await check(new Map([[1, -8], [3, -1]]), new Map(), 'invalid-header');              // negative content type
  await check(new Map([[1, -8]]), new Map([[4, 'text kid']]), 'invalid-header');
  await check(new Map([[1, -8]]), new Map([[5, new Uint8Array(12)], [6, new Uint8Array(1)]]), 'invalid-header');
  // alg in the unprotected bucket is accepted only when asked for.
  const unprotectedAlg = sign1Of(new Uint8Array(0), new Map([[1, -8]]), payload, signature);
  await rejectsWith(verifySign1(unprotectedAlg, publicKey, { allowUnprotectedAlgorithm: true }), 'verification-failed');
});

test('crit: placement, shape, and unknown labels', async () => {
  const check = (protectedHeaders, unprotectedHeaders, code, options) =>
    rejectsWith(verifySign1(sign1Of(encode(protectedHeaders), unprotectedHeaders, payload, signature), publicKey, options), code);
  await check(new Map([[1, -8], [99, 1], [2, [99]]]), new Map(), 'unknown-critical-header');
  await check(new Map([[1, -8], ['ext', 1], [2, ['ext']]]), new Map(), 'unknown-critical-header');
  await check(new Map([[1, -8], [2, [99]]]), new Map([[99, 1]]), 'invalid-header');        // listed label is unprotected
  await check(new Map([[1, -8]]), new Map([[2, [4]]]), 'invalid-header');                 // crit unprotected
  await check(new Map([[1, -8], [2, []]]), new Map(), 'invalid-header');
  await check(new Map([[1, -8], [2, 99]]), new Map(), 'invalid-header');
  await check(new Map([[1, -8], [2, [utf8('x')]]]), new Map(), 'invalid-header');
  // Understood: the core labels, and the caller's.
  await check(new Map([[1, -8], [2, [1]]]), new Map(), 'verification-failed');
  await check(new Map([[1, -8], [99, 1], [2, [99]]]), new Map(), 'verification-failed', { criticalHeaders: [99] });
});

test('detached content and argument types', async () => {
  const detached = sign1Of(ALG_EDDSA, new Map(), null, signature);
  await rejectsWith(verifySign1(detached, publicKey), 'missing-payload');
  await rejectsWith(verifySign1(detached, publicKey, { detachedPayload: 'text' }), 'invalid-argument');
  await rejectsWith(verifySign1('not bytes', publicKey), 'invalid-argument');
  await rejectsWith(verifySign1(Array.from(signed), publicKey), 'invalid-argument');
  await rejectsWith(verifySign1(signed, 'not a key'), 'invalid-argument');
  await rejectsWith(verifySign1(signed, { cryptoKey: 'forged' }), 'invalid-argument');
  await rejectsWith(verifySign1(signed, publicKey, { externalAad: 'text' }), 'invalid-argument');
  throwsWith(() => decodeSign1(new Uint8Array(0)), 'invalid-cbor');
});

test('Encrypt0: IV shape and the AEAD tag', async () => {
  const protectedBytes = encode(new Map([[1, Algorithm.A128GCM]]));
  const check = (unprotected, ciphertext, code, options) =>
    rejectsWith(decrypt0(encode(tagged(16, [protectedBytes, unprotected, ciphertext])), aesKey, options), code);
  await check(new Map(), new Uint8Array(32), 'invalid-header');                                  // no IV
  await check(new Map([[5, new Uint8Array(16)]]), new Uint8Array(32), 'invalid-header');         // 16-byte IV
  await check(new Map([[5, 'text']]), new Uint8Array(32), 'invalid-header');
  await check(new Map([[5, new Uint8Array(12)]]), new Uint8Array(15), 'decryption-failed');      // shorter than the tag
  await check(new Map([[5, new Uint8Array(12)]]), new Uint8Array(32), 'decryption-failed');
  await check(new Map([[6, new Uint8Array(13)]]), new Uint8Array(32), 'invalid-header', { baseIv: new Uint8Array(12) });
  await check(new Map([[6, new Uint8Array(2)]]), new Uint8Array(32), 'invalid-key', { baseIv: new Uint8Array(8) });
  throwsWith(() => decodeEncrypt0(encode(tagged(16, [protectedBytes, new Map(), new Uint8Array(1), new Uint8Array(1)]))), 'invalid-structure');
});

test('COSE_Key: malformed keys', async () => {
  const thirtyTwoBytes = new Uint8Array(32).fill(1);
  for (const [coseKey, code, options] of [
    [encode([1, 2]), 'invalid-key'],
    [new Uint8Array(0), 'invalid-cbor'],
    [hex('a20102'), 'invalid-cbor'],
    [new Map([[-1, 1]]), 'invalid-key'],                                                   // no kty
    [new Map([[1, 'EC2']]), 'unsupported-key'],
    [new Map([[1, 99]]), 'unsupported-key'],
    [new Map([[1, 2.5]]), 'invalid-key'],
    [new Map([[utf8('kty'), 2]]), 'invalid-key'],
    [hex('a1f93c0002'), 'invalid-key'],                                                    // {1.0: 2}: an integral float label
    [new Map([[1, KeyType.EC2], [-1, 99], [-2, thirtyTwoBytes], [-3, thirtyTwoBytes]]), 'unsupported-key'],
    [new Map([[1, KeyType.EC2], [-1, 1], [-2, thirtyTwoBytes], [-3, true]]), 'unsupported-key'],       // compressed point
    [new Map([[1, KeyType.EC2], [-1, 1], [-2, thirtyTwoBytes.subarray(1)], [-3, thirtyTwoBytes]]), 'invalid-key'],
    [new Map([[1, KeyType.EC2], [-1, 1], [-2, thirtyTwoBytes], [-3, 'y']]), 'invalid-key'],
    // A point that is not on P-256 is checked below: Node rejects it at import,
    // Deno's WebCrypto imports it.
    [new Map([[1, KeyType.EC2], [-1, 1], [-2, thirtyTwoBytes], [-3, thirtyTwoBytes], [3, Algorithm.EdDSA]]), 'key-mismatch'],
    [new Map([[1, KeyType.OKP], [-1, 4], [-2, thirtyTwoBytes]]), 'unsupported-key'],                    // X25519
    [new Map([[1, KeyType.OKP], [-1, 6], [-4, thirtyTwoBytes]]), 'invalid-key'],                        // private without x
    [new Map([[1, KeyType.RSA], [-1, thirtyTwoBytes], [-2, hex('010001')]]), 'invalid-key'],            // no algorithm
    [new Map([[1, KeyType.RSA], [3, Algorithm.ES256], [-1, thirtyTwoBytes], [-2, hex('010001')]]), 'key-mismatch'],
    [new Map([[1, KeyType.Symmetric], [-1, thirtyTwoBytes]]), 'invalid-key'],                          // no algorithm
    [new Map([[1, KeyType.Symmetric], [-1, new Uint8Array(0)], [3, Algorithm.HS256]]), 'invalid-key'],
    [new Map([[1, KeyType.Symmetric], [-1, thirtyTwoBytes], [3, Algorithm.EdDSA]]), 'key-mismatch'],
    [new Map([[1, KeyType.Symmetric], [-1, thirtyTwoBytes], [3, -999]]), 'unsupported-algorithm'],
    [new Map([[1, KeyType.Symmetric], [-1, thirtyTwoBytes], [3, Algorithm.HS256]]), 'key-mismatch', { algorithm: Algorithm.HS512 }],
    [new Map([[1, KeyType.Symmetric], [-1, thirtyTwoBytes], [3, Algorithm.HS256], [4, 'sign']]), 'invalid-key'],
    [new Map([[1, KeyType.Symmetric], [-1, thirtyTwoBytes], [3, Algorithm.HS256], [4, []]]), 'invalid-key'],
    [new Map([[1, KeyType.Symmetric], [-1, thirtyTwoBytes], [3, Algorithm.HS256], [2, 'kid']]), 'invalid-key'],
  ]) {
    await rejectsWith(importKey(coseKey, options), code, String([...(coseKey instanceof Map ? coseKey : [])].map(String)));
  }
  // Node's WebCrypto rejects a public point that is not on the curve at import.
  // Deno's imports it, and using the key then fails.
  const offCurve = new Map([[1, KeyType.EC2], [-1, 1], [-2, thirtyTwoBytes], [-3, thirtyTwoBytes]]);
  let imported;
  try {
    imported = await importKey(offCurve);
  } catch (error) {
    assert.ok(error instanceof CoseError && error.code === 'invalid-key', String(error));
  }
  if (imported !== undefined) {
    const { privateKey } = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const message = await sign1({ key: privateKey, algorithm: Algorithm.ES256, payload });
    try {
      await verifySign1(message, imported);
      assert.fail('a point that is not on the curve verified');
    } catch (error) {
      assert.ok(error instanceof CoseError, String(error));
      assert.ok(error.code === 'verification-failed' || error.code === 'invalid-key', error.code);
    }
  }
});
