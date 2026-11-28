// The portable conformance suite: the same checks in every runtime pure-cose
// claims to support (Node, Deno, Bun, browsers, web workers and workerd).
// It uses only the language, TextEncoder and WebCrypto, so it imports nothing
// from Node and needs no file system. The Node-only suites in test/*.test.mjs
// go further (every cose-wg vector, every truncation); this one is what every
// runtime must pass.

import {
  sign1, verifySign1, decodeSign1, mac0, verifyMac0, encrypt0, decrypt0,
  importKey, exportKey, sigStructure, Algorithm, CoseError, Curve, HeaderLabel, KeyType,
} from '../../dist/index.js';

const utf8 = text => new TextEncoder().encode(text);
const payload = utf8('This is the content.');
const fromHex = text => Uint8Array.from(text.match(/../g) ?? [], pair => parseInt(pair, 16));

function check(condition, message) {
  if (!condition) throw new Error(message);
}

function sameBytes(actual, expected, message) {
  check(actual instanceof Uint8Array, `${message}: expected bytes`);
  check(actual.length === expected.length, `${message}: length ${actual.length}, expected ${expected.length}`);
  for (let index = 0; index < expected.length; index++) {
    if (actual[index] !== expected[index]) throw new Error(`${message}: byte ${index} is ${actual[index]}, expected ${expected[index]}`);
  }
}

async function rejectsCode(promise, code, message) {
  try {
    await promise;
  } catch (error) {
    check(error instanceof CoseError, `${message}: threw ${error}, not a CoseError`);
    check(error.code === code, `${message}: code ${error.code}, expected ${code} (${error.message})`);
    return;
  }
  throw new Error(`${message}: expected a rejection with ${code}`);
}

const SIGNATURES = {
  ES256: { name: 'ECDSA', namedCurve: 'P-256' },
  ES384: { name: 'ECDSA', namedCurve: 'P-384' },
  ES512: { name: 'ECDSA', namedCurve: 'P-521' },
  EdDSA: { name: 'Ed25519' },
  PS256: { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
  PS384: { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-384' },
  PS512: { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-512' },
};

const keyPairs = new Map();
const keyPairFor = async name => {
  let pair = keyPairs.get(name);
  if (pair === undefined) {
    pair = await crypto.subtle.generateKey(SIGNATURES[name], true, ['sign', 'verify']);
    keyPairs.set(name, pair);
  }
  return pair;
};

// ---------------------------------------------------------------- the cases

const cases = [];
const testCase = (name, run) => cases.push({ name, run });

/** Thrown when this WebCrypto lacks an algorithm. Node has every algorithm
 * the suite asks for, so there this is a failure; other runtimes skip it. */
export class UnsupportedAlgorithm extends Error {}

// cose-wg eddsa-sig-01, copied as bytes so this file needs no reader.
const EDDSA_MESSAGE = fromHex('d28445a201270300a10442313154546869732069732074686520636f6e74656e742e58407142fd2ff96d56db85bee905a76ba1d0b7321a95c8c4d3607c5781932b7afb8711497dfa751bf40b58b3bcc32300b1487f3db34085eef013bf08f4a44d6fef0d');
const EDDSA_PUBLIC = fromHex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
const EDDSA_PRIVATE = fromHex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');

testCase('EdDSA: the cose-wg example verifies, and a deterministic signer recreates its bytes', async () => {
  const bodyProtected = fromHex('a201270300');
  sameBytes(
    sigStructure({ context: 'Signature1', bodyProtected, payload }),
    fromHex('846a5369676e61747572653145a2012703004054546869732069732074686520636f6e74656e742e'),
    'Sig_structure',
  );
  const publicKey = await importKey(new Map([[1, KeyType.OKP], [-1, Curve.Ed25519], [-2, EDDSA_PUBLIC], [3, Algorithm.EdDSA]]));
  const verified = await verifySign1(EDDSA_MESSAGE, publicKey);
  sameBytes(verified.payload, payload, 'payload');
  check(verified.protectedHeaders.get(HeaderLabel.contentType) === 0, 'content type');
  const privateKey = await importKey(new Map([
    [1, KeyType.OKP], [-1, Curve.Ed25519], [-2, EDDSA_PUBLIC], [-4, EDDSA_PRIVATE], [3, Algorithm.EdDSA],
  ]));
  const recreated = await sign1({
    key: privateKey,
    payload,
    protectedHeaders: new Map([[HeaderLabel.contentType, 0]]),
    unprotectedHeaders: new Map([[HeaderLabel.kid, utf8('11')]]),
  });
  // Node, Deno, Bun, workerd, Chromium and Firefox produce the RFC 8032
  // signature, byte for byte. WebKit's Ed25519 is valid but not deterministic,
  // so there the second signature differs and both must still verify.
  let matchesVector = true;
  try {
    sameBytes(recreated, EDDSA_MESSAGE, 'recreated Sign1');
  } catch {
    matchesVector = false;
  }
  if (!matchesVector) {
    await verifySign1(recreated, publicKey);
    const again = await sign1({
      key: privateKey, payload,
      protectedHeaders: new Map([[HeaderLabel.contentType, 0]]),
      unprotectedHeaders: new Map([[HeaderLabel.kid, utf8('11')]]),
    });
    let deterministic = true;
    try {
      sameBytes(again, recreated, 'second signature');
    } catch {
      deterministic = false;
    }
    if (deterministic) throw new Error('Ed25519 signature is deterministic here but does not match the cose-wg example');
    await verifySign1(again, publicKey);
  }
});

for (const name of Object.keys(SIGNATURES)) {
  testCase(`Sign1 ${name}: sign, verify, and through COSE_Key`, async () => {
    if (name === 'ES512') {
      // Deno can generate a P-521 key and then reject sign, verify and export.
      try {
        const probe = await crypto.subtle.generateKey(SIGNATURES.ES512, true, ['sign', 'verify']);
        const data = new Uint8Array([1]);
        const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-512' }, probe.privateKey, data);
        if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-512' }, probe.publicKey, signature, data)) {
          throw new Error('verify returned false');
        }
      } catch (error) {
        throw new UnsupportedAlgorithm(`P-521 is not in this WebCrypto: ${error instanceof Error ? error.message : error}`);
      }
    }
    const { privateKey, publicKey } = await keyPairFor(name);
    const algorithm = Algorithm[name];
    const message = await sign1({
      key: privateKey, algorithm, payload,
      protectedHeaders: new Map([[HeaderLabel.contentType, 0]]),
      unprotectedHeaders: new Map([[HeaderLabel.kid, utf8('key-1')]]),
    });
    const verified = await verifySign1(message, publicKey);
    sameBytes(verified.payload, payload, 'payload');
    check(verified.algorithm === algorithm, 'algorithm');
    const imported = await importKey(await exportKey(publicKey, { algorithm }));
    await verifySign1(message, imported);
    const importedPrivate = await importKey(await exportKey(privateKey, { algorithm, includePrivate: true }));
    await verifySign1(await sign1({ key: importedPrivate, payload }), publicKey);
    const tampered = Uint8Array.from(message);
    tampered[tampered.length - 1] ^= 1;
    await rejectsCode(verifySign1(tampered, publicKey), 'verification-failed', 'tampered signature');
  });
}

testCase('Sign1: detached payload, external AAD, crit, and an algorithm allow-list', async () => {
  const { privateKey, publicKey } = await keyPairFor('ES256');
  const externalAad = utf8('bound to this signature');
  const detached = await sign1({ key: privateKey, algorithm: Algorithm.ES256, payload, externalAad, detached: true, tagged: false });
  check(decodeSign1(detached).payload === null, 'detached payload is nil');
  await rejectsCode(verifySign1(detached, publicKey, { externalAad }), 'missing-payload', 'detached without the payload');
  sameBytes((await verifySign1(detached, publicKey, { externalAad, detachedPayload: payload })).payload, payload, 'detached');
  await rejectsCode(verifySign1(detached, publicKey, { externalAad, detachedPayload: utf8('other') }), 'verification-failed', 'wrong detached payload');
  await rejectsCode(verifySign1(detached, publicKey, { externalAad, detachedPayload: payload, requireTag: true }), 'wrong-tag', 'untagged when a tag is required');

  const restricted = await sign1({ key: privateKey, algorithm: Algorithm.ES512, payload });
  await rejectsCode(verifySign1(restricted, publicKey, { algorithms: [Algorithm.ES256] }), 'algorithm-not-allowed', 'allow-list');
  const key = await importKey(await exportKey(publicKey, { algorithm: Algorithm.ES256 }));
  await rejectsCode(verifySign1(restricted, key), 'key-mismatch', 'COSE_Key alg');

  const critical = await sign1({
    key: privateKey, algorithm: Algorithm.ES256, payload,
    protectedHeaders: new Map([[-70000, 'must understand'], [HeaderLabel.crit, [-70000]]]),
  });
  await rejectsCode(verifySign1(critical, publicKey), 'unknown-critical-header', 'unknown crit');
  check((await verifySign1(critical, publicKey, { criticalHeaders: [-70000] })).protectedHeaders.get(-70000) === 'must understand', 'understood crit');
});

// cose-wg does not ship a short HMAC Mac0 with a key this small; this one is
// produced by pure-cose from a fixed key, so every runtime must agree on it.
const HMAC_MESSAGE = fromHex('d18443a10105a10442313154546869732069732074686520636f6e74656e742e5820f128083c013adc89228640b7c2a210a8c797205d93b8bd2f05a040c5166752f0');

testCase('Mac0 HS256: a fixed key recreates the tag, and a flipped byte is rejected', async () => {
  const key = await importKey(new Map([[1, KeyType.Symmetric], [3, Algorithm.HS256], [-1, new Uint8Array(32).fill(7)]]));
  const message = await mac0({ key, payload, unprotectedHeaders: new Map([[HeaderLabel.kid, utf8('11')]]) });
  sameBytes(message, HMAC_MESSAGE, 'Mac0');
  sameBytes((await verifyMac0(message, key)).payload, payload, 'payload');
  const tampered = Uint8Array.from(message);
  tampered[tampered.length - 1] ^= 0x80;
  await rejectsCode(verifyMac0(tampered, key), 'verification-failed', 'tampered tag');
});

for (const [name, hash, length] of [['HS256/64', 'SHA-256', 8], ['HS384', 'SHA-384', 48], ['HS512', 'SHA-512', 64]]) {
  testCase(`Mac0 ${name}: create, verify, and the tag length`, async () => {
    const key = await crypto.subtle.generateKey({ name: 'HMAC', hash }, true, ['sign', 'verify']);
    const externalAad = utf8('aad');
    const message = await mac0({ key, algorithm: Algorithm[name], payload, externalAad });
    check(macTagLength(message) === length, `tag length ${length}`);
    sameBytes((await verifyMac0(message, key, { externalAad })).payload, payload, 'payload');
    await rejectsCode(verifyMac0(message, key), 'verification-failed', 'missing external AAD');
    const imported = await importKey(await exportKey(key, { algorithm: Algorithm[name] }));
    await verifyMac0(message, imported, { externalAad });
  });
}

// The MAC is the last definite byte string. 8 bytes use a one-byte head
// (0x48); 48 and 64 use a one-byte length after 0x58.
function macTagLength(message) {
  if (message[message.length - 9] === 0x48) return 8;
  if (message[message.length - 50] === 0x58 && message[message.length - 49] === 48) return 48;
  if (message[message.length - 66] === 0x58 && message[message.length - 65] === 64) return 64;
  throw new Error('MAC tag is not the length this algorithm sends');
}

const AES_KEY = fromHex('849b57219dae48de646d07dbb533566e');
const AES_IV = fromHex('02d1f7e6f26c43d4868d87ce');
// Encrypt0 with a Partial IV, built once from that key and Base IV. The nonce
// is the Partial IV left-padded and XORed into the Base IV (RFC 9052 §3.1).
const PARTIAL_IV_MESSAGE = fromHex('8343a10101a1064261a758247db1752155fe539bef4f8790dfcfd41269719eac2d3620fad6dd7e46395162fc5b6d0e3b');

testCase('Encrypt0 A128GCM: a fixed key and IV agree, and a Partial IV decrypts', async () => {
  const key = await importKey(new Map([[1, KeyType.Symmetric], [3, Algorithm.A128GCM], [-1, AES_KEY]]));
  const first = await encrypt0({ key, plaintext: payload, iv: AES_IV });
  sameBytes(first, await encrypt0({ key, plaintext: payload, iv: AES_IV }), 'same IV, same bytes');
  sameBytes((await decrypt0(first, key)).plaintext, payload, 'plaintext');
  const tampered = Uint8Array.from(first);
  tampered[tampered.length - 1] ^= 1;
  await rejectsCode(decrypt0(tampered, key), 'decryption-failed', 'tampered ciphertext');

  const baseIv = fromHex('89f52f65a1c580933b5261a7');
  const withBase = await importKey(new Map([[1, KeyType.Symmetric], [3, Algorithm.A128GCM], [-1, AES_KEY], [5, baseIv]]));
  sameBytes(withBase.baseIv, baseIv, 'base IV');
  sameBytes((await decrypt0(PARTIAL_IV_MESSAGE, withBase)).plaintext, payload, 'partial IV');
  await rejectsCode(decrypt0(PARTIAL_IV_MESSAGE, key.cryptoKey), 'invalid-argument', 'partial IV without a base IV');
  sameBytes((await decrypt0(PARTIAL_IV_MESSAGE, key.cryptoKey, { baseIv })).plaintext, payload, 'base IV option');
});

for (const [name, length] of [['A192GCM', 192], ['A256GCM', 256]]) {
  testCase(`Encrypt0 ${name}: encrypt, decrypt, and external AAD`, async () => {
    let key;
    try {
      key = await crypto.subtle.generateKey({ name: 'AES-GCM', length }, true, ['encrypt', 'decrypt']);
    } catch (error) {
      // 192-bit AES is optional in WebCrypto. Chromium does not implement it.
      throw new UnsupportedAlgorithm(`${name} is not in this WebCrypto: ${error instanceof Error ? error.message : error}`);
    }
    const externalAad = utf8('aad');
    const message = await encrypt0({ key, algorithm: Algorithm[name], plaintext: payload, externalAad });
    sameBytes((await decrypt0(message, key, { externalAad })).plaintext, payload, 'plaintext');
    await rejectsCode(decrypt0(message, key), 'decryption-failed', 'missing external AAD');
    const imported = await importKey(await exportKey(key, { algorithm: Algorithm[name] }));
    await decrypt0(message, imported, { externalAad });
  });
}

testCase('hostile input is a CoseError, never a crash', async () => {
  const { publicKey } = await keyPairFor('ES256');
  await rejectsCode(verifySign1(new Uint8Array(), publicKey), 'invalid-cbor', 'empty');
  await rejectsCode(verifySign1(EDDSA_MESSAGE.subarray(0, 8), publicKey), 'invalid-cbor', 'truncated');
  await rejectsCode(verifySign1(EDDSA_MESSAGE, publicKey), 'key-mismatch', 'EdDSA message, P-256 key');
  await rejectsCode(importKey(new Uint8Array([0x01])), 'invalid-key', 'not a key');
  await rejectsCode(sign1({ key: publicKey, algorithm: Algorithm.ES256, payload: 'text' }), 'invalid-argument', 'payload must be bytes');
  check(decodeSign1(EDDSA_MESSAGE).payload !== null, 'decode does not verify');
});

// ---------------------------------------------------------------- running

/** Runs every case; never throws. Returns a summary any runtime can report. */
export async function runSuite() {
  const results = [];
  for (const { name, run } of cases) {
    const started = Date.now();
    try {
      await run();
      results.push({ name, ok: true, milliseconds: Date.now() - started });
    } catch (error) {
      const skipped = error instanceof UnsupportedAlgorithm;
      results.push({
        name, ok: skipped, skipped, milliseconds: Date.now() - started,
        error: skipped ? error.message : String(error && error.stack || error),
      });
    }
  }
  return {
    passed: results.filter(result => result.ok && !result.skipped).length,
    skipped: results.filter(result => result.skipped).length,
    failed: results.filter(result => !result.ok).length,
    results,
  };
}

export { cases };
