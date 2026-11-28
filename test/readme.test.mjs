// The README's examples, run as written (with the missing names filled in).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encode } from 'pure-cbor';
import {
  sign1, verifySign1, decodeSign1, mac0, verifyMac0, encrypt0, decrypt0, importKey, exportKey, Algorithm, HeaderLabel,
} from '../dist/index.js';

test('README examples', async () => {
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const payload = new TextEncoder().encode('This is the content.');

  const message = await sign1({
    key: privateKey,
    algorithm: Algorithm.ES256,
    payload,
    unprotectedHeaders: new Map([[HeaderLabel.kid, new TextEncoder().encode('11')]]),
  });
  const verified = await verifySign1(message, publicKey);
  assert.deepEqual(verified.payload, payload);
  assert.equal(verified.protectedHeaders.get(HeaderLabel.alg), -7);

  const externalAad = new TextEncoder().encode('bound to this signature');
  const detached = await sign1({ key: privateKey, algorithm: Algorithm.ES256, payload, externalAad, detached: true });
  await verifySign1(detached, publicKey, { externalAad, detachedPayload: payload });

  const findKey = async kid => (new TextDecoder().decode(kid) === '11' ? publicKey : undefined);
  const { unprotectedHeaders } = decodeSign1(message);
  const key = await findKey(unprotectedHeaders.get(HeaderLabel.kid));
  await verifySign1(message, key, { algorithms: [Algorithm.ES256] });

  const hmacKey = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  const maced = await mac0({ key: hmacKey, algorithm: Algorithm['HS256/64'], payload });
  const { payload: checked } = await verifyMac0(maced, hmacKey);
  assert.deepEqual(checked, payload);

  const aesKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt', 'decrypt']);
  const encrypted = await encrypt0({ key: aesKey, algorithm: Algorithm.A128GCM, plaintext: payload });
  const { plaintext } = await decrypt0(encrypted, aesKey);
  assert.deepEqual(plaintext, payload);

  const keyId = new TextEncoder().encode('11');
  const coseKey = await exportKey(publicKey, { algorithm: Algorithm.ES256, keyId });
  const coseKeyBytes = encode(coseKey, { deterministic: true });
  const imported = await importKey(coseKeyBytes);
  await verifySign1(message, imported);
  assert.deepEqual(imported.keyId, keyId);
});
