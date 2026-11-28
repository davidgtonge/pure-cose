// The COSE working group's examples (test/vectors/cose, see its README):
// for every vector in scope, the to-be-signed / MACed / encrypted bytes match
// byte for byte, the published message verifies or decrypts, and `fail`
// vectors are rejected with the expected error.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { decode } from 'pure-cbor';
import {
  sign1, verifySign1, decodeSign1, mac0, verifyMac0, decodeMac0, decrypt0, decodeEncrypt0, importKey,
  sigStructure, macStructure, encStructure, Algorithm,
} from '../dist/index.js';
import { checkHeaders, decodeProtected, understoodBy } from '../dist/headers.js';
import { requireAlgorithm } from '../dist/algorithms.js';
import { decrypt, verify, verifyMac } from '../dist/crypto.js';
import {
  loadVectors, hex, toHex, plaintextOf, algorithmId, coseKeyFromVector, headersFromVector, rejectsWith, webCryptoHasP521,
} from './helpers.mjs';

const vectors = loadVectors([
  'sign1-tests', 'sign-tests', 'ecdsa-examples', 'eddsa-examples', 'mac0-tests', 'CWT', 'RFC8152',
  'aes-gcm-examples', 'encrypted-tests', 'hmac-examples', 'RSA-PSS-examples',
]);
const EMPTY = new Uint8Array(0);
const summary = { passed: 0, failRejected: 0, skipped: [] };
const skip = (context, vector, reason) => {
  summary.skipped.push(`${vector.file}: ${reason}`);
  context.skip(reason);
};

const reportVectors = () => {
  console.log(`cose-wg vectors: ${summary.passed} passed, ${summary.failRejected} fail vectors rejected, ${summary.skipped.length} skipped`);
  for (const line of summary.skipped) console.log(`  skipped ${line}`);
};
// Deno's node:test (2.6) does not implement after; Node does.
try {
  after(reportVectors);
} catch (error) {
  if (!String(error?.message ?? error).includes('Not implemented')) throw error;
  globalThis.process?.on?.('exit', reportVectors);
}

/** P-521 is ES512's curve. Skip the vector where this WebCrypto has no P-521. */
async function skipWithoutP521(context, vector, key) {
  if (key?.crv !== 'P-521' || await webCryptoHasP521()) return false;
  skip(context, vector, 'P-521 is not in this WebCrypto');
  return true;
}

test('all 95 vector files are present', () => assert.equal(vectors.length, 95));

/** The error each kind of deliberate corruption must produce. */
const FAILURE_CODES = {
  ChangeCBORTag: 'wrong-tag',
  ChangeTag: 'verification-failed',
  ChangeAttr: 'unsupported-algorithm',
  AddProtected: 'verification-failed',
  RemoveProtected: 'verification-failed',
};
const expectedFailure = section => FAILURE_CODES[Object.keys(section.failures ?? {})[0]];

const isTaggedMessage = (bytes, tag) => bytes[0] === 0xc0 + tag;
const protectedForStructure = (headers, bytes) => (headers.size === 0 ? EMPTY : bytes);

// ---------------------------------------------------------------- COSE_Sign1

for (const vector of vectors.filter(candidate => candidate.input.sign0)) {
  test(`Sign1 ${vector.file} (${vector.title.trim()})`, async context => {
    const section = vector.input.sign0;
    if (section.key.crv === 'Ed448') return skip(context, vector, 'Ed448 is not supported (not in browser WebCrypto)');
    if (await skipWithoutP521(context, vector, section.key)) return;
    const message = hex(vector.output.cbor);
    const externalAad = hex(section.external ?? '');
    const algorithmUnprotected = section.unprotected?.alg !== undefined;
    const options = { externalAad, allowUnprotectedAlgorithm: algorithmUnprotected };
    const publicKey = await importKey(coseKeyFromVector(section.key), { publicOnly: true });

    if (vector.fail) {
      await rejectsWith(verifySign1(message, publicKey, options), expectedFailure(vector.input), vector.file);
      summary.failRejected++;
      return;
    }
    // The bytes that were signed.
    const decoded = decodeSign1(message, options);
    const toBeSigned = sigStructure({
      context: 'Signature1', bodyProtected: protectedForStructure(decoded.protectedHeaders, decoded.protectedBytes),
      externalAad, payload: decoded.payload,
    });
    assert.equal(toHex(toBeSigned), vector.intermediates.ToBeSign_hex.toLowerCase());
    // The published signature verifies (ECDSA: WebCrypto's r||s is COSE's format).
    const verified = await verifySign1(message, publicKey, options);
    assert.deepEqual(verified.payload, plaintextOf(vector));
    if (algorithmUnprotected) {
      // We always protect alg, so this message can't be recreated.
      await rejectsWith(verifySign1(message, publicKey, { externalAad }), 'unprotected-algorithm');
    } else {
      // Our own message with the same inputs: identical apart from the
      // signature (ECDSA is randomised), identical bytes for EdDSA.
      const privateKey = await importKey(coseKeyFromVector(section.key));
      const ours = await sign1({
        key: privateKey, algorithm: algorithmId(section.alg), payload: plaintextOf(vector), externalAad,
        protectedHeaders: headersFromVector(section.protected), unprotectedHeaders: headersFromVector(section.unprotected),
        tagged: isTaggedMessage(message, 18),
      });
      const ourDecoded = decodeSign1(ours);
      assert.equal(toHex(ourDecoded.protectedBytes), toHex(decoded.protectedBytes));
      assert.deepEqual(ourDecoded.unprotectedHeaders, decoded.unprotectedHeaders);
      assert.deepEqual(ourDecoded.payload, decoded.payload);
      if (section.alg === 'EdDSA') assert.equal(toHex(ours), vector.output.cbor.toLowerCase());
      await verifySign1(ours, publicKey, { externalAad });
    }
    summary.passed++;
  });
}

// ---------------------------------------------------------------- COSE_Mac0

for (const vector of vectors.filter(candidate => candidate.input.mac0)) {
  test(`Mac0 ${vector.file} (${vector.title.trim()})`, async context => {
    const section = vector.input.mac0;
    const message = hex(vector.output.cbor);
    const algorithmName = section.alg ?? section.protected?.alg;
    const algorithm = algorithmId(algorithmName);
    if (algorithm === undefined) {
      // AES-CBC-MAC isn't in WebCrypto. The structure must still match.
      const decoded = decodeMac0(message);
      assert.equal(toHex(macStructure({ context: 'MAC0', protectedBytes: decoded.protectedBytes, payload: decoded.payload })),
        vector.intermediates.ToMac_hex.toLowerCase());
      return skip(context, vector, `${algorithmName} is not supported (not in WebCrypto); MAC_structure checked`);
    }
    const externalAad = hex(section.external ?? '');
    const algorithmUnprotected = section.unprotected?.alg !== undefined;
    const options = { externalAad, allowUnprotectedAlgorithm: algorithmUnprotected };
    const key = await importKey(coseKeyFromVector(section.recipients[0].key, algorithm));

    if (vector.fail) {
      await rejectsWith(verifyMac0(message, key, options), expectedFailure(vector.input), vector.file);
      summary.failRejected++;
      return;
    }
    const decoded = decodeMac0(message, options);
    const toBeMaced = macStructure({
      context: 'MAC0', protectedBytes: protectedForStructure(decoded.protectedHeaders, decoded.protectedBytes),
      externalAad, payload: decoded.payload,
    });
    assert.equal(toHex(toBeMaced), vector.intermediates.ToMac_hex.toLowerCase());
    const verified = await verifyMac0(message, key, options);
    assert.deepEqual(verified.payload, plaintextOf(vector));
    if (!algorithmUnprotected) {
      // HMAC is deterministic: recreating the message gives the same bytes.
      const ours = await mac0({
        key, payload: plaintextOf(vector), externalAad,
        protectedHeaders: headersFromVector(section.protected), unprotectedHeaders: headersFromVector(section.unprotected),
        tagged: isTaggedMessage(message, 17),
      });
      assert.equal(toHex(ours), vector.output.cbor.toLowerCase());
    }
    summary.passed++;
  });
}

// ---------------------------------------------------------------- COSE_Encrypt0

/** Encrypt0 corruptions: a changed tag or protected header fails authentication. */
const ENCRYPT0_FAILURE_CODES = { ...FAILURE_CODES, ChangeTag: 'decryption-failed', AddProtected: 'decryption-failed', RemoveProtected: 'decryption-failed' };

for (const vector of vectors.filter(candidate => candidate.input.encrypted)) {
  test(`Encrypt0 ${vector.file} (${vector.title.trim()})`, async context => {
    const section = vector.input.encrypted;
    const message = hex(vector.output.cbor);
    const externalAad = hex(section.external ?? '');
    const algorithmName = section.protected?.alg ?? section.unprotected?.alg;
    const algorithm = algorithmId(algorithmName);
    const algorithmUnprotected = section.unprotected?.alg !== undefined;
    const options = { externalAad, allowUnprotectedAlgorithm: algorithmUnprotected };

    if (await skipWithoutP521(context, vector, section.recipients?.[0]?.key)) return;
    if (vector.fail) {
      const key = await importKey(coseKeyFromVector(section.recipients[0].key, algorithm ?? Algorithm.A128GCM));
      const failure = Object.keys(vector.input.failures ?? {})[0];
      await rejectsWith(decrypt0(message, key, options), ENCRYPT0_FAILURE_CODES[failure], vector.file);
      summary.failRejected++;
      return;
    }
    const decoded = decodeEncrypt0(message, options);
    // The AEAD additional data (an empty protected map is authenticated as h'').
    const aad = encStructure({ context: 'Encrypt0', protectedBytes: protectedForStructure(decoded.protectedHeaders, decoded.protectedBytes), externalAad });
    assert.equal(toHex(aad), vector.intermediates.AAD_hex.toLowerCase());
    if (algorithm === undefined) {
      const key = await importKey(coseKeyFromVector(section.recipients[0].key, Algorithm.A128GCM));
      await rejectsWith(decrypt0(message, key, options), 'unsupported-algorithm');
      return skip(context, vector, `${algorithmName} is not supported (not in WebCrypto); Enc_structure checked, rejection checked`);
    }
    const key = await importKey(coseKeyFromVector(section.recipients[0].key, algorithm));
    const decrypted = await decrypt0(message, key, options);
    assert.deepEqual(decrypted.plaintext, plaintextOf(vector));
    if (algorithmUnprotected) await rejectsWith(decrypt0(message, key, { externalAad }), 'unprotected-algorithm');
    summary.passed++;
  });
}

// ------------------------------------------- multi-recipient / multi-signer

// COSE_Sign, COSE_Mac and COSE_Encrypt are not in the public API yet, but
// their content layers exercise the same structures and algorithms.

for (const vector of vectors.filter(candidate => candidate.input.sign && !candidate.fail && candidate.input.failures === undefined)) {
  test(`COSE_Sign signer layer ${vector.file} (${vector.title.trim()})`, async context => {
    const [bodyProtected, , payload, signatures] = decode(hex(vector.output.cbor)).value;
    const bodyHeaders = decodeProtected(bodyProtected);
    for (const [index, signer] of vector.input.sign.signers.entries()) {
      const [signProtected, , signature] = signatures[index];
      const signHeaders = decodeProtected(signProtected);
      const toBeSigned = sigStructure({
        context: 'Signature', bodyProtected: protectedForStructure(bodyHeaders, bodyProtected),
        signProtected: protectedForStructure(signHeaders, signProtected), externalAad: hex(signer.external ?? ''), payload,
      });
      assert.equal(toHex(toBeSigned), vector.intermediates.signers[index].ToBeSign_hex.toLowerCase());
      if (signer.key.crv === 'Ed448') return skip(context, vector, 'Ed448 is not supported; Sig_structure checked');
      if (await skipWithoutP521(context, vector, signer.key)) return;
      const entry = requireAlgorithm(signHeaders.get(1), 'signature');
      // RSA keys carry no curve, so they need the algorithm to import.
      const importOptions = signer.key.kty === 'RSA' ? { publicOnly: true, algorithm: entry.id } : { publicOnly: true };
      const publicKey = await importKey(coseKeyFromVector(signer.key), importOptions);
      assert.ok(await verify(entry, publicKey.cryptoKey, toBeSigned, signature), `${vector.file} signer ${index}`);
    }
    summary.passed++;
  });
}

test('crit on a real message (RFC 8152 C.1.4): rejected unless the label is understood', () => {
  const vector = vectors.find(candidate => candidate.file === 'RFC8152/Appendix_C_1_4.json');
  const [bodyProtected] = decode(hex(vector.output.cbor)).value;
  const headers = decodeProtected(bodyProtected);
  assert.throws(() => checkHeaders(headers, new Map(), understoodBy(undefined)), { code: 'unknown-critical-header' });
  checkHeaders(headers, new Map(), understoodBy({ criticalHeaders: ['reserved'] }));
});

for (const vector of vectors.filter(candidate => candidate.input.mac)) {
  test(`COSE_Mac content layer ${vector.file} (${vector.title.trim()})`, async context => {
    const [protectedBytes, , payload, tag] = decode(hex(vector.output.cbor)).value;
    const toBeMaced = macStructure({ context: 'MAC', protectedBytes, payload });
    assert.equal(toHex(toBeMaced), vector.intermediates.ToMac_hex.toLowerCase());
    const algorithm = algorithmId(vector.input.mac.protected.alg);
    if (algorithm === undefined) return skip(context, vector, `${vector.input.mac.protected.alg} is not supported; MAC_structure checked`);
    const key = await importKey(new Map([[1, 4], [-1, hex(vector.intermediates.CEK_hex)]]), { algorithm });
    const verified = await verifyMac(requireAlgorithm(algorithm, 'mac'), key.cryptoKey, toBeMaced, tag);
    if (vector.fail) {
      assert.equal(verified, false, `${vector.file}: a corrupted tag must not verify`);
      summary.failRejected++;
      return;
    }
    assert.ok(verified);
    summary.passed++;
  });
}

for (const vector of vectors.filter(candidate => candidate.input.enveloped)) {
  test(`COSE_Encrypt content layer ${vector.file} (${vector.title.trim()})`, async context => {
    const [protectedBytes, unprotected, ciphertext] = decode(hex(vector.output.cbor)).value;
    const aad = encStructure({ context: 'Encrypt', protectedBytes, externalAad: hex(vector.input.enveloped.external ?? '') });
    assert.equal(toHex(aad), vector.intermediates.AAD_hex.toLowerCase());
    const algorithm = algorithmId(vector.input.enveloped.protected.alg);
    if (algorithm === undefined) return skip(context, vector, `${vector.input.enveloped.protected.alg} is not supported; Enc_structure checked`);
    const key = await importKey(new Map([[1, 4], [-1, hex(vector.intermediates.CEK_hex)]]), { algorithm });
    // With a Partial IV the full IV isn't sent; the vector gives it as `unsent`.
    const iv = unprotected.get(5) ?? hex(vector.input.enveloped.unsent.IV_hex);
    if (vector.fail) {
      await rejectsWith(decrypt(requireAlgorithm(algorithm, 'aead'), key.cryptoKey, iv, aad, ciphertext), 'decryption-failed', vector.file);
      summary.failRejected++;
      return;
    }
    const plaintext = await decrypt(requireAlgorithm(algorithm, 'aead'), key.cryptoKey, iv, aad, ciphertext);
    assert.deepEqual(plaintext, plaintextOf(vector));
    summary.passed++;
  });
}
