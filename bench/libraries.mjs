// One adapter per COSE library. Each adapter takes the shared fixtures and
// returns the operations it supports, every one doing the same, complete work:
// parse the message, check its structure, run the cryptography, and return
// the payload (or the new message). Keys are imported once, outside timing.
//
// Install the other libraries with:
//   npm install --no-save --package-lock=false cose-js @ldclabs/cose-ts @auth0/cose

import { readFileSync } from 'node:fs';

const subtle = globalThis.crypto.subtle;
const fromHex = text => Uint8Array.from(Buffer.from(text, 'hex'));
const fromBase64Url = text => Uint8Array.from(Buffer.from(text, 'base64url'));

/** A package's version, read from its package.json ('..' is pure-cose itself). */
const packageVersion = name => {
  const location = name === '..' ? '../package.json' : `../node_modules/${name}/package.json`;
  return JSON.parse(readFileSync(new URL(location, import.meta.url), 'utf8')).version;
};

const optional = async name => {
  try { return await import(name); } catch (error) {
    if (error.code === 'ERR_MODULE_NOT_FOUND') return undefined;
    throw error;
  }
};

/** WebCrypto keys from the fixture JWKs, for the libraries that take them. */
async function webCryptoKeys(fixtures) {
  const ecdsa = { name: 'ECDSA', namedCurve: 'P-256' };
  const { d: _privateScalar, key_ops: _es256Operations, ...es256PublicJwk } = fixtures.keys.es256;
  const { d: _privateSeed, key_ops: _ed25519Operations, ...ed25519PublicJwk } = fixtures.keys.ed25519;
  return {
    es256Private: await subtle.importKey('jwk', fixtures.keys.es256, ecdsa, false, ['sign']),
    es256Public: await subtle.importKey('jwk', es256PublicJwk, ecdsa, false, ['verify']),
    ed25519Public: await subtle.importKey('jwk', ed25519PublicJwk, { name: 'Ed25519' }, false, ['verify']),
    hmac: await subtle.importKey('raw', fromHex(fixtures.keys.hmacHex), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
    aes: await subtle.importKey('raw', fromHex(fixtures.keys.aesHex), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']),
  };
}

export const LIBRARIES = {
  async 'pure-cose'(fixtures) {
    const { sign1, verifySign1, verifyMac0, decrypt0, Algorithm } = await import('../dist/index.js');
    const keys = await webCryptoKeys(fixtures);
    const payload = fromHex(fixtures.payloadHex);
    return {
      version: packageVersion('..'),
      verifySign1Es256: async message => (await verifySign1(message, keys.es256Public)).payload,
      verifySign1EdDsa: async message => (await verifySign1(message, keys.ed25519Public)).payload,
      signSign1Es256: () => sign1({ key: keys.es256Private, algorithm: Algorithm.ES256, payload }),
      verifyMac0Hs256: async message => (await verifyMac0(message, keys.hmac)).payload,
      decryptEncrypt0A128Gcm: async message => (await decrypt0(message, keys.aes)).plaintext,
    };
  },

  async '@ldclabs/cose-ts'(fixtures) {
    const sign1Module = await optional('@ldclabs/cose-ts/sign1');
    if (sign1Module === undefined) return undefined;
    const { Sign1Message } = sign1Module;
    const { Mac0Message } = await import('@ldclabs/cose-ts/mac0');
    const { Encrypt0Message } = await import('@ldclabs/cose-ts/encrypt0');
    const { ECDSAKey } = await import('@ldclabs/cose-ts/ecdsa');
    const { Ed25519Key } = await import('@ldclabs/cose-ts/ed25519');
    const { HMACKey } = await import('@ldclabs/cose-ts/hmac');
    const { AesGcmKey } = await import('@ldclabs/cose-ts/aesgcm');
    const es256 = fixtures.keys.es256;
    const uncompressedPoint = Uint8Array.from([4, ...fromBase64Url(es256.x), ...fromBase64Url(es256.y)]);
    const es256Public = ECDSAKey.fromPublic(uncompressedPoint);
    const es256Private = ECDSAKey.fromSecret(fromBase64Url(es256.d));
    const ed25519Public = Ed25519Key.fromPublic(fromBase64Url(fixtures.keys.ed25519.x));
    const hmacKey = HMACKey.fromSecret(fromHex(fixtures.keys.hmacHex), 5);
    const aesKey = AesGcmKey.fromSecret(fromHex(fixtures.keys.aesHex));
    const payload = fromHex(fixtures.payloadHex);
    return {
      version: packageVersion('@ldclabs/cose-ts'),
      verifySign1Es256: async message => Sign1Message.fromBytes(es256Public, message).payload,
      verifySign1EdDsa: async message => Sign1Message.fromBytes(ed25519Public, message).payload,
      signSign1Es256: async () => new Sign1Message(payload).toBytes(es256Private),
      verifyMac0Hs256: async message => Mac0Message.fromBytes(hmacKey, message).payload,
      decryptEncrypt0A128Gcm: async message => (await Encrypt0Message.fromBytes(aesKey, message)).payload,
    };
  },

  async '@auth0/cose'(fixtures) {
    const module = await optional('@auth0/cose');
    if (module === undefined) return undefined;
    const { Sign1, Mac0, Encrypt0 } = module;
    const keys = await webCryptoKeys(fixtures);
    const hmacSecret = fromHex(fixtures.keys.hmacHex);
    const aesSecret = fromHex(fixtures.keys.aesHex);
    const payload = fromHex(fixtures.payloadHex);
    return {
      version: packageVersion('@auth0/cose'),
      verifySign1Es256: async message => {
        const decoded = Sign1.decode(message);
        await decoded.verify(keys.es256Public);
        return decoded.payload;
      },
      verifySign1EdDsa: async message => {
        const decoded = Sign1.decode(message);
        await decoded.verify(keys.ed25519Public);
        return decoded.payload;
      },
      signSign1Es256: async () => (await Sign1.sign([[1, -7]], undefined, payload, keys.es256Private)).encode(),
      verifyMac0Hs256: async message => {
        const decoded = Mac0.decode(message);
        await decoded.verify(hmacSecret);
        return decoded.payload;
      },
      decryptEncrypt0A128Gcm: async message => Encrypt0.decode(message).decrypt(aesSecret),
    };
  },

  async 'cose-js'(fixtures) {
    const module = await optional('cose-js');
    if (module === undefined) return undefined;
    const cose = module.default ?? module;
    const es256 = fixtures.keys.es256;
    const verifier = { key: { x: Buffer.from(es256.x, 'base64url'), y: Buffer.from(es256.y, 'base64url') } };
    const signer = { key: { d: Buffer.from(es256.d, 'base64url') } };
    const hmacSecret = Buffer.from(fixtures.keys.hmacHex, 'hex');
    const aesSecret = Buffer.from(fixtures.keys.aesHex, 'hex');
    const payload = Buffer.from(fixtures.payloadHex, 'hex');
    return {
      version: packageVersion('cose-js'),
      // cose-js takes Buffers; the conversion is part of using it.
      verifySign1Es256: message => cose.sign.verify(Buffer.from(message), verifier),
      // No EdDSA support.
      signSign1Es256: () => cose.sign.create({ p: { alg: 'ES256' } }, payload, signer),
      verifyMac0Hs256: message => cose.mac.read(Buffer.from(message), hmacSecret),
      decryptEncrypt0A128Gcm: message => cose.encrypt.read(Buffer.from(message), aesSecret),
    };
  },
};
