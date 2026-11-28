# pure-cose

COSE (RFC 9052, RFC 9053) for JavaScript and TypeScript, with two promises:

1. **Clean, functional code.** Pure functions over explicit inputs, in the spirit of OCaml: no classes (apart from the error type), no state kept between calls, immutable results, and one named set of wire constants. About 1,400 lines of strict TypeScript, one job per file. Its only runtime dependency is [pure-cbor](https://github.com/davidgtonge/pure-cbor); the cryptography is the platform's own WebCrypto. No Node APIs and no generated code (CSP-safe).
2. **Strict about what it receives.** A message's tag, shape and both header buckets are checked before any cryptography runs: `alg` must be protected, a label may not appear in both buckets, and unknown `crit` labels are refused. Every failure, from a truncated message to a bad signature, is a typed `CoseError` with a code, never a crash or a `TypeError`. Checked against the COSE working group's examples, byte for byte.

It covers the single-recipient messages, COSE_Sign1, COSE_Mac0 and COSE_Encrypt0, and COSE_Key, with the algorithms WebCrypto has: ES256, ES384, ES512, EdDSA (Ed25519), PS256, PS384, PS512, HMAC (HS256/64, HS256, HS384, HS512) and AES-GCM (A128GCM, A192GCM, A256GCM).

This is version 0.1: the first one. The API may change before 1.0.

## Install

```sh
npm install pure-cose
```

Plain ESM with TypeScript declarations. It needs `crypto.subtle`, and for EdDSA a WebCrypto with Ed25519. Nothing in `src/` is specific to Node. CI runs the tests on Node 22, 24 and latest, the whole suite on Deno, and a portable suite with no Node APIs on Bun, workerd, and Chromium, Firefox and WebKit, on the page and in a web worker.

## COSE_Sign1

```ts
import { sign1, verifySign1, decodeSign1, Algorithm, HeaderLabel } from 'pure-cose';

const { privateKey, publicKey } = await crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const payload = new TextEncoder().encode('This is the content.');

const message = await sign1({
  key: privateKey,
  algorithm: Algorithm.ES256,           // always written to the protected bucket
  payload,
  unprotectedHeaders: new Map([[HeaderLabel.kid, new TextEncoder().encode('11')]]),
});

const verified = await verifySign1(message, publicKey);   // rejects with a CoseError if anything is wrong
verified.payload;                                         // Uint8Array
verified.protectedHeaders.get(HeaderLabel.alg);           // -7
```

External AAD and a detached payload:

```ts
const externalAad = new TextEncoder().encode('bound to this signature');
const detached = await sign1({ key: privateKey, algorithm: Algorithm.ES256, payload, externalAad, detached: true });
await verifySign1(detached, publicKey, { externalAad, detachedPayload: payload });
```

To choose a key by `kid` first, decode without verifying. `decodeSign1` checks the structure and headers but nothing else, so never trust its payload:

```ts
const { unprotectedHeaders } = decodeSign1(message);
const key = await findKey(unprotectedHeaders.get(HeaderLabel.kid));   // your lookup
await verifySign1(message, key, { algorithms: [Algorithm.ES256] });    // optional allow-list
```

## COSE_Mac0

```ts
import { mac0, verifyMac0, Algorithm } from 'pure-cose';

const key = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
const message = await mac0({ key, algorithm: Algorithm['HS256/64'], payload });
const { payload: checked } = await verifyMac0(message, key);
```

HS256/64 uses an HMAC-SHA-256 key and sends the first 8 bytes of the MAC (RFC 9053 §3.1). WebCrypto can't verify a truncated MAC, so every MAC is verified by recomputing it and comparing in constant time. The key's hash must match the algorithm: an HMAC-SHA-384 key is a `key-mismatch` for HS256.

## COSE_Encrypt0

```ts
import { encrypt0, decrypt0, Algorithm } from 'pure-cose';

const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt', 'decrypt']);
const message = await encrypt0({ key, algorithm: Algorithm.A128GCM, plaintext: payload });
const { plaintext } = await decrypt0(message, key);
```

By default the 12-byte IV is random, from `crypto.getRandomValues`, and is sent in the unprotected bucket. With random IVs, NIST SP 800-38D limits one key to 2^32 messages. To manage nonces yourself, pass `iv`; never use one twice with the same key. Decryption also accepts a Partial IV with a Base IV (RFC 9052 §3.1), from the `baseIv` option or the imported COSE_Key.

## COSE_Key

```ts
import { encode } from 'pure-cbor';
import { importKey, exportKey, Algorithm } from 'pure-cose';

const key = await importKey(coseKeyBytes);       // the CBOR bytes, or a decoded Map
await verifySign1(message, key);                 // with alg in the COSE_Key, only that algorithm is allowed

const coseKey = await exportKey(publicKey, { algorithm: Algorithm.ES256, keyId });   // a Map
const bytes = encode(coseKey, { deterministic: true });
```

| `kty` | Parameters | Imported as |
| --- | --- | --- |
| EC2 (2) | `crv` P-256, P-384 or P-521; `x`, `y`, and `d` if private | ECDSA |
| OKP (1) | `crv` Ed25519; `x`, and `d` if private | Ed25519 |
| RSA (3) | `n`, `e`; private: `d`, `p`, `q`, `dP`, `dQ`, `qInv` | RSA-PSS with the algorithm's hash |
| Symmetric (4) | `k` | HMAC or AES-GCM, by algorithm |

- `importKey` returns `{ cryptoKey, algorithm, keyId, baseIv }`, and every function that takes a key accepts either that or a plain `CryptoKey`.
- RSA and Symmetric keys need an algorithm, from the key's `alg` or the `algorithm` option, because WebCrypto fixes the hash or cipher at import.
- A key with `d` imports as a private key, usable only for signing. Pass `publicOnly: true` to import its public half.
- `key_ops` narrows the WebCrypto usages.
- Imported keys aren't extractable unless you pass `extractable: true`.
- `exportKey` writes public parameters only, unless you pass `includePrivate: true`. Symmetric keys always include `k`.

## The structures

The bytes that are signed, MACed or used as AAD are public too, for the layers this library doesn't build yet:

```ts
import { sigStructure, macStructure, encStructure } from 'pure-cose';

sigStructure({ context: 'Signature', bodyProtected, signProtected, externalAad, payload });
macStructure({ context: 'MAC', protectedBytes, externalAad, payload });
encStructure({ context: 'Encrypt', protectedBytes, externalAad });
```

Each is a CBOR array of a context string and byte strings, so its encoding is fixed (definite lengths, shortest heads). The tests check them against every example that has one, including COSE_Sign, COSE_Mac and COSE_Encrypt.

## What a received message must satisfy

Checked before any cryptography, in every `verify*`, `decrypt0` and `decode*` call:

- **Shape.**
  - The message is the array, or the array inside its own tag (18, 17 or 16). Any other tag is `wrong-tag`, and `requireTag: true` refuses the untagged form.
  - The array has the right length. The protected bucket is a byte string and the unprotected bucket a map. The payload or ciphertext is a byte string or nil, and the signature or MAC is a byte string.
  - An RFC 8746 typed array (tag 64) never passes as a byte string. pure-cbor would decode it to a `Uint8Array`, so those tags are kept as tags here.
- **Protected bucket.** It is h'' or a byte string holding exactly one map. Labels are integers or text, and malformed or duplicate entries are rejected.
- **Both buckets.**
  - No label appears in both.
  - `alg` is an integer or text, content type an unsigned integer or text, and `kid`, IV and Partial IV byte strings. IV and Partial IV can't both be present.
- **`alg`.**
  - It must be present, and in the protected bucket. RFC 9052 also allows it unprotected if the application authenticates it another way; pass `allowUnprotectedAlgorithm: true` for that.
  - It must be a supported algorithm of the message's kind, be in `algorithms` if you pass that list, and match the key: its type, curve or hash, AES key length, and the COSE_Key's own `alg`.
- **`crit`.** It must be in the protected bucket and be a non-empty array. Each label it lists must be in the protected bucket and understood: the core labels 1–6, or labels you pass in `criticalHeaders`. Otherwise the message is refused with `unknown-critical-header`.
- **An empty protected bucket** may be sent as h'a0' as well as h''. Both are authenticated as h'' (RFC 9052 §3, §4.4, and the cose-wg `sign-pass-01` and `mac-pass-01` examples).

## API

| Function | Contract |
| --- | --- |
| `sign1(options)` | A COSE_Sign1: `{ key, algorithm?, payload, protectedHeaders?, unprotectedHeaders?, externalAad?, detached?, tagged? }`. |
| `verifySign1(message, key, options?)` | `{ algorithm, protectedHeaders, unprotectedHeaders, payload }`, or rejects with a `CoseError`. |
| `decodeSign1(message, options?)` | Structure and headers checked; nothing verified. |
| `mac0(options)` / `verifyMac0` / `decodeMac0` | The same for COSE_Mac0. |
| `encrypt0(options)` | A COSE_Encrypt0: `{ key, algorithm?, plaintext, iv?, protectedHeaders?, unprotectedHeaders?, externalAad?, detached?, tagged? }`. |
| `decrypt0(message, key, options?)` | `{ algorithm, protectedHeaders, unprotectedHeaders, plaintext }`, or rejects. |
| `decodeEncrypt0(message, options?)` | Structure and headers checked; nothing decrypted. |
| `importKey(coseKey, options?)` | COSE_Key (bytes or `Map`) to `{ cryptoKey, algorithm, keyId, baseIv }`. |
| `exportKey(key, options?)` | Extractable `CryptoKey` to a COSE_Key `Map`. |
| `sigStructure`, `macStructure`, `encStructure` | The to-be-signed, to-be-MACed and AAD bytes. |
| `Algorithm`, `HeaderLabel`, `MessageTag`, `KeyLabel`, `KeyParameter`, `KeyType`, `Curve`, `KeyOperation` | The IANA values, as frozen objects. |

Options when receiving: `externalAad`, `detachedPayload` (`detachedCiphertext` for `decrypt0`), `algorithms`, `allowUnprotectedAlgorithm`, `criticalHeaders`, `requireTag`, and `baseIv` for `decrypt0`.

Header buckets are `Map`s from labels (integers or text) to pure-cbor values. When creating a message, `alg` comes from the `algorithm` option or the imported key, and putting it in a header map is an error. For Encrypt0 the same applies to the IV.

Error codes: `invalid-cbor`, `invalid-structure`, `wrong-tag`, `invalid-header`, `duplicate-header`, `unknown-critical-header`, `missing-algorithm`, `unprotected-algorithm`, `unsupported-algorithm`, `algorithm-not-allowed`, `invalid-key`, `unsupported-key`, `key-mismatch`, `missing-payload`, `invalid-argument`, `verification-failed`, `decryption-failed`. pure-cbor and WebCrypto errors are kept as `cause`.

## Not yet

- **COSE_Sign, COSE_Mac and COSE_Encrypt**, with several signers or recipients. Their structures are available, and the tests check them.
- **Key agreement and key wrap:** ECDH-ES and ECDH-SS with HKDF, AES key wrap, direct with HKDF.
- **Countersignatures** (RFC 9338). Headers 7, 11 and 12 are passed through, not checked.
- **ChaCha20-Poly1305, AES-CCM and AES-CBC-MAC:** WebCrypto has none of them.
- **Ed448, X25519 and X448, secp256k1:** not in browsers' WebCrypto.
- **Fully specified algorithm identifiers** (ESP256, Ed25519 and the others from draft-ietf-jose-fully-specified-algorithms).
- **In COSE_Key:** compressed EC points, multi-prime RSA keys, and text-string `kty`, `alg` and `crv` values.
- **Encrypting with a Partial IV.** Decrypting with one works.
- **CWT:** claims and the tag 61 wrapper. A CWT is a Sign1 or Mac0, so verify it here and decode its payload with pure-cbor.

## Notes

- **Failures reject.** Verification never returns `false`: a bad message rejects with `verification-failed`, so a missing check can't let it through.
- **The unprotected bucket isn't authenticated.** Treat `kid` and anything else there as a hint.
- **ECDSA format.** WebCrypto signs and verifies IEEE P1363 `r || s`, which is COSE's own format (RFC 9053 §2.1), so there is no DER conversion. The published ECDSA signatures in the vectors verify, which confirms it.
- **Hashes and curves aren't paired.** ES512 works with a P-256 key: cose-wg's `ecdsa-sig-04` does this, and RFC 9053 only suggests pairing them. Restrict with `algorithms` if you need to.
- **P-521.** ES512 with a P-521 key needs a WebCrypto that can sign with that curve. Node can. Deno 2.6 can generate a P-521 key and then rejects sign, verify and export, so the P-521 tests are skipped there. ES512 with a P-256 key still runs.
- **AES-192.** A192GCM needs 192-bit AES, which WebCrypto leaves optional. Chromium does not implement it, so that test is skipped there. Node, Firefox, WebKit and workerd run it.
- **Ed25519.** The cose-wg example verifies everywhere. Node, Deno, Bun, workerd, Chromium and Firefox recreate its signature byte for byte. WebKit's Ed25519 verifies, and it is not deterministic, so the bytes differ.
- **Points off the curve.** Node's WebCrypto rejects a public EC point that is not on the curve at import. Deno's imports it, and using that key then fails.

## Architecture

```
index.ts        public API
sign1.ts        COSE_Sign1: sign1, verifySign1, decodeSign1
mac0.ts         COSE_Mac0: mac0, verifyMac0, decodeMac0
encrypt0.ts     COSE_Encrypt0: encrypt0, decrypt0, decodeEncrypt0; IV and Partial IV
message.ts      the shared outer shape: tag, array, element types; detached content
headers.ts      header buckets: protected decoding, cross-bucket rules, crit, alg placement
structures.ts   Sig_structure, MAC_structure, Enc_structure
algorithms.ts   what each algorithm means in WebCrypto terms
key-use.ts      which key fits which algorithm
crypto.ts       the WebCrypto calls
keys.ts         COSE_Key <-> CryptoKey, through JWK
cbor.ts         the strict pure-cbor decode profile and deterministic encoding
bytes.ts        base64url, constant-time comparison
labels.ts       IANA constants
error.ts        CoseError and its codes
```

The dependency graph is acyclic. Only `cbor.ts` and `message.ts` call pure-cbor; other files import its `Value` type. `CoseError` is the only class.

## Speed

Most of the time goes on the cryptography, which comes from the platform, so this isn't where pure-cose stands out. The figures below are time per message (lower is better). "vs fastest other" is the fastest other library's time divided by pure-cose's, so above 1× means pure-cose is faster.

| Workload | pure-cose 0.1.0 | @auth0/cose 1.0.2 | @ldclabs/cose-ts 1.7.1 | cose-js 0.9.0 | vs fastest other |
| --- | ---: | ---: | ---: | ---: | ---: |
| Sign1 verify, ES256 | 53.9 µs | 52.4 µs | 1.20 ms | 1.56 ms | 0.97× |
| Sign1 verify, EdDSA | 52.8 µs | 52.4 µs | 834.7 µs | – | 0.99× |
| Sign1 sign, ES256 | 29.6 µs | 27.9 µs | 292.4 µs | 442.8 µs | 0.94× |
| Mac0 verify, HS256 | 9.4 µs | 5.1 µs | 4.4 µs | 14.2 µs | 0.47× |
| Encrypt0 decrypt, A128GCM | 13.6 µs | 4.3 µs | 17.5 µs | 13.2 µs | 0.32× |

What the table shows:

- **Signatures:** level with @auth0/cose. Both use the platform's native cryptography, and that's almost all of the time. Both are 10–29× faster than the two libraries that do elliptic-curve maths in JavaScript: cose-ts uses @noble/curves, and cose-js uses elliptic.
- **HMAC and AES-GCM on Node:** pure-cose is 2.1–3.2× slower than the fastest, and level with cose-js on AES-GCM. That's because on Node, WebCrypto runs each operation on libuv's thread pool and returns a promise, which costs several microseconds per call:
  - @auth0/cose's Node build calls `node:crypto` synchronously, through jose;
  - cose-ts computes HMAC synchronously in JavaScript (@noble/hashes).

  pure-cose's own work is small by comparison. In a separate measurement on the same machine, decrypting an Encrypt0 took about 13.5 µs, against about 11.5 µs for the bare `crypto.subtle.decrypt` call on the same bytes, so pure-cose adds about 2 µs. The difference is parsing, checking headers and building `Enc_structure`. Using `node:crypto` would close the gap on Node, but at the cost of the no-Node-APIs promise. In browsers and workers, every one of these libraries goes through WebCrypto.

**How this was measured:**

- pure-cose 0.1.0 on Node 22.19, macOS arm64, 26 November 2026.
- The machine was otherwise idle (load average 1.2–1.8). Rows are the median of three full runs, which agreed within 7%.
- Every library uses the same keys (made with WebCrypto) and the same messages (made with pure-cose), with a 200-byte CWT-style claims payload and no external AAD. Keys are imported once, outside the timing.
- Each workload and library pair runs in its own Node process. The result is the median of 5 rounds of 200 ms, after one warm-up round.
- Before timing, each pair is checked: verifying must return the payload, a message with one flipped byte must be rejected, and signed output must verify with pure-cose.
- "–": cose-js has no EdDSA.
- Not measured: @transmute/cose and cose-kit, which is the same code as @auth0/cose.

Reproduce:

```sh
npm install --no-save --package-lock=false cose-js @ldclabs/cose-ts @auth0/cose
npm run bench
```

## Tests

```sh
npm run lint   # type check with strict extras, then oxlint
npm test       # build, then node --test, including the portable suite
```

The same portable suite, with no Node APIs, is what the other runtimes run. It checks a published EdDSA example byte for byte, every implemented algorithm both ways, and hostile input:

```sh
deno test --allow-read --allow-env --no-check test/   # the whole Node suite
deno run test/portable/run.mjs
bun test/portable/run.mjs
npm install --no-save playwright && npx playwright install && node test/portable/browsers.mjs
npm install --no-save miniflare && node test/portable/miniflare.mjs   # workerd
```

- **[test/vectors.test.mjs](test/vectors.test.mjs)** runs the cose-wg examples ([test/vectors](test/vectors/README.md)), including the RFC 8392 CWTs A.3, A.4 and A.7. For each vector in scope it:
  - checks the bytes that are signed, MACed or used as AAD;
  - verifies or decrypts the published message;
  - recreates the message, byte for byte where the algorithm is deterministic (EdDSA, HMAC);
  - checks that each `fail` vector is rejected with the expected error code.

  55 vectors pass and 22 `fail` vectors are rejected, covering every algorithm the library implements, including AES-GCM Encrypt0 and RSA-PSS. 10 are skipped: AES-CCM, AES-CBC-MAC and Ed448, which WebCrypto doesn't provide everywhere. Their structures are still checked.
- **[test/roundtrip.test.mjs](test/roundtrip.test.mjs)** covers every algorithm both ways with fresh WebCrypto keys, COSE_Key export and import, and the options.
- **[test/hostile.test.mjs](test/hostile.test.mjs)** sends malformed input and checks that each case gets a `CoseError` with the right code:
  - every truncation, and every single-byte change of a message of each type;
  - seeded random edits;
  - wrong tags and shapes, and bad header types;
  - duplicate and unknown `crit` labels;
  - malformed COSE_Keys.
- **[test/portable/suite.mjs](test/portable/suite.mjs)** is the part with no Node APIs. `npm test` runs it, and so do Deno, Bun, workerd and the browsers.

## Releasing

Releases are published from GitHub Actions with [npm trusted publishing](https://docs.npmjs.com/trusted-publishers): no npm token exists anywhere, and each version carries provenance linking it to the commit and workflow run that built it. The npm package belongs to **davidgtonge**.

1. Bump the version and add a CHANGELOG entry: `npm version patch` (or `minor`, `major`) commits and tags `vX.Y.Z`.
2. `git push --follow-tags`.
3. CI runs lint, the tests on Node 22, 24 and latest, a packed-tarball check, the whole suite on Deno, and the portable suite on Bun, workerd and three browsers. The `publish` job then waits for approval of the `npm` environment, which accepts only `v*` tags.
