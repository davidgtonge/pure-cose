# Changelog

## 0.1.0

First release. COSE_Sign1, COSE_Mac0, COSE_Encrypt0 and COSE_Key over WebCrypto, built on pure-cbor.

- Sign1: ES256, ES384, ES512, EdDSA (Ed25519), PS256, PS384, PS512.
- Mac0: HS256/64, HS256, HS384, HS512. Truncated MACs are checked by recomputing and comparing in constant time.
- Encrypt0: A128GCM, A192GCM, A256GCM, including a Partial IV with a Base IV on decrypt.
- Checked against the cose-wg examples, including the RFC 8392 CWT samples that use these algorithms. A bad message rejects with a `CoseError` and a code.
- CI runs the tests on Node 22, 24 and latest, the whole suite on Deno, and a portable suite with no Node APIs on Bun, workerd, and Chromium, Firefox and WebKit, on the page and in a web worker. Publishing waits for all of them.
