# COSE test vectors

| Folder | Source | License | Contents |
| --- | --- | --- | --- |
| `cose/` | [cose-wg/Examples](https://github.com/cose-wg/Examples): the COSE working group's examples for RFC 8152/9052, including the RFC 8392 CWT examples (`CWT/`) | The Unlicense (public domain); see `cose/LICENSE` | 95 JSON files: COSE_Sign1, COSE_Sign, COSE_Mac0, COSE_Mac, COSE_Encrypt0 and COSE_Encrypt messages, ECDSA and EdDSA examples. Each has its inputs (key, headers, plaintext, external AAD), the encoded message (`output.cbor`) and the exact bytes that are signed, MACed or used as AAD (`intermediates.ToBeSign_hex` / `ToMac_hex` / `AAD_hex`). Unmodified copies |

The files were retrieved from cose-wg/Examples on 2026-11-24 for [pure-cbor](https://github.com/davidgtonge/pure-cbor) (its `test/vectors/cose`) and copied from there unchanged.

`test/vectors.test.mjs` checks them. For each vector in scope it checks the intermediate bytes, verifies or decrypts the published message, recreates the message where the algorithm is deterministic (EdDSA, HMAC), and checks that `fail` vectors are rejected with the expected error. COSE_Sign, COSE_Mac and COSE_Encrypt aren't in the API yet; their signer and content layers are checked with the same structures and algorithms.

Four more folders were added for pure-cose on 2026-11-26, copied unchanged from cose-wg/Examples (master): `aes-gcm-examples` (9), `encrypted-tests` (10), `hmac-examples` (10) and `RSA-PSS-examples` (3). They cover AES-GCM COSE_Encrypt0, including external AAD, an unprotected `alg`, an untagged message and six corruptions; a Partial IV in a COSE_Encrypt content layer; HMAC COSE_Mac and COSE_Mac0, including HS256/64 and corrupted tags; and RSA-PSS with SHA-256/384/512 (COSE_Sign signer layers). The repository also has an identical lowercase `rsa-pss-examples` folder, which isn't copied.
