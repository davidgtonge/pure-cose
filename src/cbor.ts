import { CborError, STRICT_DECODE, decode, encode } from 'pure-cbor';
import type { DecodeOptions, Value } from 'pure-cbor';
import { fail } from './error.js';

// The library's only contact with pure-cbor: one strict decode profile and
// deterministic encoding.

/** pure-cbor's strict preset: always Map, labels only integers or text (so
 * `{1.0: -7}` is refused), duplicate keys and invalid UTF-8 rejected, RFC 8746
 * typed-array tags kept as Tagged (so `64(h'…')` fails every byte-string
 * check) and tag 55799 rejected. Two changes:
 * - unknown tags stay Tagged rather than being rejected, because the COSE
 *   message tags (16, 17, 18, …) are unknown to pure-cbor, and pure-cose
 *   checks the outer tag itself to report `wrong-tag`; a tagged value where
 *   a header expects bytes or an integer still fails that header's check;
 * - byte strings are copied, so results never alias the caller's buffer. */
const STRICT: DecodeOptions = Object.freeze({ ...STRICT_DECODE, unknownTags: 'tagged', binaryOwnership: 'copy' });

/** Decode exactly one CBOR item. A map key that isn't an integer or text
 * (pure-cbor's `unsupported-type`, which decoding raises for nothing else)
 * becomes `labelErrorCode`: every map in COSE is a header bucket or a
 * COSE_Key, whose labels must be integers or text. Any other CBOR failure
 * becomes `invalid-cbor`. */
export function decodeStrict(bytes: Uint8Array, what: string, labelErrorCode: 'invalid-header' | 'invalid-key'): Value {
  if (!(bytes instanceof Uint8Array)) fail('invalid-argument', `${what} must be a Uint8Array`);
  try {
    return decode(bytes, STRICT);
  } catch (error) {
    if (error instanceof CborError) {
      const code = error.code === 'unsupported-type' ? labelErrorCode : 'invalid-cbor';
      fail(code, `${what}: ${error.message} (${error.code} at byte ${error.offset})`, error);
    }
    throw error;
  }
}

/** RFC 8949 §4.2.1 core deterministic encoding. */
export function encodeDeterministic(value: Value): Uint8Array {
  try {
    return encode(value, { deterministic: true });
  } catch (error) {
    if (error instanceof CborError) fail('invalid-argument', `Cannot encode: ${error.message}`, error);
    throw error;
  }
}
