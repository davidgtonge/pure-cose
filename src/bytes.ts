// Byte helpers: base64url (for JWK, the one key format every WebCrypto
// accepts) and constant-time comparison. No Node Buffer, no atob/btoa.

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const DECODE_TABLE: Int16Array = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let index = 0; index < ALPHABET.length; index++) table[ALPHABET.charCodeAt(index)] = index;
  return table;
})();

/** Unpadded base64url (RFC 4648 §5), as JWK uses. */
export function toBase64Url(bytes: Uint8Array): string {
  let text = '';
  let index = 0;
  for (; index + 2 < bytes.length; index += 3) {
    const triple = (bytes[index]! << 16) | (bytes[index + 1]! << 8) | bytes[index + 2]!;
    text += ALPHABET[triple >> 18]! + ALPHABET[(triple >> 12) & 63]! + ALPHABET[(triple >> 6) & 63]! + ALPHABET[triple & 63]!;
  }
  const remaining = bytes.length - index;
  if (remaining === 1) {
    const single = bytes[index]!;
    text += ALPHABET[single >> 2]! + ALPHABET[(single << 4) & 63]!;
  } else if (remaining === 2) {
    const pair = (bytes[index]! << 8) | bytes[index + 1]!;
    text += ALPHABET[pair >> 10]! + ALPHABET[(pair >> 4) & 63]! + ALPHABET[(pair << 2) & 63]!;
  }
  return text;
}

/** Strict unpadded base64url; undefined on any other character or length. */
export function fromBase64Url(text: string): Uint8Array | undefined {
  if (text.length % 4 === 1) return undefined;
  const output = new Uint8Array((text.length * 3) >> 2);
  let accumulator = 0;
  let bitCount = 0;
  let outputIndex = 0;
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    const sextet = code < 128 ? DECODE_TABLE[code]! : -1;
    if (sextet < 0) return undefined;
    accumulator = ((accumulator << 6) | sextet) & 0xffffff;
    bitCount += 6;
    if (bitCount >= 8) {
      bitCount -= 8;
      output[outputIndex++] = (accumulator >> bitCount) & 0xff;
    }
  }
  return output;
}

/** Compares in time that depends only on the lengths. */
export function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index++) difference |= left[index]! ^ right[index]!;
  return difference === 0;
}

/** The same bytes backed by a plain ArrayBuffer, as WebCrypto's BufferSource
 * type requires: the view itself when it already is, else a copy (for views
 * of a SharedArrayBuffer). */
export function bufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) return bytes as Uint8Array<ArrayBuffer>;
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy;
}
