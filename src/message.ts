import { isTagged, tagged } from 'pure-cbor';
import type { Value } from 'pure-cbor';
import { fail } from './error.js';
import { decodeStrict, encodeDeterministic } from './cbor.js';
import { algorithmOf, checkHeaders, checkUnprotected, decodeProtected, understoodBy } from './headers.js';
import type { HeaderOptions, Headers, Label } from './headers.js';

// The outer shape shared by COSE_Sign1, COSE_Mac0 and COSE_Encrypt0
// (RFC 9052 §4.2, §6.2, §5.2): an optional tag around
// [protected bstr, unprotected map, content bstr / nil, (signature or tag bstr)].

export interface MessageShape {
  readonly name: 'COSE_Sign1' | 'COSE_Mac0' | 'COSE_Encrypt0';
  readonly tag: number;
  readonly length: 3 | 4;
  readonly contentName: 'payload' | 'ciphertext';
}

export interface DecodeOptions extends HeaderOptions {
  /** Reject the untagged form. Default false: both forms are accepted, and
   * any other tag is `wrong-tag`. */
  readonly requireTag?: boolean;
}

/** Options for verifySign1 and verifyMac0. */
export interface VerifyOptions extends DecodeOptions {
  readonly externalAad?: Uint8Array;
  /** The payload of a message that carries nil in its place. */
  readonly detachedPayload?: Uint8Array;
  /** Accept only these algorithms. Default: any supported one the key fits. */
  readonly algorithms?: readonly number[];
}

export interface ParsedMessage extends Headers {
  /** Payload or ciphertext; null when it is detached. */
  readonly content: Uint8Array | null;
  /** The signature or MAC tag (four-element messages only). */
  readonly trailer: Uint8Array | undefined;
  /** The `alg` header, not yet checked against the supported algorithms. */
  readonly algorithm: Label;
}

/** Decode the message and check its structure and headers. No cryptography. */
export function parseMessage(bytes: Uint8Array, shape: MessageShape, options: DecodeOptions | undefined): ParsedMessage {
  const decoded = decodeStrict(bytes, shape.name, 'invalid-header');
  let body: Value = decoded;
  if (isTagged(decoded)) {
    if (decoded.tag !== shape.tag) fail('wrong-tag', `${shape.name} must have tag ${shape.tag}, not ${decoded.tag}`);
    body = decoded.value;
  } else if (options?.requireTag === true) {
    fail('wrong-tag', `${shape.name} must be tagged (${shape.tag})`);
  }
  if (!Array.isArray(body)) fail('invalid-structure', `${shape.name} must be an array`);
  const elements = body as readonly Value[];
  if (elements.length !== shape.length) fail('invalid-structure', `${shape.name} must have ${shape.length} elements, not ${elements.length}`);
  const [protectedBytes, unprotected, content, trailer] = elements;
  if (!(protectedBytes instanceof Uint8Array)) fail('invalid-header', 'Protected header must be a byte string');
  const unprotectedHeaders = checkUnprotected(unprotected);
  const protectedHeaders = decodeProtected(protectedBytes);
  if (content !== null && !(content instanceof Uint8Array)) fail('invalid-structure', `${shape.contentName} must be a byte string or nil`);
  if (shape.length === 4 && !(trailer instanceof Uint8Array)) {
    fail('invalid-structure', `${shape.name} ${shape.tag === 18 ? 'signature' : 'tag'} must be a byte string`);
  }
  checkHeaders(protectedHeaders, unprotectedHeaders, understoodBy(options));
  const headers: Headers = { protectedBytes, protectedHeaders, unprotectedHeaders };
  return {
    ...headers,
    content,
    trailer: trailer as Uint8Array | undefined,
    algorithm: algorithmOf(headers, options),
  };
}

/** The content to authenticate: the message's own, or the detached one the
 * caller supplied. Exactly one of them must be present. */
export function resolveContent(message: ParsedMessage, detached: Uint8Array | undefined, shape: MessageShape): Uint8Array {
  if (message.content === null) {
    if (detached === undefined) fail('missing-payload', `The ${shape.contentName} is detached; pass it in the options`);
    if (!(detached instanceof Uint8Array)) fail('invalid-argument', `Detached ${shape.contentName} must be a Uint8Array`);
    return detached;
  }
  if (detached !== undefined) fail('invalid-argument', `The message carries its ${shape.contentName}; a detached one was also given`);
  return message.content;
}

export function encodeMessage(shape: MessageShape, withTag: boolean, elements: readonly Value[]): Uint8Array {
  return encodeDeterministic(withTag ? tagged(shape.tag, elements) : elements);
}
