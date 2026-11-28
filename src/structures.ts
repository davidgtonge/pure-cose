import { fail } from './error.js';
import { encodeDeterministic } from './cbor.js';

// The bytes that are signed, MACed or used as AEAD additional data
// (RFC 9052 §4.4, §6.3, §5.3). Each is a CBOR array of a context string and
// byte strings, so its encoding is fixed: definite lengths, shortest heads.

export type SignatureContext = 'Signature' | 'Signature1';
export type MacContext = 'MAC' | 'MAC0';
export type EncryptionContext = 'Encrypt' | 'Encrypt0' | 'Enc_Recipient' | 'Mac_Recipient' | 'Rec_Recipient';

const EMPTY_BYTES = new Uint8Array(0);

function bytesOf(value: Uint8Array | undefined, name: string): Uint8Array {
  if (value === undefined) return EMPTY_BYTES;
  if (!(value instanceof Uint8Array)) fail('invalid-argument', `${name} must be a Uint8Array`);
  return value;
}

function required(value: Uint8Array | undefined, name: string): Uint8Array {
  if (value === undefined) fail('invalid-argument', `${name} is required`);
  return bytesOf(value, name);
}

export interface SigStructureInput {
  readonly context: SignatureContext;
  /** The body's protected bucket, as its bstr contents (h'' when empty). */
  readonly bodyProtected: Uint8Array;
  /** The signer's protected bucket: required for 'Signature', absent for 'Signature1'. */
  readonly signProtected?: Uint8Array;
  readonly externalAad?: Uint8Array;
  readonly payload: Uint8Array;
}

/** Sig_structure (RFC 9052 §4.4): the bytes a signature covers. */
export function sigStructure(input: SigStructureInput): Uint8Array {
  const bodyProtected = required(input.bodyProtected, 'bodyProtected');
  const externalAad = bytesOf(input.externalAad, 'externalAad');
  const payload = required(input.payload, 'payload');
  if (input.context === 'Signature1') {
    if (input.signProtected !== undefined) fail('invalid-argument', 'Signature1 has no signProtected');
    return encodeDeterministic(['Signature1', bodyProtected, externalAad, payload]);
  }
  if (input.context !== 'Signature') fail('invalid-argument', `Unknown signature context ${String(input.context)}`);
  return encodeDeterministic(['Signature', bodyProtected, required(input.signProtected, 'signProtected'), externalAad, payload]);
}

export interface MacStructureInput {
  readonly context: MacContext;
  readonly protectedBytes: Uint8Array;
  readonly externalAad?: Uint8Array;
  readonly payload: Uint8Array;
}

/** MAC_structure (RFC 9052 §6.3): the bytes a MAC covers. */
export function macStructure(input: MacStructureInput): Uint8Array {
  if (input.context !== 'MAC' && input.context !== 'MAC0') fail('invalid-argument', `Unknown MAC context ${String(input.context)}`);
  return encodeDeterministic([input.context, required(input.protectedBytes, 'protectedBytes'),
    bytesOf(input.externalAad, 'externalAad'), required(input.payload, 'payload')]);
}

const ENCRYPTION_CONTEXTS: ReadonlySet<string> = new Set(['Encrypt', 'Encrypt0', 'Enc_Recipient', 'Mac_Recipient', 'Rec_Recipient']);

export interface EncStructureInput {
  readonly context: EncryptionContext;
  readonly protectedBytes: Uint8Array;
  readonly externalAad?: Uint8Array;
}

/** Enc_structure (RFC 9052 §5.3): the AEAD additional data. */
export function encStructure(input: EncStructureInput): Uint8Array {
  if (!ENCRYPTION_CONTEXTS.has(input.context)) fail('invalid-argument', `Unknown encryption context ${String(input.context)}`);
  return encodeDeterministic([input.context, required(input.protectedBytes, 'protectedBytes'), bytesOf(input.externalAad, 'externalAad')]);
}
