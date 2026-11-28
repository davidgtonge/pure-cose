import type { LabelMap, Value } from 'pure-cbor';
import { fail } from './error.js';
import { HeaderLabel } from './labels.js';
import { decodeStrict, encodeDeterministic } from './cbor.js';

// Header buckets (RFC 9052 §3): decoding the protected bucket, checking both
// buckets together, and encoding the protected bucket when creating.

/** A header label: an integer or a text string. */
export type Label = number | string;

/** One header bucket: pure-cbor's `LabelMap`. Decoded buckets are `Map`s;
 * labels are always integers (safe integers) or text. */
export type HeaderMap = LabelMap;

export interface HeaderOptions {
  /** Labels your application understands, so a message may list them in
   * `crit`. The core labels 1–6 are always understood. */
  readonly criticalHeaders?: readonly Label[];
  /** Accept `alg` in the unprotected bucket (RFC 9052 allows it when the
   * application authenticates it another way, e.g. in external AAD).
   * Default false: `alg` must be protected. */
  readonly allowUnprotectedAlgorithm?: boolean;
}

/** Both buckets of one layer, as received. */
export interface Headers {
  /** The protected bucket exactly as transmitted (inside its bstr). */
  readonly protectedBytes: Uint8Array;
  readonly protectedHeaders: HeaderMap;
  readonly unprotectedHeaders: HeaderMap;
}

const EMPTY_BYTES = new Uint8Array(0);
const CORE_LABELS: ReadonlySet<Label> = new Set<Label>([
  HeaderLabel.alg, HeaderLabel.crit, HeaderLabel.contentType, HeaderLabel.kid, HeaderLabel.iv, HeaderLabel.partialIv,
]);

export function isLabel(value: unknown): value is Label {
  return typeof value === 'string' || (typeof value === 'number' && Number.isSafeInteger(value) && !Object.is(value, -0));
}

function checkLabels(bucket: ReadonlyMap<unknown, unknown>, bucketName: string): HeaderMap {
  for (const label of bucket.keys()) {
    if (!isLabel(label)) fail('invalid-header', `${bucketName} header label must be an integer or text string`);
  }
  return bucket as HeaderMap;
}

/** The protected bucket: a zero-length bstr is the empty map, otherwise the
 * bstr must hold exactly one CBOR map. */
export function decodeProtected(protectedBytes: Uint8Array): HeaderMap {
  if (protectedBytes.length === 0) return new Map();
  const decoded = decodeStrict(protectedBytes, 'Protected header', 'invalid-header');
  if (!(decoded instanceof Map)) fail('invalid-header', 'Protected header must be a bstr-wrapped map');
  return checkLabels(decoded, 'Protected');
}

export function checkUnprotected(value: Value): HeaderMap {
  if (!(value instanceof Map)) fail('invalid-header', 'Unprotected header must be a map');
  return checkLabels(value, 'Unprotected');
}

/** The protected bytes that Sig_structure, MAC_structure and Enc_structure
 * cover. RFC 9052 §3 makes recipients accept h'a0' as well as h'' for an
 * empty bucket, and §4.4 says an empty bucket is authenticated as h''. */
export function authenticatedProtected(headers: Headers): Uint8Array {
  return headers.protectedHeaders.size === 0 ? EMPTY_BYTES : headers.protectedBytes;
}

function headerValue(protectedHeaders: HeaderMap, unprotectedHeaders: HeaderMap, label: Label): Value {
  return protectedHeaders.has(label) ? protectedHeaders.get(label) : unprotectedHeaders.get(label);
}

function checkType(protectedHeaders: HeaderMap, unprotectedHeaders: HeaderMap, label: Label, name: string,
  isValid: (value: Value) => boolean, expected: string): void {
  if (!protectedHeaders.has(label) && !unprotectedHeaders.has(label)) return;
  if (!isValid(headerValue(protectedHeaders, unprotectedHeaders, label))) fail('invalid-header', `Header ${name} must be ${expected}`);
}

const isByteString = (value: Value): boolean => value instanceof Uint8Array;

/** Rules that hold for every layer (RFC 9052 §3, §3.1). `understands` says
 * whether a `crit` label may be processed; when creating a message every
 * label is the sender's own, so it accepts all. */
export function checkHeaders(protectedHeaders: HeaderMap, unprotectedHeaders: HeaderMap, understands: (label: Label) => boolean): void {
  for (const label of protectedHeaders.keys()) {
    if (unprotectedHeaders.has(label)) fail('duplicate-header', `Header label ${String(label)} is in both buckets`);
  }
  checkType(protectedHeaders, unprotectedHeaders, HeaderLabel.alg, 'alg', isLabel, 'an integer or text string');
  checkType(protectedHeaders, unprotectedHeaders, HeaderLabel.contentType, 'content type',
    value => typeof value === 'string' || (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0),
    'an unsigned integer or text string');
  checkType(protectedHeaders, unprotectedHeaders, HeaderLabel.kid, 'kid', isByteString, 'a byte string');
  checkType(protectedHeaders, unprotectedHeaders, HeaderLabel.iv, 'IV', isByteString, 'a byte string');
  checkType(protectedHeaders, unprotectedHeaders, HeaderLabel.partialIv, 'Partial IV', isByteString, 'a byte string');
  const hasIv = protectedHeaders.has(HeaderLabel.iv) || unprotectedHeaders.has(HeaderLabel.iv);
  const hasPartialIv = protectedHeaders.has(HeaderLabel.partialIv) || unprotectedHeaders.has(HeaderLabel.partialIv);
  if (hasIv && hasPartialIv) fail('invalid-header', 'IV and Partial IV must not both be present');

  if (unprotectedHeaders.has(HeaderLabel.crit)) fail('invalid-header', 'crit must be in the protected bucket');
  if (!protectedHeaders.has(HeaderLabel.crit)) return;
  const critical = protectedHeaders.get(HeaderLabel.crit);
  if (!Array.isArray(critical) || critical.length === 0) fail('invalid-header', 'crit must be a non-empty array of labels');
  for (const label of critical as readonly Value[]) {
    if (!isLabel(label)) fail('invalid-header', 'crit must be a non-empty array of labels');
    if (!protectedHeaders.has(label)) fail('invalid-header', `crit lists ${String(label)}, which is not a protected header`);
    if (!understands(label)) fail('unknown-critical-header', `Critical header ${String(label)} is not understood`);
  }
}

/** Decide whether a `crit` label is understood, given the caller's options. */
export function understoodBy(options: HeaderOptions | undefined): (label: Label) => boolean {
  const extra = options?.criticalHeaders;
  if (extra === undefined || extra.length === 0) return label => CORE_LABELS.has(label);
  const understood = new Set<Label>([...CORE_LABELS, ...extra]);
  return label => understood.has(label);
}

/** The layer's `alg` value, unchecked against any table. */
export function algorithmOf(headers: Headers, options: HeaderOptions | undefined): Label {
  if (headers.protectedHeaders.has(HeaderLabel.alg)) return headers.protectedHeaders.get(HeaderLabel.alg) as Label;
  if (!headers.unprotectedHeaders.has(HeaderLabel.alg)) fail('missing-algorithm', 'The message has no alg header');
  if (options?.allowUnprotectedAlgorithm !== true) {
    fail('unprotected-algorithm', 'alg is in the unprotected bucket (pass allowUnprotectedAlgorithm to accept it)');
  }
  return headers.unprotectedHeaders.get(HeaderLabel.alg) as Label;
}

/** Headers for a new message: `alg` goes first in the protected bucket, and
 * `extraUnprotected` (e.g. the IV) is added to the unprotected one. The
 * protected bucket is encoded deterministically; an empty one is h''. */
export function prepareHeaders(algorithmId: number, protectedHeaders: HeaderMap | undefined,
  unprotectedHeaders: HeaderMap | undefined, extraUnprotected: HeaderMap | undefined): Headers {
  const callerProtected = checkCallerBucket(protectedHeaders, 'protectedHeaders');
  const callerUnprotected = checkCallerBucket(unprotectedHeaders, 'unprotectedHeaders');
  const protectedBucket = new Map<Label, Value>([[HeaderLabel.alg, algorithmId]]);
  for (const [label, value] of callerProtected) protectedBucket.set(label, value);
  const unprotectedBucket = new Map<Label, Value>(callerUnprotected);
  if (extraUnprotected !== undefined) {
    for (const [label, value] of extraUnprotected) {
      if (protectedBucket.has(label) || unprotectedBucket.has(label)) {
        fail('invalid-argument', `Header ${String(label)} is set by this function; leave it out of the headers`);
      }
      unprotectedBucket.set(label, value);
    }
  }
  checkHeaders(protectedBucket, unprotectedBucket, () => true);
  return {
    protectedBytes: encodeDeterministic(protectedBucket),
    protectedHeaders: protectedBucket,
    unprotectedHeaders: unprotectedBucket,
  };
}

function checkCallerBucket(bucket: HeaderMap | undefined, name: string): HeaderMap {
  if (bucket === undefined) return new Map();
  if (!(bucket instanceof Map)) fail('invalid-argument', `${name} must be a Map`);
  for (const label of bucket.keys()) {
    if (!isLabel(label)) fail('invalid-argument', `${name}: labels must be safe integers or strings`);
  }
  if (bucket.has(HeaderLabel.alg)) fail('invalid-argument', `${name}: set alg with the algorithm option, not as a header`);
  return bucket;
}
