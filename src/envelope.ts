import { assertLength, concat, readUint32be, toHex, uint32be } from './bytes';
import { CryptoError } from './errors';
import { pad, unpad } from './padding';
import type { AeadSodium } from './sodium';

/**
 * Envelope layout (ADR 0007):
 *
 *   version (1) | algorithm (1) | key id (4, big-endian) | nonce (24) | ciphertext + tag
 *
 * The 6-byte header and the caller's context are authenticated, so a block that is
 * moved to another record or account, or whose header is altered, fails to open.
 * They are passed to the cipher as the lowercase hex of `header | context`.
 */
export const ENVELOPE_VERSION = 1;
/**
 * Format version 2 (ADR 0038): the same layout, algorithm, padding and authenticated
 * data as version 1; only the version byte differs. It exists so the conversion of a
 * whole account to a new format is practised before it is ever needed (ADR 0013).
 */
export const ENVELOPE_VERSION_2 = 2;
/** Every version this package reads. Anything else is refused, never guessed. */
export const ENVELOPE_VERSIONS: readonly EnvelopeVersion[] = [ENVELOPE_VERSION, ENVELOPE_VERSION_2];
export type EnvelopeVersion = 1 | 2;
export const ALGORITHM_XCHACHA20_POLY1305 = 1;
export const KEY_BYTES = 32;

const HEADER_BYTES = 6;
const NONCE_BYTES = 24;
const TAG_BYTES = 16;

export interface SealInput {
  key: Uint8Array;
  /** Identifies which key was used, so keys can be rotated. */
  keyId: number;
  plaintext: Uint8Array;
  /** Where this block belongs, e.g. account id, record id and record type. */
  context: Uint8Array;
  /** Pad the plaintext to a multiple of this many bytes. Omit for fixed-size data such as keys. */
  padBlockSize?: number;
  /** Format version to write. Defaults to 1; changes and blocks move to 2 (ADR 0038). */
  version?: EnvelopeVersion;
}

export interface OpenInput {
  key: Uint8Array;
  envelope: Uint8Array;
  context: Uint8Array;
  /** Must match what was used when sealing. */
  padded?: boolean;
}

export function seal(
  sodium: AeadSodium,
  randomBytes: (length: number) => Uint8Array,
  input: SealInput,
): Uint8Array {
  assertLength(input.key, KEY_BYTES, 'Key');
  const version = input.version ?? ENVELOPE_VERSION;
  if (!ENVELOPE_VERSIONS.includes(version)) {
    throw new CryptoError('unsupported_version', 'Unknown envelope version.');
  }
  const header = concat(
    Uint8Array.of(version, ALGORITHM_XCHACHA20_POLY1305),
    uint32be(input.keyId),
  );
  const nonce = randomBytes(NONCE_BYTES);
  assertLength(nonce, NONCE_BYTES, 'Nonce');
  const message =
    input.padBlockSize === undefined ? input.plaintext : pad(input.plaintext, input.padBlockSize);
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    message,
    toHex(concat(header, input.context)),
    null,
    nonce,
    input.key,
  );
  return concat(header, nonce, ciphertext);
}

export function readKeyId(envelope: Uint8Array): number {
  parseHeader(envelope);
  return readUint32be(envelope, 2);
}

/** The format version in the readable header of an envelope (ADR 0013, point 1). */
export function readEnvelopeVersion(envelope: Uint8Array): EnvelopeVersion {
  parseHeader(envelope);
  return envelope[0] as EnvelopeVersion;
}

export function open(sodium: AeadSodium, input: OpenInput): Uint8Array {
  assertLength(input.key, KEY_BYTES, 'Key');
  const header = parseHeader(input.envelope);
  const nonce = input.envelope.subarray(HEADER_BYTES, HEADER_BYTES + NONCE_BYTES);
  const ciphertext = input.envelope.subarray(HEADER_BYTES + NONCE_BYTES);
  let message: Uint8Array;
  try {
    message = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      toHex(concat(header, input.context)),
      nonce,
      input.key,
    );
  } catch {
    throw new CryptoError('decryption_failed', 'Could not decrypt: wrong key or altered data.');
  }
  return input.padded === true ? unpad(message) : message;
}

function parseHeader(envelope: Uint8Array): Uint8Array {
  if (envelope.length < HEADER_BYTES + NONCE_BYTES + TAG_BYTES) {
    throw new CryptoError('malformed', 'Envelope is too short.');
  }
  // Unknown versions and algorithms are refused, never guessed.
  if (!ENVELOPE_VERSIONS.includes(envelope[0] as EnvelopeVersion)) {
    throw new CryptoError('unsupported_version', 'Unknown envelope version.');
  }
  if (envelope[1] !== ALGORITHM_XCHACHA20_POLY1305) {
    throw new CryptoError('unsupported_algorithm', 'Unknown envelope algorithm.');
  }
  return envelope.subarray(0, HEADER_BYTES);
}
