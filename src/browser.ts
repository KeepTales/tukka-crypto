/**
 * The entry for a browser extension (ADR 0070): `@tukka/crypto/browser`.
 *
 * It holds exactly what a browser needs to be linked and to seal pages for the inbox,
 * on pure JavaScript (`noble.ts`) instead of libsodium. It cannot open an inbox
 * message, and no module it imports handles an account key, a recovery code or a
 * password: a test walks the imports of this file and fails if that ever changes.
 */
import {
  boxCheckDigits,
  boxCommitment,
  boxDecapsulate,
  BOX_NONCE_BYTES,
  formatBoxQr,
  openBoxPayload,
  type BoxPayload,
} from './box';
import { formatUuidV4 } from './codes';
import { sealInboxMessage, type SealInboxInput } from './inbox';
import { generateKemKeypair, kemKeypairFromSecretKey, type KemKeypair } from './kem';
import { nobleSodium } from './noble';

export { BOX_NONCE_BYTES, type BoxPayload } from './box';
export { CryptoError, type CryptoErrorCode } from './errors';
export { BROWSER_SECRET_BYTES, INBOX_PAD_BYTES, type SealInboxInput } from './inbox';
export {
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_KEY_BYTES,
  KEM_SECRET_KEY_BYTES,
  type KemKeypair,
} from './kem';

export interface BrowserCryptoOptions {
  /** Replaces the browser's random generator. For deterministic test vectors only. */
  randomBytes?: (length: number) => Uint8Array;
}

/** Everything cryptographic a browser extension does. */
export interface BrowserCrypto {
  /** A random version 4 UUID, for a message. Not a secret. */
  generateId(): string;
  /** The one-time key pair for linking. */
  generateKemKeypair(): KemKeypair;
  kemKeypairFromSecretKey(secretKey: Uint8Array): KemKeypair;
  /** The text of the QR code this browser shows: `tukka:box/1/…`. */
  formatBoxQr(channelId: string, publicKey: Uint8Array): string;
  /** Typed-code route: the secret this browser commits to and reveals later. */
  generateBoxNonce(): Uint8Array;
  boxCommitment(nonce: Uint8Array): Uint8Array;
  /** Typed-code route: the six digits both screens show. */
  boxCheckDigits(publicKey: Uint8Array, kemCiphertext: Uint8Array, nonce: Uint8Array): string;
  /** The key for the package, from the KEM ciphertext the phone sent. */
  boxDecapsulate(channelId: string, kemCiphertext: Uint8Array, secretKey: Uint8Array): Uint8Array;
  openBoxPayload(boxKey: Uint8Array, channelId: string, envelope: Uint8Array): BoxPayload;
  /** Seals content for the inbox of the account this browser is linked to. */
  sealInboxMessage(input: SealInboxInput): Uint8Array;
}

/** `getRandomValues` fills at most 65536 bytes per call. */
const RANDOM_CHUNK_BYTES = 65536;

/** Random bytes from the browser itself. Exported for its test only. */
export function systemRandomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let offset = 0; offset < length; offset += RANDOM_CHUNK_BYTES) {
    globalThis.crypto.getRandomValues(
      out.subarray(offset, Math.min(length, offset + RANDOM_CHUNK_BYTES)),
    );
  }
  return out;
}

export function createBrowserCrypto(options: BrowserCryptoOptions = {}): BrowserCrypto {
  const randomBytes = options.randomBytes ?? systemRandomBytes;
  return {
    generateId: () => formatUuidV4(randomBytes(16)),
    generateKemKeypair: () => generateKemKeypair(randomBytes),
    kemKeypairFromSecretKey,
    formatBoxQr: (channelId, publicKey) => formatBoxQr(nobleSodium, channelId, publicKey),
    generateBoxNonce: () => randomBytes(BOX_NONCE_BYTES),
    boxCommitment: (nonce) => boxCommitment(nobleSodium, nonce),
    boxCheckDigits: (publicKey, kemCiphertext, nonce) =>
      boxCheckDigits(nobleSodium, publicKey, kemCiphertext, nonce),
    boxDecapsulate: (channelId, kemCiphertext, secretKey) =>
      boxDecapsulate(nobleSodium, channelId, kemCiphertext, secretKey),
    openBoxPayload: (boxKey, channelId, envelope) =>
      openBoxPayload(nobleSodium, boxKey, channelId, envelope),
    sealInboxMessage: (input) => sealInboxMessage(nobleSodium, randomBytes, input),
  };
}
