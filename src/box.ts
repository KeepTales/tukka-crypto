/**
 * Linking a browser extension to an account (ADR 0070).
 *
 * The steps are those of linking a device (ADR 0033, `link.ts`): the browser makes a
 * one-time X-Wing key pair, the phone learns the public key through the untrusted
 * server and checks it with the fingerprint in the QR code or, for a typed code, with
 * six digits on both screens. What differs is what the phone then sends: never the
 * account key, only what a browser needs to add pages to the inbox.
 *
 * Nothing here is interchangeable with `link.ts`. The QR code has its own kind
 * (`tukka:box/1/…`), and the fingerprint, the commitment, the digits, the key and the
 * envelope context each have their own domain. A code or a package of one kind never
 * passes as the other, so a phone cannot be led to send an account key to a browser.
 */
import { fromHex, secureEqual, toHex, utf8 } from './bytes';
import {
  assertUuid,
  base32,
  domainHash,
  fromBase32,
  parseJsonObject,
  UUID_BYTES,
  UUID_PATTERN,
} from './codes';
import { open, seal } from './envelope';
import { CryptoError } from './errors';
import { BROWSER_SECRET_BYTES } from './inbox';
import {
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_KEY_BYTES,
  kemDecapsulate,
  kemEncapsulate,
  kemKeypairFromSecretKey,
} from './kem';
import type { BoxSodium, HashSodium } from './sodium';

export const BOX_FINGERPRINT_BYTES = 32;
/** The secret behind the commitment of the typed-code route. */
export const BOX_NONCE_BYTES = 32;
export const BOX_COMMITMENT_BYTES = 32;
/** The sealed package is padded to this size: it holds a public key of 1216 bytes as hex. */
export const BOX_PACKAGE_PAD_BYTES = 4096;

const QR_PREFIX = 'tukka:box/1/';

const DOMAIN_FINGERPRINT = 'tukka/v1/box-fingerprint';
const DOMAIN_COMMITMENT = 'tukka/v1/box-commitment';
const DOMAIN_DIGITS = 'tukka/v1/box-digits';
const DOMAIN_KEY = 'tukka/v1/box';
/** The key is used once and belongs to no key generation. */
const BOX_KEY_ID = 0;
/** Every field a package may have. A browser refuses a package with anything else in it. */
const PACKAGE_FIELDS = [
  'v',
  'kind',
  'accountId',
  'keyGeneration',
  'inboxPublicKey',
  'browserSecret',
];

type RandomBytes = (length: number) => Uint8Array;

/**
 * What a phone hands to a browser it links. There is no account key, recovery code or
 * email address in it, and no way to add one: `sealBoxPayload` writes these four
 * fields and nothing else.
 */
export interface BoxPayload {
  accountId: string;
  keyGeneration: number;
  /** The public key of the inbox of that generation. */
  inboxPublicKey: Uint8Array;
  /** Made by the phone for this browser; also kept, encrypted, in the account. */
  browserSecret: Uint8Array;
}

export interface BoxQr {
  /** The channel on the server, as a UUID. */
  channelId: string;
  /** Fingerprint of the browser's public key. */
  fingerprint: Uint8Array;
}

export interface BoxEncapsulation {
  /** Goes to the browser through the server. */
  kemCiphertext: Uint8Array;
  /** Stays in memory on the phone until the package is sealed. */
  boxKey: Uint8Array;
}

function assertBytes(bytes: Uint8Array, length: number, name: string): void {
  if (bytes.length !== length) {
    throw new CryptoError('invalid_input', `${name} must be ${length} bytes.`);
  }
}

/** The fingerprint the QR code carries: BLAKE2b-256 of the browser's public key. */
export function boxFingerprint(sodium: HashSodium, publicKey: Uint8Array): Uint8Array {
  assertBytes(publicKey, KEM_PUBLIC_KEY_BYTES, 'KEM public key');
  return domainHash(sodium, DOMAIN_FINGERPRINT, [publicKey]);
}

/** The text of the QR code a browser shows. */
export function formatBoxQr(sodium: HashSodium, channelId: string, publicKey: Uint8Array): string {
  assertUuid(channelId, 'Channel id');
  const id = fromHex(channelId.replaceAll('-', ''));
  return `${QR_PREFIX}${base32(id)}/${base32(boxFingerprint(sodium, publicKey))}`;
}

/** Reads a scanned QR code. Throws `malformed` for anything that is not a browser code. */
export function parseBoxQr(text: string): BoxQr {
  const malformed = () => new CryptoError('malformed', 'Not a Tukka browser code.');
  if (!text.startsWith(QR_PREFIX)) throw malformed();
  const parts = text.slice(QR_PREFIX.length).split('/');
  if (parts.length !== 2) throw malformed();
  const id = fromBase32(parts[0] as string, UUID_BYTES);
  const fingerprint = fromBase32(parts[1] as string, BOX_FINGERPRINT_BYTES);
  if (id === null || fingerprint === null) throw malformed();
  const hex = toHex(id);
  const channelId = [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join('-');
  return { channelId, fingerprint };
}

/** True when the key the server handed over is the one the QR code promised. */
export function matchesBoxFingerprint(
  sodium: HashSodium,
  fingerprint: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  return (
    publicKey.length === KEM_PUBLIC_KEY_BYTES &&
    secureEqual(fingerprint, boxFingerprint(sodium, publicKey))
  );
}

/**
 * Typed-code route: the browser commits to a secret nonce when it opens the channel
 * and reveals it only after it has the KEM ciphertext, as in `link.ts`.
 */
export function boxCommitment(sodium: HashSodium, nonce: Uint8Array): Uint8Array {
  assertBytes(nonce, BOX_NONCE_BYTES, 'Box nonce');
  return domainHash(sodium, DOMAIN_COMMITMENT, [nonce]);
}

/** True when a revealed nonce is the one committed to. */
export function matchesBoxCommitment(
  sodium: HashSodium,
  commitment: Uint8Array,
  nonce: Uint8Array,
): boolean {
  return nonce.length === BOX_NONCE_BYTES && secureEqual(commitment, boxCommitment(sodium, nonce));
}

/**
 * The six digits both screens show in the typed-code route. They cover the public
 * key, the KEM ciphertext and the revealed nonce, so they match only when the browser
 * and the phone saw the same three values.
 */
export function boxCheckDigits(
  sodium: HashSodium,
  publicKey: Uint8Array,
  kemCiphertext: Uint8Array,
  nonce: Uint8Array,
): string {
  assertBytes(publicKey, KEM_PUBLIC_KEY_BYTES, 'KEM public key');
  assertBytes(kemCiphertext, KEM_CIPHERTEXT_BYTES, 'KEM ciphertext');
  assertBytes(nonce, BOX_NONCE_BYTES, 'Box nonce');
  const hash = domainHash(sodium, DOMAIN_DIGITS, [publicKey, kemCiphertext, nonce]);
  // 48 bits reduced to six digits: the bias is below one in a hundred million.
  let value = 0;
  for (const byte of hash.subarray(0, 6)) value = value * 256 + byte;
  return String(value % 1_000_000).padStart(6, '0');
}

function deriveBoxKey(
  sodium: HashSodium,
  sharedSecret: Uint8Array,
  channelId: string,
  publicKey: Uint8Array,
  kemCiphertext: Uint8Array,
): Uint8Array {
  return domainHash(sodium, DOMAIN_KEY, [sharedSecret, utf8(channelId), publicKey, kemCiphertext]);
}

const boxContext = (channelId: string) => utf8(`${channelId}/box`);

/** Phone: a KEM ciphertext for the browser, and the key to seal the package with. */
export function boxEncapsulate(
  sodium: HashSodium,
  randomBytes: RandomBytes,
  channelId: string,
  publicKey: Uint8Array,
): BoxEncapsulation {
  assertUuid(channelId, 'Channel id');
  const sealed = kemEncapsulate(randomBytes, publicKey);
  return {
    kemCiphertext: sealed.ciphertext,
    boxKey: deriveBoxKey(sodium, sealed.sharedSecret, channelId, publicKey, sealed.ciphertext),
  };
}

/** Browser: the same key, from the KEM ciphertext and its own secret key. */
export function boxDecapsulate(
  sodium: HashSodium,
  channelId: string,
  kemCiphertext: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  assertUuid(channelId, 'Channel id');
  const { publicKey } = kemKeypairFromSecretKey(secretKey);
  const sharedSecret = kemDecapsulate(kemCiphertext, secretKey);
  return deriveBoxKey(sodium, sharedSecret, channelId, publicKey, kemCiphertext);
}

/** Phone: the package as an envelope bound to this channel, padded to 4 KiB. */
export function sealBoxPayload(
  sodium: BoxSodium,
  randomBytes: RandomBytes,
  boxKey: Uint8Array,
  channelId: string,
  payload: BoxPayload,
): Uint8Array {
  assertUuid(channelId, 'Channel id');
  assertUuid(payload.accountId, 'Account id');
  assertBytes(payload.inboxPublicKey, KEM_PUBLIC_KEY_BYTES, 'Inbox public key');
  assertBytes(payload.browserSecret, BROWSER_SECRET_BYTES, 'Browser secret');
  if (!Number.isInteger(payload.keyGeneration) || payload.keyGeneration < 1) {
    throw new CryptoError('invalid_input', 'Key generation must be a positive whole number.');
  }
  // Written field by field: nothing else the caller passes can end up in the package.
  const plaintext = utf8(
    JSON.stringify({
      v: 1,
      kind: 'box',
      accountId: payload.accountId,
      keyGeneration: payload.keyGeneration,
      inboxPublicKey: toHex(payload.inboxPublicKey),
      browserSecret: toHex(payload.browserSecret),
    }),
  );
  return seal(sodium, randomBytes, {
    key: boxKey,
    keyId: BOX_KEY_ID,
    plaintext,
    context: boxContext(channelId),
    padBlockSize: BOX_PACKAGE_PAD_BYTES,
  });
}

/**
 * Browser: opens the package. Throws `decryption_failed` when the envelope, the
 * channel or the key exchange was tampered with, or when it is a package for a device
 * (`link.ts`). Throws `malformed` when what is inside is not a browser package of this
 * version, or holds any field a browser package does not have.
 */
export function openBoxPayload(
  sodium: BoxSodium,
  boxKey: Uint8Array,
  channelId: string,
  envelope: Uint8Array,
): BoxPayload {
  assertUuid(channelId, 'Channel id');
  const plaintext = open(sodium, {
    key: boxKey,
    envelope,
    context: boxContext(channelId),
    padded: true,
  });
  const fields = parseJsonObject(plaintext, 'Browser package');
  const hexOf = (value: unknown, bytes: number) =>
    typeof value === 'string' && new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)
      ? fromHex(value)
      : null;
  const inboxPublicKey = hexOf(fields.inboxPublicKey, KEM_PUBLIC_KEY_BYTES);
  const browserSecret = hexOf(fields.browserSecret, BROWSER_SECRET_BYTES);
  if (
    Object.keys(fields).some((name) => !PACKAGE_FIELDS.includes(name)) ||
    fields.v !== 1 ||
    fields.kind !== 'box' ||
    typeof fields.accountId !== 'string' ||
    !UUID_PATTERN.test(fields.accountId) ||
    typeof fields.keyGeneration !== 'number' ||
    !Number.isInteger(fields.keyGeneration) ||
    fields.keyGeneration < 1 ||
    inboxPublicKey === null ||
    browserSecret === null
  ) {
    throw new CryptoError('malformed', 'Browser package is not understood.');
  }
  return {
    accountId: fields.accountId,
    keyGeneration: fields.keyGeneration,
    inboxPublicKey,
    browserSecret,
  };
}
