/**
 * Linking a new device to an account (ADR 0033).
 *
 * The new device makes a one-time X-Wing key pair. The signed-in device learns its
 * public key through the server, which is not trusted with it: either the QR code
 * carries a fingerprint of the key, or (typed code, no camera) both screens show six
 * digits that only match when both devices saw the same key. The signed-in device then
 * seals the account key and recovery code for exactly that key.
 */
import { encodeParts, fromHex, toHex, utf8 } from './bytes';
import { base32, fromBase32, UUID_BYTES, UUID_PATTERN } from './codes';
import { KEY_BYTES, open, seal } from './envelope';
import { CryptoError } from './errors';
import {
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_KEY_BYTES,
  kemDecapsulate,
  kemEncapsulate,
  kemKeypairFromSecretKey,
} from './kem';
import { RECOVERY_CODE_BYTES } from './recovery-code';
import { secureEqual } from './server';
import type { SodiumLike } from './sodium';

export const LINK_FINGERPRINT_BYTES = 32;
/** The secret behind the commitment of the typed-code route. */
export const LINK_NONCE_BYTES = 32;
export const LINK_COMMITMENT_BYTES = 32;
/** The sealed payload is padded to this size, so its length says nothing. */
export const LINK_PACKAGE_PAD_BYTES = 1024;

const QR_PREFIX = 'tukka:link/1/';

const DOMAIN_FINGERPRINT = 'tukka/v1/link-fingerprint';
const DOMAIN_COMMITMENT = 'tukka/v1/link-commitment';
const DOMAIN_DIGITS = 'tukka/v1/link-digits';
const DOMAIN_KEY = 'tukka/v1/link';
/** The link key is used once and belongs to no key generation. */
const LINK_KEY_ID = 0;

type RandomBytes = (length: number) => Uint8Array;

/** What the signed-in device hands to the new one. Never leaves the two devices unsealed. */
export interface LinkPayload {
  accountId: string;
  accountKey: Uint8Array;
  keyGeneration: number;
  email: string;
  /** For the secure storage of the new device (ADR 0032). */
  recoveryCode: Uint8Array;
}

export interface LinkQr {
  /** The channel on the server, as a UUID. */
  channelId: string;
  /** Fingerprint of the new device's public key. */
  fingerprint: Uint8Array;
}

export interface LinkEncapsulation {
  /** Goes to the new device through the server. */
  kemCiphertext: Uint8Array;
  /** Stays in memory on the signed-in device until the payload is sealed. */
  linkKey: Uint8Array;
}

function domainHash(sodium: SodiumLike, domain: string, parts: Uint8Array[]): Uint8Array {
  return sodium.crypto_generichash(KEY_BYTES, encodeParts([utf8(domain), ...parts]), null);
}

function assertChannelId(channelId: string): void {
  if (!UUID_PATTERN.test(channelId)) {
    throw new CryptoError('invalid_input', 'Channel id must be a lowercase UUID.');
  }
}

function assertBytes(bytes: Uint8Array, length: number, name: string): void {
  if (bytes.length !== length) {
    throw new CryptoError('invalid_input', `${name} must be ${length} bytes.`);
  }
}

/** The fingerprint the QR code carries: BLAKE2b-256 of the public key. */
export function linkFingerprint(sodium: SodiumLike, publicKey: Uint8Array): Uint8Array {
  assertBytes(publicKey, KEM_PUBLIC_KEY_BYTES, 'KEM public key');
  return domainHash(sodium, DOMAIN_FINGERPRINT, [publicKey]);
}

/** The text of the QR code the new device shows. */
export function formatLinkQr(sodium: SodiumLike, channelId: string, publicKey: Uint8Array): string {
  assertChannelId(channelId);
  const id = fromHex(channelId.replaceAll('-', ''));
  return `${QR_PREFIX}${base32(id)}/${base32(linkFingerprint(sodium, publicKey))}`;
}

/** Reads a scanned QR code. Throws `malformed` for anything that is not a Tukka link code. */
export function parseLinkQr(text: string): LinkQr {
  const malformed = () => new CryptoError('malformed', 'Not a Tukka link code.');
  if (!text.startsWith(QR_PREFIX)) throw malformed();
  const parts = text.slice(QR_PREFIX.length).split('/');
  if (parts.length !== 2) throw malformed();
  const id = fromBase32(parts[0] as string, UUID_BYTES);
  const fingerprint = fromBase32(parts[1] as string, LINK_FINGERPRINT_BYTES);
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
export function matchesLinkFingerprint(
  sodium: SodiumLike,
  fingerprint: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  return (
    publicKey.length === KEM_PUBLIC_KEY_BYTES &&
    secureEqual(fingerprint, linkFingerprint(sodium, publicKey))
  );
}

/**
 * Typed-code route: the new device commits to a secret nonce when it opens the
 * channel and reveals it only after it has received the KEM ciphertext. A server in
 * the middle must therefore choose what it shows each side before it knows the
 * digits, and cannot search for a ciphertext that makes them match.
 */
export function linkCommitment(sodium: SodiumLike, nonce: Uint8Array): Uint8Array {
  assertBytes(nonce, LINK_NONCE_BYTES, 'Link nonce');
  return domainHash(sodium, DOMAIN_COMMITMENT, [nonce]);
}

/** True when a revealed nonce is the one committed to. */
export function matchesLinkCommitment(
  sodium: SodiumLike,
  commitment: Uint8Array,
  nonce: Uint8Array,
): boolean {
  return (
    nonce.length === LINK_NONCE_BYTES && secureEqual(commitment, linkCommitment(sodium, nonce))
  );
}

/**
 * The six digits both screens show in the typed-code route. They cover the public
 * key, the KEM ciphertext and the revealed nonce, so they match only when both
 * devices saw the same three values.
 */
export function linkCheckDigits(
  sodium: SodiumLike,
  publicKey: Uint8Array,
  kemCiphertext: Uint8Array,
  nonce: Uint8Array,
): string {
  assertBytes(publicKey, KEM_PUBLIC_KEY_BYTES, 'KEM public key');
  assertBytes(kemCiphertext, KEM_CIPHERTEXT_BYTES, 'KEM ciphertext');
  assertBytes(nonce, LINK_NONCE_BYTES, 'Link nonce');
  const hash = domainHash(sodium, DOMAIN_DIGITS, [publicKey, kemCiphertext, nonce]);
  // 48 bits reduced to six digits: the bias is below one in a hundred million.
  let value = 0;
  for (const byte of hash.subarray(0, 6)) value = value * 256 + byte;
  return String(value % 1_000_000).padStart(6, '0');
}

function deriveLinkKey(
  sodium: SodiumLike,
  sharedSecret: Uint8Array,
  channelId: string,
  publicKey: Uint8Array,
  kemCiphertext: Uint8Array,
): Uint8Array {
  return domainHash(sodium, DOMAIN_KEY, [sharedSecret, utf8(channelId), publicKey, kemCiphertext]);
}

const linkContext = (channelId: string) => utf8(`${channelId}/link`);

/** Signed-in device: a KEM ciphertext for the new device, and the key to seal the payload with. */
export function linkEncapsulate(
  sodium: SodiumLike,
  randomBytes: RandomBytes,
  channelId: string,
  publicKey: Uint8Array,
): LinkEncapsulation {
  assertChannelId(channelId);
  const sealed = kemEncapsulate(randomBytes, publicKey);
  return {
    kemCiphertext: sealed.ciphertext,
    linkKey: deriveLinkKey(sodium, sealed.sharedSecret, channelId, publicKey, sealed.ciphertext),
  };
}

/** New device: the same key, from the KEM ciphertext and its own secret key. */
export function linkDecapsulate(
  sodium: SodiumLike,
  channelId: string,
  kemCiphertext: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  assertChannelId(channelId);
  const { publicKey } = kemKeypairFromSecretKey(secretKey);
  const sharedSecret = kemDecapsulate(kemCiphertext, secretKey);
  return deriveLinkKey(sodium, sharedSecret, channelId, publicKey, kemCiphertext);
}

/** Signed-in device: the payload as an envelope bound to this channel, padded to 1 KiB. */
export function sealLinkPayload(
  sodium: SodiumLike,
  randomBytes: RandomBytes,
  linkKey: Uint8Array,
  channelId: string,
  payload: LinkPayload,
): Uint8Array {
  assertChannelId(channelId);
  assertBytes(payload.accountKey, KEY_BYTES, 'Account key');
  assertBytes(payload.recoveryCode, RECOVERY_CODE_BYTES, 'Recovery code');
  if (!UUID_PATTERN.test(payload.accountId)) {
    throw new CryptoError('invalid_input', 'Account id must be a lowercase UUID.');
  }
  if (!Number.isInteger(payload.keyGeneration) || payload.keyGeneration < 1) {
    throw new CryptoError('invalid_input', 'Key generation must be a positive whole number.');
  }
  if (payload.email.length === 0 || payload.email.length > 254) {
    throw new CryptoError('invalid_input', 'Email must be 1 to 254 characters.');
  }
  const plaintext = utf8(
    JSON.stringify({
      v: 1,
      accountId: payload.accountId,
      accountKey: toHex(payload.accountKey),
      keyGeneration: payload.keyGeneration,
      email: payload.email,
      recoveryCode: toHex(payload.recoveryCode),
    }),
  );
  return seal(sodium, randomBytes, {
    key: linkKey,
    keyId: LINK_KEY_ID,
    plaintext,
    context: linkContext(channelId),
    padBlockSize: LINK_PACKAGE_PAD_BYTES,
  });
}

/**
 * New device: opens the payload. Throws `decryption_failed` when the envelope, the
 * channel or the key exchange was tampered with, and `malformed` when what is inside
 * is not a link payload this version understands.
 */
export function openLinkPayload(
  sodium: SodiumLike,
  linkKey: Uint8Array,
  channelId: string,
  envelope: Uint8Array,
): LinkPayload {
  assertChannelId(channelId);
  const plaintext = open(sodium, {
    key: linkKey,
    envelope,
    context: linkContext(channelId),
    padded: true,
  });
  const malformed = () => new CryptoError('malformed', 'Link payload is not understood.');
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
  } catch {
    throw malformed();
  }
  if (typeof parsed !== 'object' || parsed === null) throw malformed();
  const fields = parsed as Record<string, unknown>;
  const hexOf = (value: unknown, bytes: number) =>
    typeof value === 'string' && new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)
      ? fromHex(value)
      : null;
  const accountKey = hexOf(fields.accountKey, KEY_BYTES);
  const recoveryCode = hexOf(fields.recoveryCode, RECOVERY_CODE_BYTES);
  if (
    fields.v !== 1 ||
    typeof fields.accountId !== 'string' ||
    !UUID_PATTERN.test(fields.accountId) ||
    typeof fields.keyGeneration !== 'number' ||
    !Number.isInteger(fields.keyGeneration) ||
    fields.keyGeneration < 1 ||
    typeof fields.email !== 'string' ||
    fields.email.length === 0 ||
    accountKey === null ||
    recoveryCode === null
  ) {
    throw malformed();
  }
  return {
    accountId: fields.accountId,
    accountKey,
    keyGeneration: fields.keyGeneration,
    email: fields.email,
    recoveryCode,
  };
}
