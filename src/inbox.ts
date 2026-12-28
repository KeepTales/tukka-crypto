/**
 * The inbox (ADR 0070): a browser extension can add a page to an account without
 * holding any key that reads the library.
 *
 * Every account has an X-Wing key pair whose secret half is derived from the account
 * key (`deriveInboxSecretKey`). A linked browser holds only the public half and a
 * secret of its own. It seals each page as
 *
 *   KEM ciphertext (1120) | envelope
 *
 * The envelope key is a hash over the X-Wing shared secret, the browser secret, the
 * account, the device, the message id, the public key and the KEM ciphertext. Only a
 * device with the account key can redo the key exchange, and only a sender with the
 * browser secret can make a message such a device accepts: the server holds the public
 * key but never the browser secret, so it cannot put anything in the inbox itself.
 *
 * What is inside the envelope is the caller's business (the page, as `packages/domain`
 * defines it). This module only seals and opens bytes.
 */
import { assertLength, concat, utf8 } from './bytes';
import { assertUuid, domainHash } from './codes';
import { open, readKeyId, seal } from './envelope';
import { CryptoError } from './errors';
import {
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_KEY_BYTES,
  KEM_SECRET_KEY_BYTES,
  kemDecapsulate,
  kemEncapsulate,
  kemKeypairFromSecretKey,
} from './kem';
import type { BoxSodium } from './sodium';

/** The secret of one linked browser. Made by the phone that links it. */
export const BROWSER_SECRET_BYTES = 32;
/** A message is padded to a multiple of this, as article blocks are (ADR 0018). */
export const INBOX_PAD_BYTES = 16 * 1024;

// The label of the hash that gives the envelope key. A public constant, not a secret.
const DOMAIN = 'tukka/v1/inbox';

type RandomBytes = (length: number) => Uint8Array;

export interface SealInboxInput {
  /** The public key of the inbox, from the package the browser got when it was linked. */
  publicKey: Uint8Array;
  /** The key generation that public key belongs to. Readable in the message. */
  keyGeneration: number;
  browserSecret: Uint8Array;
  accountId: string;
  /** The device id of the browser that sends. */
  deviceId: string;
  /** A new UUID for every message; the server stores the message under it. */
  messageId: string;
  /** What to seal. Its layout is defined by the caller. */
  content: Uint8Array;
}

export interface OpenInboxInput {
  /** From `deriveInboxSecretKey`, for the generation `readInboxKeyGeneration` names. */
  secretKey: Uint8Array;
  /** The secret of the browser the server says sent the message. */
  browserSecret: Uint8Array;
  accountId: string;
  deviceId: string;
  messageId: string;
  message: Uint8Array;
}

function assertGeneration(value: number): void {
  if (!Number.isInteger(value) || value < 1) {
    throw new CryptoError('invalid_input', 'Key generation must be a positive whole number.');
  }
}

export function inboxContext(accountId: string, messageId: string): Uint8Array {
  assertUuid(accountId, 'Account id');
  assertUuid(messageId, 'Message id');
  return utf8(`${accountId}/inbox/${messageId}`);
}

function inboxKey(
  sodium: BoxSodium,
  sharedSecret: Uint8Array,
  browserSecret: Uint8Array,
  accountId: string,
  deviceId: string,
  messageId: string,
  publicKey: Uint8Array,
  kemCiphertext: Uint8Array,
): Uint8Array {
  return domainHash(sodium, DOMAIN, [
    sharedSecret,
    browserSecret,
    utf8(accountId),
    utf8(deviceId),
    utf8(messageId),
    publicKey,
    kemCiphertext,
  ]);
}

/** Browser: seals content for the inbox of an account. */
export function sealInboxMessage(
  sodium: BoxSodium,
  randomBytes: RandomBytes,
  input: SealInboxInput,
): Uint8Array {
  assertLength(input.publicKey, KEM_PUBLIC_KEY_BYTES, 'Inbox public key');
  assertLength(input.browserSecret, BROWSER_SECRET_BYTES, 'Browser secret');
  assertGeneration(input.keyGeneration);
  assertUuid(input.deviceId, 'Device id');
  const context = inboxContext(input.accountId, input.messageId);
  const encapsulation = kemEncapsulate(randomBytes, input.publicKey);
  const key = inboxKey(
    sodium,
    encapsulation.sharedSecret,
    input.browserSecret,
    input.accountId,
    input.deviceId,
    input.messageId,
    input.publicKey,
    encapsulation.ciphertext,
  );
  try {
    const envelope = seal(sodium, randomBytes, {
      key,
      keyId: input.keyGeneration,
      plaintext: input.content,
      context,
      padBlockSize: INBOX_PAD_BYTES,
    });
    return concat(encapsulation.ciphertext, envelope);
  } finally {
    key.fill(0);
    encapsulation.sharedSecret.fill(0);
  }
}

/** The key generation a message was sealed for, from its readable header. */
export function readInboxKeyGeneration(message: Uint8Array): number {
  if (message.length <= KEM_CIPHERTEXT_BYTES) {
    throw new CryptoError('malformed', 'Inbox message is too short.');
  }
  return readKeyId(message.subarray(KEM_CIPHERTEXT_BYTES));
}

/**
 * Device with the account key: opens a message. Throws `decryption_failed` when it was
 * made without this browser secret, for another account, device, message id or key, or
 * altered on the way.
 */
export function openInboxMessage(sodium: BoxSodium, input: OpenInboxInput): Uint8Array {
  assertLength(input.secretKey, KEM_SECRET_KEY_BYTES, 'Inbox secret key');
  assertLength(input.browserSecret, BROWSER_SECRET_BYTES, 'Browser secret');
  assertUuid(input.deviceId, 'Device id');
  const context = inboxContext(input.accountId, input.messageId);
  readInboxKeyGeneration(input.message);
  const kemCiphertext = input.message.subarray(0, KEM_CIPHERTEXT_BYTES);
  const envelope = input.message.subarray(KEM_CIPHERTEXT_BYTES);
  const sharedSecret = kemDecapsulate(kemCiphertext, input.secretKey);
  const { publicKey } = kemKeypairFromSecretKey(input.secretKey);
  const key = inboxKey(
    sodium,
    sharedSecret,
    input.browserSecret,
    input.accountId,
    input.deviceId,
    input.messageId,
    publicKey,
    kemCiphertext,
  );
  try {
    return open(sodium, { key, envelope, context, padded: true });
  } finally {
    key.fill(0);
    sharedSecret.fill(0);
  }
}
