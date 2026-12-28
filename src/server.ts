import { encodeParts, secureEqual, utf8 } from './bytes';
import { KEY_BYTES } from './envelope';
import { CryptoError } from './errors';
import type { SodiumLike } from './sodium';

export { secureEqual };

/**
 * What the server stores a hash of instead of the value itself (ADR 0016). Each
 * purpose has its own domain, so a hash of one kind never matches another kind.
 */
export type ServerSecretPurpose =
  | 'auth-key'
  | 'session-token'
  | 'registration-token'
  | 'email-code'
  | 'recovery-key'
  | 'recovery-token'
  | 'key-reset-token'
  | 'link-secret'
  | 'restart-secret'
  | 'link-code';

const TOKEN_BYTES_MIN = 16;
const TOKEN_BYTES_MAX = 64;
export const TOKEN_BYTES_DEFAULT = 32;

/**
 * BLAKE2b-256 over a per-purpose domain and the secret. A fast hash is enough for
 * 256-bit secrets; the short email code is protected by its attempt limit and
 * expiry, not by this hash.
 */
export function hashSecret(
  sodium: SodiumLike,
  purpose: ServerSecretPurpose,
  secret: Uint8Array,
): Uint8Array {
  if (secret.length === 0) {
    throw new CryptoError('invalid_input', 'Secret must not be empty.');
  }
  return sodium.crypto_generichash(
    KEY_BYTES,
    encodeParts([utf8(`tukka/v1/server/${purpose}`), secret]),
    null,
  );
}

export function assertTokenLength(length: number): void {
  if (!Number.isInteger(length) || length < TOKEN_BYTES_MIN || length > TOKEN_BYTES_MAX) {
    throw new CryptoError(
      'invalid_input',
      `Token length must be ${TOKEN_BYTES_MIN} to ${TOKEN_BYTES_MAX} bytes.`,
    );
  }
}

const DECOY_KEY_BYTES = 32;
const DECOY_SALT_BYTES = 16;

/**
 * The salt the server shows for an address without an account (ADR 0021): keyed
 * BLAKE2b-128 over the normalised address, so the same address always gets the same
 * salt and no one without the server key can tell it from a real one.
 */
export function decoySalt(sodium: SodiumLike, key: Uint8Array, email: string): Uint8Array {
  if (key.length !== DECOY_KEY_BYTES) {
    throw new CryptoError('invalid_input', `Decoy key must be ${DECOY_KEY_BYTES} bytes.`);
  }
  return sodium.crypto_generichash(
    DECOY_SALT_BYTES,
    encodeParts([utf8('tukka/v1/server/decoy-salt'), utf8(email)]),
    key,
  );
}
