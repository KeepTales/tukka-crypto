import { assertLength, encodeParts, utf8 } from './bytes';
import { KEY_BYTES } from './envelope';
import { CryptoError } from './errors';
import { RECOVERY_CODE_BYTES } from './recovery-code';
import { ARGON2ID13, type SodiumLike } from './sodium';

export const SALT_BYTES = 16;

/** Argon2id cost parameters. Stored per account so they can be raised later. */
export interface KdfParams {
  opsLimit: number;
  memLimitBytes: number;
}

/**
 * Provisional until measured on a slow phone (ADR 0007). A client refuses anything
 * weaker than its minimum, so a malicious server cannot downgrade the derivation.
 */
export const KDF_PARAMS_DEFAULT: KdfParams = { opsLimit: 3, memLimitBytes: 64 * 1024 * 1024 };
export const KDF_PARAMS_MINIMUM: KdfParams = { opsLimit: 2, memLimitBytes: 32 * 1024 * 1024 };

/** Hard cap so a hostile server cannot make a phone allocate gigabytes. */
export const KDF_PARAMS_MAXIMUM: KdfParams = { opsLimit: 16, memLimitBytes: 1024 * 1024 * 1024 };

// libsodium's crypto_kdf takes an 8-character context and a numeric subkey id.
const CONTEXT_MASTER = 'tkmaster';
const CONTEXT_ACCOUNT = 'tkaccnt_';
const SUBKEY_AUTH = 1;
const SUBKEY_WRAP = 2;
const SUBKEY_SYNC = 1;
const SUBKEY_CONTENT = 2;
const SUBKEY_ID = 3;
// ADR 0038: seals the keyring of a key generation.
const SUBKEY_KEYRING = 4;
// ADR 0070: the seed of the inbox key pair.
const SUBKEY_INBOX = 5;

const DOMAIN_WRAP_A = 'tukka/v1/wrap-a';
const DOMAIN_WRAP_B = 'tukka/v1/wrap-b';
const DOMAIN_RECOVERY_AUTH = 'tukka/v1/recovery-auth';

export function deriveMasterKey(
  sodium: SodiumLike,
  minimum: KdfParams,
  password: string,
  salt: Uint8Array,
  params: KdfParams,
): Uint8Array {
  // NFKC so the same password typed on different keyboards gives the same key.
  const normalized = password.normalize('NFKC');
  if (normalized.length === 0) {
    throw new CryptoError('invalid_input', 'Password must not be empty.');
  }
  assertLength(salt, SALT_BYTES, 'Salt');
  const { opsLimit, memLimitBytes } = params;
  if (
    !Number.isInteger(opsLimit) ||
    !Number.isInteger(memLimitBytes) ||
    opsLimit < minimum.opsLimit ||
    memLimitBytes < minimum.memLimitBytes ||
    opsLimit > KDF_PARAMS_MAXIMUM.opsLimit ||
    memLimitBytes > KDF_PARAMS_MAXIMUM.memLimitBytes
  ) {
    throw new CryptoError('invalid_input', 'Key derivation parameters are out of range.');
  }
  return sodium.crypto_pwhash(
    KEY_BYTES,
    utf8(normalized),
    salt,
    opsLimit,
    memLimitBytes,
    ARGON2ID13,
  );
}

/** Sent to the server to log in. Reveals nothing about the wrapping keys. */
export function deriveAuthKey(sodium: SodiumLike, masterKey: Uint8Array): Uint8Array {
  assertLength(masterKey, KEY_BYTES, 'Master key');
  return sodium.crypto_kdf_derive_from_key(KEY_BYTES, SUBKEY_AUTH, CONTEXT_MASTER, masterKey);
}

/** Wraps the account key for normal sign-in: needs the password and the recovery code. */
export function deriveWrapKeyA(
  sodium: SodiumLike,
  masterKey: Uint8Array,
  recoveryCode: Uint8Array,
): Uint8Array {
  assertLength(masterKey, KEY_BYTES, 'Master key');
  assertLength(recoveryCode, RECOVERY_CODE_BYTES, 'Recovery code');
  const fromPassword = sodium.crypto_kdf_derive_from_key(
    KEY_BYTES,
    SUBKEY_WRAP,
    CONTEXT_MASTER,
    masterKey,
  );
  return domainHash(sodium, DOMAIN_WRAP_A, [fromPassword, recoveryCode]);
}

/** Wraps the account key for recovery: needs only the recovery code. */
export function deriveWrapKeyB(sodium: SodiumLike, recoveryCode: Uint8Array): Uint8Array {
  assertLength(recoveryCode, RECOVERY_CODE_BYTES, 'Recovery code');
  return domainHash(sodium, DOMAIN_WRAP_B, [recoveryCode]);
}

/**
 * Proves knowledge of the recovery code to the server during recovery (ADR 0025).
 * The server stores only a hash of it. Same code, other domain than wrap key B, so
 * neither key can be computed from the other.
 */
export function deriveRecoveryKey(sodium: SodiumLike, recoveryCode: Uint8Array): Uint8Array {
  assertLength(recoveryCode, RECOVERY_CODE_BYTES, 'Recovery code');
  return domainHash(sodium, DOMAIN_RECOVERY_AUTH, [recoveryCode]);
}

export interface AccountSubkeys {
  /** Encrypts change-log records. */
  syncKey: Uint8Array;
  /** Encrypts article content. */
  contentKey: Uint8Array;
  /** Derives record ids from links, so the server cannot read the link from the id (ADR 0018). */
  idKey: Uint8Array;
}

export function deriveAccountSubkeys(sodium: SodiumLike, accountKey: Uint8Array): AccountSubkeys {
  assertLength(accountKey, KEY_BYTES, 'Account key');
  return {
    syncKey: sodium.crypto_kdf_derive_from_key(KEY_BYTES, SUBKEY_SYNC, CONTEXT_ACCOUNT, accountKey),
    contentKey: sodium.crypto_kdf_derive_from_key(
      KEY_BYTES,
      SUBKEY_CONTENT,
      CONTEXT_ACCOUNT,
      accountKey,
    ),
    idKey: sodium.crypto_kdf_derive_from_key(KEY_BYTES, SUBKEY_ID, CONTEXT_ACCOUNT, accountKey),
  };
}

/**
 * The key that seals the keyring of a key generation (ADR 0038): `crypto_kdf`, id 4,
 * from the account key of that generation. Kept apart from the subkeys above so code
 * that only syncs never holds it.
 */
export function deriveKeyringKey(sodium: SodiumLike, accountKey: Uint8Array): Uint8Array {
  assertLength(accountKey, KEY_BYTES, 'Account key');
  return sodium.crypto_kdf_derive_from_key(KEY_BYTES, SUBKEY_KEYRING, CONTEXT_ACCOUNT, accountKey);
}

/**
 * The secret key of the inbox (ADR 0070): `crypto_kdf`, id 5, from the account key. It
 * is the 32-byte seed of an X-Wing key pair; a browser extension seals pages to the
 * public half. Derived on each use and stored nowhere. Kept apart from the subkeys
 * above so code that only syncs never holds it.
 */
export function deriveInboxSecretKey(sodium: SodiumLike, accountKey: Uint8Array): Uint8Array {
  assertLength(accountKey, KEY_BYTES, 'Account key');
  return sodium.crypto_kdf_derive_from_key(KEY_BYTES, SUBKEY_INBOX, CONTEXT_ACCOUNT, accountKey);
}

/** BLAKE2b over a domain label and length-prefixed parts, so domains never collide. */
function domainHash(sodium: SodiumLike, domain: string, parts: Uint8Array[]): Uint8Array {
  return sodium.crypto_generichash(KEY_BYTES, encodeParts([utf8(domain), ...parts]), null);
}
