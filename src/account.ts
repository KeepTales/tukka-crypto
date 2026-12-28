import { utf8 } from './bytes';
import { formatUuid, formatUuidV4 } from './codes';
import { CryptoError } from './errors';
import type { SealInput } from './envelope';
import { KDF_PARAMS_DEFAULT, type KdfParams } from './keys';
import { RECOVERY_CODE_BYTES } from './recovery-code';

export { formatUuid, formatUuidV4 };

/** Key id of the first account key. Later generations count up (ADR 0013). */
export const KEY_GENERATION_FIRST = 1;

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/**
 * The authenticated context of a wrapped account key (ADR 0014):
 * `<account-id>/wrap-a` or `<account-id>/wrap-b`. Binding the account id means
 * a server cannot hand one account's package to another account unnoticed.
 */
export function wrapContext(accountId: string, wrap: 'a' | 'b'): Uint8Array {
  if (!UUID_V4.test(accountId)) {
    throw new CryptoError('invalid_input', 'Account id must be a lowercase version 4 UUID.');
  }
  return utf8(`${accountId}/wrap-${wrap}`);
}

export interface CreateAccountKeysInput {
  /** Made on the device with generateId(), before anything is sent. */
  accountId: string;
  password: string;
  /** Defaults to KDF_PARAMS_DEFAULT. */
  kdfParams?: KdfParams;
}

/** Everything a new account needs. Only the first block ever leaves the device. */
export interface AccountKeys {
  // Sent to the server.
  accountId: string;
  salt: Uint8Array;
  kdfParams: KdfParams;
  keyGeneration: number;
  authKey: Uint8Array;
  wrappedKeyA: Uint8Array;
  wrappedKeyB: Uint8Array;
  /** Proof of the recovery code; the server keeps only its hash (ADR 0025). */
  recoveryKey: Uint8Array;
  // Never leave the device.
  accountKey: Uint8Array;
  recoveryCode: Uint8Array;
}

/** The parts of the crypto API that createAccountKeys is built from. */
export interface AccountKeyDeps {
  generateSalt(): Uint8Array;
  generateRecoveryCode(): Uint8Array;
  generateAccountKey(): Uint8Array;
  deriveMasterKey(password: string, salt: Uint8Array, params: KdfParams): Uint8Array;
  deriveAuthKey(masterKey: Uint8Array): Uint8Array;
  deriveWrapKeyA(masterKey: Uint8Array, recoveryCode: Uint8Array): Uint8Array;
  deriveWrapKeyB(recoveryCode: Uint8Array): Uint8Array;
  deriveRecoveryKey(recoveryCode: Uint8Array): Uint8Array;
  seal(input: SealInput): Uint8Array;
}

/**
 * Makes the salt, recovery code and account key, and wraps the account key twice
 * (ADR 0006). The master key and both wrapping keys are overwritten before
 * returning; that is best effort, JavaScript may keep copies.
 */
export function createAccountKeys(
  deps: AccountKeyDeps,
  input: CreateAccountKeysInput,
): AccountKeys {
  const contextA = wrapContext(input.accountId, 'a');
  const contextB = wrapContext(input.accountId, 'b');
  const kdfParams = input.kdfParams ?? KDF_PARAMS_DEFAULT;

  const salt = deps.generateSalt();
  const recoveryCode = deps.generateRecoveryCode();
  const accountKey = deps.generateAccountKey();
  const masterKey = deps.deriveMasterKey(input.password, salt, kdfParams);
  const wrapKeyA = deps.deriveWrapKeyA(masterKey, recoveryCode);
  const wrapKeyB = deps.deriveWrapKeyB(recoveryCode);
  try {
    return {
      accountId: input.accountId,
      salt,
      kdfParams: { ...kdfParams },
      keyGeneration: KEY_GENERATION_FIRST,
      authKey: deps.deriveAuthKey(masterKey),
      wrappedKeyA: deps.seal({
        key: wrapKeyA,
        keyId: KEY_GENERATION_FIRST,
        plaintext: accountKey,
        context: contextA,
      }),
      wrappedKeyB: deps.seal({
        key: wrapKeyB,
        keyId: KEY_GENERATION_FIRST,
        plaintext: accountKey,
        context: contextB,
      }),
      recoveryKey: deps.deriveRecoveryKey(recoveryCode),
      accountKey,
      recoveryCode,
    };
  } finally {
    masterKey.fill(0);
    wrapKeyA.fill(0);
    wrapKeyB.fill(0);
  }
}

export interface RewrapInput {
  accountId: string;
  /** From package B, opened with the recovery code. */
  accountKey: Uint8Array;
  recoveryCode: Uint8Array;
  newPassword: string;
  /** The key generation of the account; package A keeps it as its key id. */
  keyGeneration: number;
  /** Defaults to KDF_PARAMS_DEFAULT. */
  kdfParams?: KdfParams;
}

/** What changes on the server when the password is replaced (ADR 0006, ADR 0025). */
export interface RewrappedKeys {
  salt: Uint8Array;
  kdfParams: KdfParams;
  authKey: Uint8Array;
  wrappedKeyA: Uint8Array;
}

/**
 * A new password for an existing account: new salt, master key, auth key and
 * package A around the same account key. The recovery code, package B and the
 * key generation stay as they are (decision 12 of the design of AT-07).
 */
export function rewrapAccountKey(
  deps: Pick<
    AccountKeyDeps,
    'generateSalt' | 'deriveMasterKey' | 'deriveAuthKey' | 'deriveWrapKeyA' | 'seal'
  >,
  input: RewrapInput,
): RewrappedKeys {
  if (!Number.isInteger(input.keyGeneration) || input.keyGeneration < KEY_GENERATION_FIRST) {
    throw new CryptoError('invalid_input', 'Key generation must be a positive integer.');
  }
  const contextA = wrapContext(input.accountId, 'a');
  const kdfParams = input.kdfParams ?? KDF_PARAMS_DEFAULT;
  const salt = deps.generateSalt();
  const masterKey = deps.deriveMasterKey(input.newPassword, salt, kdfParams);
  const wrapKeyA = deps.deriveWrapKeyA(masterKey, input.recoveryCode);
  try {
    return {
      salt,
      kdfParams: { ...kdfParams },
      authKey: deps.deriveAuthKey(masterKey),
      wrappedKeyA: deps.seal({
        key: wrapKeyA,
        keyId: input.keyGeneration,
        plaintext: input.accountKey,
        context: contextA,
      }),
    };
  } finally {
    masterKey.fill(0);
    wrapKeyA.fill(0);
  }
}

export interface ReplaceRecoveryCodeInput {
  accountId: string;
  /** From secure storage on the device, or from package B opened with the old code. */
  accountKey: Uint8Array;
  /** The password the user just typed; it does not change. */
  password: string;
  /** The key generation of the account; both packages keep it as their key id. */
  keyGeneration: number;
  /** Defaults to KDF_PARAMS_DEFAULT. */
  kdfParams?: KdfParams;
  /**
   * The new code, when the user has already seen and written it down before typing
   * the password (ADR 0032). Must come from `generateRecoveryCode`. Defaults to a
   * new one.
   */
  recoveryCode?: Uint8Array;
}

/** What changes on the server when the recovery code is replaced (ADR 0032). */
export interface ReplacedRecoveryCode {
  // Sent to the server.
  salt: Uint8Array;
  kdfParams: KdfParams;
  authKey: Uint8Array;
  wrappedKeyA: Uint8Array;
  wrappedKeyB: Uint8Array;
  recoveryKey: Uint8Array;
  // Never leaves the device.
  recoveryCode: Uint8Array;
}

/**
 * A new recovery code for an existing account (ADR 0032): a new code, and with it a
 * new salt, auth key, package A, package B and recovery key around the same account
 * key and password. The old code opens nothing that is made here.
 */
export function replaceRecoveryCode(
  deps: Omit<AccountKeyDeps, 'generateAccountKey'>,
  input: ReplaceRecoveryCodeInput,
): ReplacedRecoveryCode {
  if (!Number.isInteger(input.keyGeneration) || input.keyGeneration < KEY_GENERATION_FIRST) {
    throw new CryptoError('invalid_input', 'Key generation must be a positive integer.');
  }
  const kdfParams = input.kdfParams ?? KDF_PARAMS_DEFAULT;
  const salt = deps.generateSalt();
  if (input.recoveryCode !== undefined && input.recoveryCode.length !== RECOVERY_CODE_BYTES) {
    throw new CryptoError('invalid_input', `Recovery code must be ${RECOVERY_CODE_BYTES} bytes.`);
  }
  // A copy: the caller wipes its own.
  const recoveryCode =
    input.recoveryCode === undefined
      ? deps.generateRecoveryCode()
      : Uint8Array.from(input.recoveryCode);
  const masterKey = deps.deriveMasterKey(input.password, salt, kdfParams);
  const wrapKeyA = deps.deriveWrapKeyA(masterKey, recoveryCode);
  const wrapKeyB = deps.deriveWrapKeyB(recoveryCode);
  try {
    return {
      salt,
      kdfParams: { ...kdfParams },
      authKey: deps.deriveAuthKey(masterKey),
      wrappedKeyA: deps.seal({
        key: wrapKeyA,
        keyId: input.keyGeneration,
        plaintext: input.accountKey,
        context: wrapContext(input.accountId, 'a'),
      }),
      wrappedKeyB: deps.seal({
        key: wrapKeyB,
        keyId: input.keyGeneration,
        plaintext: input.accountKey,
        context: wrapContext(input.accountId, 'b'),
      }),
      recoveryKey: deps.deriveRecoveryKey(recoveryCode),
      recoveryCode,
    };
  } finally {
    masterKey.fill(0);
    wrapKeyA.fill(0);
    wrapKeyB.fill(0);
  }
}
