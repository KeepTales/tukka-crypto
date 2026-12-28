/**
 * Key rotation and in-place conversion (ADR 0038).
 *
 * - The keyring of a generation keeps the id key of generation 1, so the same link
 *   keeps the same record id (ADR 0018), and while a conversion runs, the previous
 *   account key. It is sealed under a key derived from the account key of its own
 *   generation, so nothing from an older generation opens it.
 * - A handover package gives one signed-in device the new account key and recovery
 *   code: X-Wing to that device's public key, never wrapped under the old key, which
 *   a revoked device still holds.
 * - A rotation makes a new account key and recovery code, and with them new packages
 *   A and B, the keyring and a handover package per remaining device.
 * - Resealing opens an envelope with the old key and seals the same plaintext under
 *   the new one, for the same id: the conversion never changes content.
 */
import { assertLength, concat, encodeParts, fromHex, toHex, utf8 } from './bytes';
import { CryptoError } from './errors';
import {
  ENVELOPE_VERSIONS,
  KEY_BYTES,
  open,
  readEnvelopeVersion,
  readKeyId,
  seal,
  type EnvelopeVersion,
  type SealInput,
} from './envelope';
import {
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_KEY_BYTES,
  KEM_SECRET_KEY_BYTES,
  kemDecapsulate,
  kemEncapsulate,
  kemKeypairFromSecretKey,
} from './kem';
import type { KdfParams } from './keys';
import { RECOVERY_CODE_BYTES } from './recovery-code';
import type { ReplacedRecoveryCode, ReplaceRecoveryCodeInput } from './account';
import type { SodiumLike } from './sodium';

export const KEYRING_PAD_BYTES = 1024;
export const HANDOVER_PAD_BYTES = 1024;

const DOMAIN_HANDOVER = 'tukka/v1/handover';
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

type RandomBytes = (length: number) => Uint8Array;

/** What a keyring holds once opened. */
export interface Keyring {
  /** The generation this keyring belongs to, from the authenticated header. */
  generation: number;
  /** The id key of generation 1; the same for every generation. */
  idKey: Uint8Array;
  /** While a conversion runs: the account key of the generation before. */
  previous?: { generation: number; accountKey: Uint8Array };
}

export interface SealKeyringInput {
  accountId: string;
  /** The account key of `generation`. */
  accountKey: Uint8Array;
  generation: number;
  idKey: Uint8Array;
  previous?: { generation: number; accountKey: Uint8Array };
}

export interface OpenKeyringInput {
  accountId: string;
  /** The account key of the generation the keyring claims. */
  accountKey: Uint8Array;
  envelope: Uint8Array;
}

/** The contents of a handover package (ADR 0038). */
export interface HandoverPayload {
  accountId: string;
  accountKey: Uint8Array;
  keyGeneration: number;
  recoveryCode: Uint8Array;
}

export interface SealHandoverInput {
  deviceId: string;
  /** The device's X-Wing public key, from its `device` record. */
  publicKey: Uint8Array;
  payload: HandoverPayload;
}

export interface OpenHandoverInput {
  accountId: string;
  deviceId: string;
  /** This device's X-Wing secret key (the 32-byte seed from secure storage). */
  secretKey: Uint8Array;
  handover: Uint8Array;
}

/** A device that stays signed in and gets a handover package. */
export interface HandoverRecipient {
  deviceId: string;
  publicKey: Uint8Array;
}

export interface RotateAccountKeysInput {
  accountId: string;
  /** The password the user just typed; it does not change. */
  password: string;
  /** The current generation n; the result is n + 1. */
  keyGeneration: number;
  /** The account key of generation n. Goes into the keyring as `previous`. */
  accountKey: Uint8Array;
  /** The id key of the account: from the keyring, or derived when generation 1 has none. */
  idKey: Uint8Array;
  /** Every other device that stays signed in; never the revoked one. */
  devices: HandoverRecipient[];
  /** Defaults to KDF_PARAMS_DEFAULT. */
  kdfParams?: KdfParams;
  /** The new code the user already wrote down (ADR 0038, I4). Defaults to a new one. */
  recoveryCode?: Uint8Array;
}

/** Everything a rotation sends to the server in one call, plus what stays on the device. */
export interface RotatedAccountKeys extends ReplacedRecoveryCode {
  keyGeneration: number;
  /** Stays on the device. */
  accountKey: Uint8Array;
  keyring: Uint8Array;
  handovers: { deviceId: string; handover: Uint8Array }[];
}

export interface ResealInput {
  fromKey: Uint8Array;
  toKey: Uint8Array;
  /** The generation of `toKey`; never lower than the generation in the envelope. */
  toKeyId: number;
  envelope: Uint8Array;
  context: Uint8Array;
  /** Padding block size of this kind of record; the envelope must have been padded. */
  padBlockSize?: number;
  /** Format version to write; never lower than the version in the envelope. */
  version: EnvelopeVersion;
}

export function keyringContext(accountId: string): Uint8Array {
  assertUuid(accountId, 'Account id');
  return utf8(`${accountId}/keyring`);
}

export function handoverContext(accountId: string, deviceId: string): Uint8Array {
  assertUuid(accountId, 'Account id');
  assertUuid(deviceId, 'Device id');
  return utf8(`${accountId}/handover/${deviceId}`);
}

export function sealKeyring(
  sodium: SodiumLike,
  randomBytes: RandomBytes,
  deriveKeyringKey: (accountKey: Uint8Array) => Uint8Array,
  input: SealKeyringInput,
): Uint8Array {
  assertGeneration(input.generation);
  assertLength(input.accountKey, KEY_BYTES, 'Account key');
  assertLength(input.idKey, KEY_BYTES, 'Id key');
  const body: Record<string, unknown> = { v: 1, idKey: toHex(input.idKey) };
  if (input.previous !== undefined) {
    assertGeneration(input.previous.generation);
    assertLength(input.previous.accountKey, KEY_BYTES, 'Previous account key');
    if (input.previous.generation >= input.generation) {
      throw new CryptoError('invalid_input', 'The previous generation must be older.');
    }
    body.previous = {
      generation: input.previous.generation,
      accountKey: toHex(input.previous.accountKey),
    };
  }
  const key = deriveKeyringKey(input.accountKey);
  try {
    return seal(sodium, randomBytes, {
      key,
      keyId: input.generation,
      plaintext: utf8(JSON.stringify(body)),
      context: keyringContext(input.accountId),
      padBlockSize: KEYRING_PAD_BYTES,
    });
  } finally {
    key.fill(0);
  }
}

/**
 * Opens a keyring with the account key of its generation. Throws `decryption_failed`
 * for any other key, account or altered envelope, and `malformed` for contents this
 * version does not understand.
 */
export function openKeyring(
  sodium: SodiumLike,
  deriveKeyringKey: (accountKey: Uint8Array) => Uint8Array,
  input: OpenKeyringInput,
): Keyring {
  const generation = readKeyId(input.envelope);
  const key = deriveKeyringKey(input.accountKey);
  let plaintext: Uint8Array;
  try {
    plaintext = open(sodium, {
      key,
      envelope: input.envelope,
      context: keyringContext(input.accountId),
      padded: true,
    });
  } finally {
    key.fill(0);
  }
  const fields = parseObject(plaintext, 'Keyring');
  const idKey = hexOf(fields.idKey, KEY_BYTES);
  if (fields.v !== 1 || idKey === null || !isGeneration(generation)) {
    throw new CryptoError('malformed', 'Keyring is not understood.');
  }
  if (fields.previous === undefined) return { generation, idKey };
  const previous = fields.previous as Record<string, unknown> | null;
  const previousKey =
    typeof previous === 'object' && previous !== null
      ? hexOf(previous.accountKey, KEY_BYTES)
      : null;
  if (
    previous === null ||
    previousKey === null ||
    !isGeneration(previous.generation) ||
    previous.generation >= generation
  ) {
    throw new CryptoError('malformed', 'Keyring is not understood.');
  }
  return {
    generation,
    idKey,
    previous: { generation: previous.generation, accountKey: previousKey },
  };
}

/**
 * Seals a handover package for one device: `KEM ciphertext (1120) | envelope`. The
 * envelope key comes from the X-Wing shared secret and binds the account, the device,
 * its public key and the KEM ciphertext.
 */
export function sealHandover(
  sodium: SodiumLike,
  randomBytes: RandomBytes,
  input: SealHandoverInput,
): Uint8Array {
  const { payload } = input;
  assertUuid(payload.accountId, 'Account id');
  assertUuid(input.deviceId, 'Device id');
  assertGeneration(payload.keyGeneration);
  assertLength(input.publicKey, KEM_PUBLIC_KEY_BYTES, 'KEM public key');
  assertLength(payload.accountKey, KEY_BYTES, 'Account key');
  assertLength(payload.recoveryCode, RECOVERY_CODE_BYTES, 'Recovery code');
  const encapsulation = kemEncapsulate(randomBytes, input.publicKey);
  const key = handoverKey(
    sodium,
    encapsulation.sharedSecret,
    payload.accountId,
    input.deviceId,
    input.publicKey,
    encapsulation.ciphertext,
  );
  try {
    const envelope = seal(sodium, randomBytes, {
      key,
      keyId: payload.keyGeneration,
      plaintext: utf8(
        JSON.stringify({
          v: 1,
          accountId: payload.accountId,
          accountKey: toHex(payload.accountKey),
          keyGeneration: payload.keyGeneration,
          recoveryCode: toHex(payload.recoveryCode),
        }),
      ),
      context: handoverContext(payload.accountId, input.deviceId),
      padBlockSize: HANDOVER_PAD_BYTES,
    });
    return concat(encapsulation.ciphertext, envelope);
  } finally {
    key.fill(0);
    encapsulation.sharedSecret.fill(0);
  }
}

/**
 * Opens the handover package of this device. Throws `decryption_failed` when it was
 * made for another device, account or key, or altered on the way.
 */
export function openHandover(sodium: SodiumLike, input: OpenHandoverInput): HandoverPayload {
  assertUuid(input.accountId, 'Account id');
  assertUuid(input.deviceId, 'Device id');
  assertLength(input.secretKey, KEM_SECRET_KEY_BYTES, 'KEM secret key');
  if (input.handover.length <= KEM_CIPHERTEXT_BYTES) {
    throw new CryptoError('malformed', 'Handover package is too short.');
  }
  const kemCiphertext = input.handover.subarray(0, KEM_CIPHERTEXT_BYTES);
  const envelope = input.handover.subarray(KEM_CIPHERTEXT_BYTES);
  const generation = readKeyId(envelope);
  const sharedSecret = kemDecapsulate(kemCiphertext, input.secretKey);
  const publicKey = publicKeyOf(input.secretKey);
  const key = handoverKey(
    sodium,
    sharedSecret,
    input.accountId,
    input.deviceId,
    publicKey,
    kemCiphertext,
  );
  let plaintext: Uint8Array;
  try {
    plaintext = open(sodium, {
      key,
      envelope,
      context: handoverContext(input.accountId, input.deviceId),
      padded: true,
    });
  } finally {
    key.fill(0);
    sharedSecret.fill(0);
  }
  const fields = parseObject(plaintext, 'Handover package');
  const accountKey = hexOf(fields.accountKey, KEY_BYTES);
  const recoveryCode = hexOf(fields.recoveryCode, RECOVERY_CODE_BYTES);
  if (
    fields.v !== 1 ||
    fields.accountId !== input.accountId ||
    fields.keyGeneration !== generation ||
    !isGeneration(generation) ||
    accountKey === null ||
    recoveryCode === null
  ) {
    throw new CryptoError('malformed', 'Handover package is not understood.');
  }
  return { accountId: input.accountId, accountKey, keyGeneration: generation, recoveryCode };
}

/** The parts of the crypto API a rotation is built from. */
export interface RotationDeps {
  generateAccountKey(): Uint8Array;
  replaceRecoveryCode(input: ReplaceRecoveryCodeInput): ReplacedRecoveryCode;
  sealKeyring(input: SealKeyringInput): Uint8Array;
  sealHandover(input: SealHandoverInput): Uint8Array;
}

/**
 * Makes generation n + 1 (ADR 0038): a new account key and recovery code; package A,
 * package B, salt, auth key and recovery key from the same password and the new code;
 * the keyring with the id key and the previous account key; and a handover package for
 * every remaining device. Nothing is sent or stored here.
 */
export function rotateAccountKeys(
  deps: RotationDeps,
  input: RotateAccountKeysInput,
): RotatedAccountKeys {
  assertGeneration(input.keyGeneration);
  assertLength(input.accountKey, KEY_BYTES, 'Account key');
  assertLength(input.idKey, KEY_BYTES, 'Id key');
  const deviceIds = input.devices.map((device) => device.deviceId);
  if (new Set(deviceIds).size !== deviceIds.length) {
    throw new CryptoError('invalid_input', 'Each device gets one handover package.');
  }
  const keyGeneration = input.keyGeneration + 1;
  const accountKey = deps.generateAccountKey();
  const replaced = deps.replaceRecoveryCode({
    accountId: input.accountId,
    accountKey,
    password: input.password,
    keyGeneration,
    ...(input.kdfParams === undefined ? {} : { kdfParams: input.kdfParams }),
    ...(input.recoveryCode === undefined ? {} : { recoveryCode: input.recoveryCode }),
  });
  const keyring = deps.sealKeyring({
    accountId: input.accountId,
    accountKey,
    generation: keyGeneration,
    idKey: input.idKey,
    previous: { generation: input.keyGeneration, accountKey: input.accountKey },
  });
  const handovers = input.devices.map((device) => ({
    deviceId: device.deviceId,
    handover: deps.sealHandover({
      deviceId: device.deviceId,
      publicKey: device.publicKey,
      payload: {
        accountId: input.accountId,
        accountKey,
        keyGeneration,
        recoveryCode: replaced.recoveryCode,
      },
    }),
  }));
  return { ...replaced, keyGeneration, accountKey, keyring, handovers };
}

/**
 * Opens an envelope with the old key and seals the same plaintext under the new key,
 * generation and version, for the same context (ADR 0038, I7). Refuses to go back to an
 * older generation or version.
 */
export function resealEnvelope(
  sodium: SodiumLike,
  randomBytes: RandomBytes,
  input: ResealInput,
): Uint8Array {
  const fromKeyId = readKeyId(input.envelope);
  const fromVersion = readEnvelopeVersion(input.envelope);
  if (!ENVELOPE_VERSIONS.includes(input.version)) {
    throw new CryptoError('unsupported_version', 'Unknown envelope version.');
  }
  if (input.toKeyId < fromKeyId || input.version < fromVersion) {
    throw new CryptoError('invalid_input', 'An envelope never goes back to an older format.');
  }
  const padded = input.padBlockSize !== undefined;
  const plaintext = open(sodium, {
    key: input.fromKey,
    envelope: input.envelope,
    context: input.context,
    padded,
  });
  try {
    const sealInput: SealInput = {
      key: input.toKey,
      keyId: input.toKeyId,
      plaintext,
      context: input.context,
      version: input.version,
    };
    if (input.padBlockSize !== undefined) sealInput.padBlockSize = input.padBlockSize;
    return seal(sodium, randomBytes, sealInput);
  } finally {
    plaintext.fill(0);
  }
}

function handoverKey(
  sodium: SodiumLike,
  sharedSecret: Uint8Array,
  accountId: string,
  deviceId: string,
  publicKey: Uint8Array,
  kemCiphertext: Uint8Array,
): Uint8Array {
  return sodium.crypto_generichash(
    KEY_BYTES,
    encodeParts([
      utf8(DOMAIN_HANDOVER),
      sharedSecret,
      utf8(accountId),
      utf8(deviceId),
      publicKey,
      kemCiphertext,
    ]),
    null,
  );
}

function publicKeyOf(secretKey: Uint8Array): Uint8Array {
  return kemKeypairFromSecretKey(secretKey).publicKey;
}

function parseObject(plaintext: Uint8Array, what: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
  } catch {
    throw new CryptoError('malformed', `${what} is not understood.`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new CryptoError('malformed', `${what} is not understood.`);
  }
  return parsed as Record<string, unknown>;
}

function hexOf(value: unknown, bytes: number): Uint8Array | null {
  return typeof value === 'string' && new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)
    ? fromHex(value)
    : null;
}

function isGeneration(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 && value < 2 ** 31;
}

function assertGeneration(value: number): void {
  if (!isGeneration(value)) {
    throw new CryptoError('invalid_input', 'Key generation must be a positive integer.');
  }
}

function assertUuid(value: string, name: string): void {
  if (!UUID_PATTERN.test(value)) {
    throw new CryptoError('invalid_input', `${name} must be a lowercase UUID.`);
  }
}
