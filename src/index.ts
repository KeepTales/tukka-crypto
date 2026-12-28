import {
  createAccountKeys,
  formatUuidV4,
  replaceRecoveryCode,
  rewrapAccountKey,
  wrapContext,
  type AccountKeys,
  type CreateAccountKeysInput,
  type ReplacedRecoveryCode,
  type ReplaceRecoveryCodeInput,
  type RewrapInput,
  type RewrappedKeys,
} from './account';
import {
  boxCheckDigits,
  boxCommitment,
  boxDecapsulate,
  boxEncapsulate,
  BOX_NONCE_BYTES,
  formatBoxQr,
  matchesBoxCommitment,
  matchesBoxFingerprint,
  openBoxPayload,
  parseBoxQr,
  sealBoxPayload,
  type BoxEncapsulation,
  type BoxPayload,
  type BoxQr,
} from './box';
import {
  KEY_BYTES,
  open,
  readEnvelopeVersion,
  readKeyId,
  seal,
  type EnvelopeVersion,
  type OpenInput,
  type SealInput,
} from './envelope';
import {
  BROWSER_SECRET_BYTES,
  openInboxMessage,
  readInboxKeyGeneration,
  sealInboxMessage,
  type OpenInboxInput,
  type SealInboxInput,
} from './inbox';
import {
  generateKemKeypair,
  kemDecapsulate,
  kemEncapsulate,
  kemKeypairFromSecretKey,
  type KemEncapsulation,
  type KemKeypair,
} from './kem';
import {
  deriveAccountSubkeys,
  deriveAuthKey,
  deriveInboxSecretKey,
  deriveKeyringKey,
  deriveMasterKey,
  deriveRecoveryKey,
  deriveWrapKeyA,
  deriveWrapKeyB,
  KDF_PARAMS_MINIMUM,
  SALT_BYTES,
  type AccountSubkeys,
  type KdfParams,
} from './keys';
import {
  formatLinkQr,
  LINK_NONCE_BYTES,
  linkCheckDigits,
  linkCommitment,
  linkDecapsulate,
  linkEncapsulate,
  matchesLinkCommitment,
  matchesLinkFingerprint,
  openLinkPayload,
  parseLinkQr,
  sealLinkPayload,
  type LinkEncapsulation,
  type LinkPayload,
  type LinkQr,
} from './link';
import { formatRecoveryCode, parseRecoveryCode, RECOVERY_CODE_BYTES } from './recovery-code';
import { deriveRecordId } from './record-id';
import {
  openHandover,
  openKeyring,
  resealEnvelope,
  rotateAccountKeys,
  sealHandover,
  sealKeyring,
  type HandoverPayload,
  type Keyring,
  type OpenHandoverInput,
  type OpenKeyringInput,
  type ResealInput,
  type RotateAccountKeysInput,
  type RotatedAccountKeys,
  type SealHandoverInput,
  type SealKeyringInput,
} from './rotation';
import {
  assertTokenLength,
  decoySalt,
  hashSecret,
  secureEqual,
  TOKEN_BYTES_DEFAULT,
  type ServerSecretPurpose,
} from './server';
import type { SodiumLike } from './sodium';

export {
  KEY_GENERATION_FIRST,
  type AccountKeys,
  type CreateAccountKeysInput,
  type ReplacedRecoveryCode,
  type ReplaceRecoveryCodeInput,
  type RewrapInput,
  type RewrappedKeys,
} from './account';
export {
  BOX_COMMITMENT_BYTES,
  BOX_FINGERPRINT_BYTES,
  BOX_NONCE_BYTES,
  type BoxEncapsulation,
  type BoxPayload,
  type BoxQr,
} from './box';
export { CryptoError, type CryptoErrorCode } from './errors';
export {
  BROWSER_SECRET_BYTES,
  INBOX_PAD_BYTES,
  type OpenInboxInput,
  type SealInboxInput,
} from './inbox';
export {
  ENVELOPE_VERSION,
  ENVELOPE_VERSION_2,
  ENVELOPE_VERSIONS,
  KEY_BYTES,
  type EnvelopeVersion,
  type OpenInput,
  type SealInput,
} from './envelope';
export {
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_KEY_BYTES,
  KEM_SECRET_KEY_BYTES,
  KEM_SHARED_SECRET_BYTES,
  type KemEncapsulation,
  type KemKeypair,
} from './kem';
export {
  KDF_PARAMS_DEFAULT,
  KDF_PARAMS_MAXIMUM,
  KDF_PARAMS_MINIMUM,
  SALT_BYTES,
  type AccountSubkeys,
  type KdfParams,
} from './keys';
export {
  LINK_COMMITMENT_BYTES,
  LINK_FINGERPRINT_BYTES,
  LINK_NONCE_BYTES,
  type LinkEncapsulation,
  type LinkPayload,
  type LinkQr,
} from './link';
export { formatRecoveryCode, parseRecoveryCode, RECOVERY_CODE_BYTES } from './recovery-code';
export {
  HANDOVER_PAD_BYTES,
  KEYRING_PAD_BYTES,
  type HandoverPayload,
  type HandoverRecipient,
  type Keyring,
  type OpenHandoverInput,
  type OpenKeyringInput,
  type ResealInput,
  type RotateAccountKeysInput,
  type RotatedAccountKeys,
  type SealHandoverInput,
  type SealKeyringInput,
} from './rotation';
export { TOKEN_BYTES_DEFAULT, type ServerSecretPurpose } from './server';
export {
  runSelfTest,
  VECTORS_V1,
  VECTORS_V2,
  type SealedRecord,
  type SelfTestResult,
  type SelfTestVectors,
  type SelfTestVectorsV2,
} from './self-test';
export type { SodiumLike } from './sodium';

export interface CryptoOptions {
  /** Weakest Argon2id parameters this client accepts. Defaults to KDF_PARAMS_MINIMUM. */
  minimumKdfParams?: KdfParams;
  /** Replaces the system random generator. For deterministic test vectors only. */
  randomBytes?: (length: number) => Uint8Array;
}

/** The complete cryptographic surface of Tukka (ADR 0006, ADR 0007). */
export interface TukkaCrypto {
  generateSalt(): Uint8Array;
  generateAccountKey(): Uint8Array;
  /** Returns the recovery code as bytes; use formatRecoveryCode to show it. */
  generateRecoveryCode(): Uint8Array;
  formatRecoveryCode(code: Uint8Array): string;
  parseRecoveryCode(input: string): Uint8Array;

  deriveMasterKey(password: string, salt: Uint8Array, params: KdfParams): Uint8Array;
  deriveAuthKey(masterKey: Uint8Array): Uint8Array;
  deriveWrapKeyA(masterKey: Uint8Array, recoveryCode: Uint8Array): Uint8Array;
  deriveWrapKeyB(recoveryCode: Uint8Array): Uint8Array;
  /** Proof of the recovery code for the server during recovery (ADR 0025). */
  deriveRecoveryKey(recoveryCode: Uint8Array): Uint8Array;
  deriveAccountSubkeys(accountKey: Uint8Array): AccountSubkeys;
  /** The id of an article: keyed hash of its normalised link, as a version 8 UUID (ADR 0018). */
  deriveRecordId(idKey: Uint8Array, link: string): string;

  seal(input: SealInput): Uint8Array;
  open(input: OpenInput): Uint8Array;
  readKeyId(envelope: Uint8Array): number;
  /** The format version in the readable header: 1 or 2 (ADR 0038). */
  readEnvelopeVersion(envelope: Uint8Array): EnvelopeVersion;

  /** A one-time X-Wing key pair for linking a device (ADR 0033). */
  generateKemKeypair(): KemKeypair;
  /** The key pair that belongs to a stored KEM secret key. */
  kemKeypairFromSecretKey(secretKey: Uint8Array): KemKeypair;
  /** A shared secret for the holder of `publicKey`, with the ciphertext to send them. */
  kemEncapsulate(publicKey: Uint8Array): KemEncapsulation;
  /** The shared secret from a ciphertext; a changed ciphertext gives a different secret. */
  kemDecapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array;

  /** The text of the QR code a new device shows: channel and key fingerprint (ADR 0033). */
  formatLinkQr(channelId: string, publicKey: Uint8Array): string;
  /** Reads a scanned link code; throws `malformed` for any other text. */
  parseLinkQr(text: string): LinkQr;
  /** True when the public key from the server is the one the QR code promised. */
  matchesLinkFingerprint(fingerprint: Uint8Array, publicKey: Uint8Array): boolean;
  /** Typed-code route: the secret the new device commits to and reveals later. */
  generateLinkNonce(): Uint8Array;
  linkCommitment(nonce: Uint8Array): Uint8Array;
  matchesLinkCommitment(commitment: Uint8Array, nonce: Uint8Array): boolean;
  /** Typed-code route: the six digits both screens show. */
  linkCheckDigits(publicKey: Uint8Array, kemCiphertext: Uint8Array, nonce: Uint8Array): string;
  /** Signed-in device: the KEM ciphertext for the new device and the key for the payload. */
  linkEncapsulate(channelId: string, publicKey: Uint8Array): LinkEncapsulation;
  /** New device: the key for the payload, from the KEM ciphertext. */
  linkDecapsulate(channelId: string, kemCiphertext: Uint8Array, secretKey: Uint8Array): Uint8Array;
  sealLinkPayload(linkKey: Uint8Array, channelId: string, payload: LinkPayload): Uint8Array;
  openLinkPayload(linkKey: Uint8Array, channelId: string, envelope: Uint8Array): LinkPayload;

  /**
   * The key pair of the inbox (ADR 0070), from the account key of a generation. The
   * public half goes to a linked browser; the secret half is never stored.
   */
  deriveInboxKeypair(accountKey: Uint8Array): KemKeypair;
  /** The secret of one browser, made by the phone that links it (ADR 0070). */
  generateBrowserSecret(): Uint8Array;
  /** What a browser does: seals content for the inbox. Here for tests and tools. */
  sealInboxMessage(input: SealInboxInput): Uint8Array;
  /** Opens a message from the inbox; refuses one made without the browser secret. */
  openInboxMessage(input: OpenInboxInput): Uint8Array;
  /** The key generation an inbox message was sealed for, from its readable header. */
  readInboxKeyGeneration(message: Uint8Array): number;

  /** The text of the QR code a browser shows: `tukka:box/1/…` (ADR 0070). */
  formatBoxQr(channelId: string, publicKey: Uint8Array): string;
  /** Reads a scanned browser code; throws `malformed` for any other text, a link code included. */
  parseBoxQr(text: string): BoxQr;
  matchesBoxFingerprint(fingerprint: Uint8Array, publicKey: Uint8Array): boolean;
  generateBoxNonce(): Uint8Array;
  boxCommitment(nonce: Uint8Array): Uint8Array;
  matchesBoxCommitment(commitment: Uint8Array, nonce: Uint8Array): boolean;
  boxCheckDigits(publicKey: Uint8Array, kemCiphertext: Uint8Array, nonce: Uint8Array): string;
  /** Phone: the KEM ciphertext for the browser and the key for its package. */
  boxEncapsulate(channelId: string, publicKey: Uint8Array): BoxEncapsulation;
  boxDecapsulate(channelId: string, kemCiphertext: Uint8Array, secretKey: Uint8Array): Uint8Array;
  /** Phone: the package for a browser. It never holds an account key (ADR 0070). */
  sealBoxPayload(boxKey: Uint8Array, channelId: string, payload: BoxPayload): Uint8Array;
  openBoxPayload(boxKey: Uint8Array, channelId: string, envelope: Uint8Array): BoxPayload;

  /** Seals the keyring of a generation under a key from its own account key (ADR 0038). */
  sealKeyring(input: SealKeyringInput): Uint8Array;
  /** Opens a keyring with the account key of its generation. */
  openKeyring(input: OpenKeyringInput): Keyring;
  /** A handover package for one device: X-Wing to its public key (ADR 0038). */
  sealHandover(input: SealHandoverInput): Uint8Array;
  /** Opens this device's handover package with its own secret key. */
  openHandover(input: OpenHandoverInput): HandoverPayload;
  /** The same plaintext under a newer key generation or format version (ADR 0038). */
  resealEnvelope(input: ResealInput): Uint8Array;

  /** A random version 4 UUID for an account or device. Not a secret. */
  generateId(): string;
  /** Context of a wrapped account key: `<account-id>/wrap-a` or `/wrap-b` (ADR 0014). */
  wrapContext(accountId: string, wrap: 'a' | 'b'): Uint8Array;
  /** Makes and wraps every key of a new account in one step (ADR 0006, ADR 0014). */
  createAccountKeys(input: CreateAccountKeysInput): AccountKeys;
  /** A new password: new salt, auth key and package A around the same account key (ADR 0025). */
  rewrapAccountKey(input: RewrapInput): RewrappedKeys;
  /** A new recovery code: new packages A and B around the same account key (ADR 0032). */
  replaceRecoveryCode(input: ReplaceRecoveryCodeInput): ReplacedRecoveryCode;
  /** Generation n + 1: new account key, recovery code, packages, keyring, handovers (ADR 0038). */
  rotateAccountKeys(input: RotateAccountKeysInput): RotatedAccountKeys;

  /** Server side: the hash stored instead of a key, token or code (ADR 0016). */
  hashSecret(purpose: ServerSecretPurpose, secret: Uint8Array): Uint8Array;
  /** Server side: the salt shown for an address without an account (ADR 0021). */
  decoySalt(key: Uint8Array, email: string): Uint8Array;
  /** Comparison that does not stop at the first differing byte. */
  secureEqual(a: Uint8Array, b: Uint8Array): boolean;
  /** Random bytes for a session token or registration proof. */
  randomToken(length?: number): Uint8Array;
}

type AccountAndServerApi =
  | 'generateId'
  | 'wrapContext'
  | 'createAccountKeys'
  | 'rewrapAccountKey'
  | 'replaceRecoveryCode'
  | 'rotateAccountKeys'
  | 'hashSecret'
  | 'decoySalt'
  | 'secureEqual'
  | 'randomToken';

/**
 * Builds the crypto API on top of an initialised libsodium instance. The caller
 * awaits the library's `ready` promise first; this package stays platform-neutral.
 */
export function createCrypto(sodium: SodiumLike, options: CryptoOptions = {}): TukkaCrypto {
  const randomBytes = options.randomBytes ?? ((length) => sodium.randombytes_buf(length));
  const minimum = options.minimumKdfParams ?? KDF_PARAMS_MINIMUM;

  const core: Omit<TukkaCrypto, AccountAndServerApi> = {
    generateSalt: () => randomBytes(SALT_BYTES),
    generateAccountKey: () => randomBytes(KEY_BYTES),
    generateRecoveryCode: () => randomBytes(RECOVERY_CODE_BYTES),
    formatRecoveryCode,
    parseRecoveryCode,

    deriveMasterKey: (password, salt, params) =>
      deriveMasterKey(sodium, minimum, password, salt, params),
    deriveAuthKey: (masterKey) => deriveAuthKey(sodium, masterKey),
    deriveWrapKeyA: (masterKey, recoveryCode) => deriveWrapKeyA(sodium, masterKey, recoveryCode),
    deriveWrapKeyB: (recoveryCode) => deriveWrapKeyB(sodium, recoveryCode),
    deriveRecoveryKey: (recoveryCode) => deriveRecoveryKey(sodium, recoveryCode),
    deriveAccountSubkeys: (accountKey) => deriveAccountSubkeys(sodium, accountKey),
    deriveRecordId: (idKey, link) => deriveRecordId(sodium, idKey, link),

    seal: (input) => seal(sodium, randomBytes, input),
    open: (input) => open(sodium, input),
    readKeyId,
    readEnvelopeVersion,

    sealKeyring: (input) =>
      sealKeyring(sodium, randomBytes, (key) => deriveKeyringKey(sodium, key), input),
    openKeyring: (input) => openKeyring(sodium, (key) => deriveKeyringKey(sodium, key), input),
    sealHandover: (input) => sealHandover(sodium, randomBytes, input),
    openHandover: (input) => openHandover(sodium, input),
    resealEnvelope: (input) => resealEnvelope(sodium, randomBytes, input),

    generateKemKeypair: () => generateKemKeypair(randomBytes),
    kemKeypairFromSecretKey,
    kemEncapsulate: (publicKey) => kemEncapsulate(randomBytes, publicKey),
    kemDecapsulate,

    formatLinkQr: (channelId, publicKey) => formatLinkQr(sodium, channelId, publicKey),
    parseLinkQr,
    matchesLinkFingerprint: (fingerprint, publicKey) =>
      matchesLinkFingerprint(sodium, fingerprint, publicKey),
    generateLinkNonce: () => randomBytes(LINK_NONCE_BYTES),
    linkCommitment: (nonce) => linkCommitment(sodium, nonce),
    matchesLinkCommitment: (commitment, nonce) => matchesLinkCommitment(sodium, commitment, nonce),
    linkCheckDigits: (publicKey, kemCiphertext, nonce) =>
      linkCheckDigits(sodium, publicKey, kemCiphertext, nonce),
    linkEncapsulate: (channelId, publicKey) =>
      linkEncapsulate(sodium, randomBytes, channelId, publicKey),
    linkDecapsulate: (channelId, kemCiphertext, secretKey) =>
      linkDecapsulate(sodium, channelId, kemCiphertext, secretKey),
    sealLinkPayload: (linkKey, channelId, payload) =>
      sealLinkPayload(sodium, randomBytes, linkKey, channelId, payload),
    openLinkPayload: (linkKey, channelId, envelope) =>
      openLinkPayload(sodium, linkKey, channelId, envelope),

    deriveInboxKeypair: (accountKey) => {
      const seed = deriveInboxSecretKey(sodium, accountKey);
      try {
        return kemKeypairFromSecretKey(seed);
      } finally {
        seed.fill(0);
      }
    },
    generateBrowserSecret: () => randomBytes(BROWSER_SECRET_BYTES),
    sealInboxMessage: (input) => sealInboxMessage(sodium, randomBytes, input),
    openInboxMessage: (input) => openInboxMessage(sodium, input),
    readInboxKeyGeneration,

    formatBoxQr: (channelId, publicKey) => formatBoxQr(sodium, channelId, publicKey),
    parseBoxQr,
    matchesBoxFingerprint: (fingerprint, publicKey) =>
      matchesBoxFingerprint(sodium, fingerprint, publicKey),
    generateBoxNonce: () => randomBytes(BOX_NONCE_BYTES),
    boxCommitment: (nonce) => boxCommitment(sodium, nonce),
    matchesBoxCommitment: (commitment, nonce) => matchesBoxCommitment(sodium, commitment, nonce),
    boxCheckDigits: (publicKey, kemCiphertext, nonce) =>
      boxCheckDigits(sodium, publicKey, kemCiphertext, nonce),
    boxEncapsulate: (channelId, publicKey) =>
      boxEncapsulate(sodium, randomBytes, channelId, publicKey),
    boxDecapsulate: (channelId, kemCiphertext, secretKey) =>
      boxDecapsulate(sodium, channelId, kemCiphertext, secretKey),
    sealBoxPayload: (boxKey, channelId, payload) =>
      sealBoxPayload(sodium, randomBytes, boxKey, channelId, payload),
    openBoxPayload: (boxKey, channelId, envelope) =>
      openBoxPayload(sodium, boxKey, channelId, envelope),
  };

  return {
    ...core,
    generateId: () => formatUuidV4(randomBytes(16)),
    wrapContext,
    createAccountKeys: (input) => createAccountKeys(core, input),
    rewrapAccountKey: (input) => rewrapAccountKey(core, input),
    replaceRecoveryCode: (input) => replaceRecoveryCode(core, input),
    rotateAccountKeys: (input) =>
      rotateAccountKeys(
        {
          generateAccountKey: core.generateAccountKey,
          replaceRecoveryCode: (replace) => replaceRecoveryCode(core, replace),
          sealKeyring: core.sealKeyring,
          sealHandover: core.sealHandover,
        },
        input,
      ),

    hashSecret: (purpose, secret) => hashSecret(sodium, purpose, secret),
    decoySalt: (key, email) => decoySalt(sodium, key, email),
    secureEqual,
    randomToken: (length = TOKEN_BYTES_DEFAULT) => {
      assertTokenLength(length);
      return randomBytes(length);
    },
  };
}
