/**
 * The subset of the libsodium API this package relies on.
 *
 * `libsodium-wrappers-sumo` (Node, tests) and `react-native-libsodium` (app) both
 * satisfy it, so the same code runs on every platform. Nothing outside this
 * package may import a crypto library directly (ADR 0007).
 *
 * Additional data is a string because the React Native binding accepts nothing
 * else; both libraries authenticate its UTF-8 bytes.
 */
export interface SodiumLike {
  randombytes_buf(length: number): Uint8Array;
  crypto_pwhash(
    keyLength: number,
    password: Uint8Array,
    salt: Uint8Array,
    opsLimit: number,
    memLimit: number,
    algorithm: number,
  ): Uint8Array;
  crypto_kdf_derive_from_key(
    subkeyLength: number,
    subkeyId: number,
    context: string,
    key: Uint8Array,
  ): Uint8Array;
  crypto_generichash(hashLength: number, message: Uint8Array, key: Uint8Array | null): Uint8Array;
  crypto_aead_xchacha20poly1305_ietf_encrypt(
    message: Uint8Array,
    additionalData: string,
    secretNonce: null,
    publicNonce: Uint8Array,
    key: Uint8Array,
  ): Uint8Array;
  crypto_aead_xchacha20poly1305_ietf_decrypt(
    secretNonce: null,
    ciphertext: Uint8Array,
    additionalData: string,
    publicNonce: Uint8Array,
    key: Uint8Array,
  ): Uint8Array;
}

/** Hashing only: all that fingerprints, commitments and derived keys need. */
export type HashSodium = Pick<SodiumLike, 'crypto_generichash'>;

/** The cipher of the envelope only. */
export type AeadSodium = Pick<
  SodiumLike,
  'crypto_aead_xchacha20poly1305_ietf_encrypt' | 'crypto_aead_xchacha20poly1305_ietf_decrypt'
>;

/**
 * What the inbox and linking a browser need (ADR 0070). libsodium satisfies it, and so
 * does the pure JavaScript in `noble.ts`, which is what runs in a browser extension.
 */
export type BoxSodium = HashSodium & AeadSodium;

/** libsodium's identifier for Argon2id v1.3. Stable across platforms. */
export const ARGON2ID13 = 2;
