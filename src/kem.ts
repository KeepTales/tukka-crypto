/**
 * Key encapsulation for linking a device (ADR 0033): X-Wing, the hybrid of X25519
 * and ML-KEM-768. The implementation is @noble/post-quantum, the same code in the
 * app and in Node, because the libsodium build inside react-native-libsodium 1.7.0
 * has no ML-KEM. The tests compare every output with X-Wing from libsodium.
 *
 * Randomness always comes from the caller, so nothing here depends on a global
 * `crypto` object, which React Native does not provide.
 */
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { assertLength } from './bytes';

/** The secret key is the 32-byte seed; the key pair is derived from it on each use. */
export const KEM_SECRET_KEY_BYTES = 32;
export const KEM_PUBLIC_KEY_BYTES = 1216;
export const KEM_CIPHERTEXT_BYTES = 1120;
export const KEM_SHARED_SECRET_BYTES = 32;
/** Randomness one encapsulation uses: 32 bytes for ML-KEM and 32 for X25519. */
export const KEM_ENCAPSULATION_SEED_BYTES = 64;

export interface KemKeypair {
  publicKey: Uint8Array;
  /** Keep on the device that made it; never sent anywhere. */
  secretKey: Uint8Array;
}

export interface KemEncapsulation {
  /** Goes to the holder of the secret key. */
  ciphertext: Uint8Array;
  /** The same 32 bytes the holder of the secret key gets from the ciphertext. */
  sharedSecret: Uint8Array;
}

type RandomBytes = (length: number) => Uint8Array;

/** The key pair that belongs to a secret key (a 32-byte seed). */
export function kemKeypairFromSecretKey(secretKey: Uint8Array): KemKeypair {
  assertLength(secretKey, KEM_SECRET_KEY_BYTES, 'KEM secret key');
  const pair = ml_kem768_x25519.keygen(secretKey);
  return { publicKey: pair.publicKey, secretKey: Uint8Array.from(secretKey) };
}

export function generateKemKeypair(randomBytes: RandomBytes): KemKeypair {
  return kemKeypairFromSecretKey(randomBytes(KEM_SECRET_KEY_BYTES));
}

/** Makes a shared secret that only the holder of the matching secret key can recover. */
export function kemEncapsulate(randomBytes: RandomBytes, publicKey: Uint8Array): KemEncapsulation {
  assertLength(publicKey, KEM_PUBLIC_KEY_BYTES, 'KEM public key');
  const seed = randomBytes(KEM_ENCAPSULATION_SEED_BYTES);
  assertLength(seed, KEM_ENCAPSULATION_SEED_BYTES, 'KEM encapsulation seed');
  const result = ml_kem768_x25519.encapsulate(publicKey, seed);
  return { ciphertext: result.cipherText, sharedSecret: result.sharedSecret };
}

/**
 * Recovers the shared secret. A ciphertext that was changed on the way does not
 * throw: it gives a different secret, so whatever was sealed with it fails to open.
 */
export function kemDecapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array {
  assertLength(ciphertext, KEM_CIPHERTEXT_BYTES, 'KEM ciphertext');
  assertLength(secretKey, KEM_SECRET_KEY_BYTES, 'KEM secret key');
  return ml_kem768_x25519.decapsulate(ciphertext, secretKey);
}
