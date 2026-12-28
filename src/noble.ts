/**
 * The hash and the cipher of the envelope in pure JavaScript, for a browser extension
 * (ADR 0070): there libsodium would need WebAssembly and an exception in the content
 * security policy. Same algorithms, same bytes; the tests hold every output against
 * libsodium, and the recorded vectors are checked through both.
 */
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { utf8 } from './bytes';
import type { BoxSodium } from './sodium';

export const nobleSodium: BoxSodium = {
  crypto_generichash(hashLength, message, key) {
    return blake2b(message, key === null ? { dkLen: hashLength } : { dkLen: hashLength, key });
  },
  // libsodium authenticates the UTF-8 bytes of the additional data; so does this.
  crypto_aead_xchacha20poly1305_ietf_encrypt(message, additionalData, _secretNonce, nonce, key) {
    return xchacha20poly1305(key, nonce, utf8(additionalData)).encrypt(message);
  },
  crypto_aead_xchacha20poly1305_ietf_decrypt(_secretNonce, ciphertext, additionalData, nonce, key) {
    return xchacha20poly1305(key, nonce, utf8(additionalData)).decrypt(ciphertext);
  },
};
