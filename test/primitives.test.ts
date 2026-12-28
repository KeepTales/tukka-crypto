/**
 * Proves the library gives the same answers as the published standard (RFC 7693)
 * and as an independent implementation (the audited noble packages). If libsodium,
 * its JavaScript build or our use of it were wrong, these tests fail.
 */
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { blake2b } from '@noble/hashes/blake2.js';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { ARGON2ID13 } from '../src/sodium';
import { hex, loadSodium } from './helpers';

const bytes = (min: number, max: number) => fc.uint8Array({ minLength: min, maxLength: max });

describe('BLAKE2b', () => {
  it('matches the RFC 7693 test vector for "abc"', async () => {
    const sodium = await loadSodium();
    expect(hex(sodium.crypto_generichash(64, new TextEncoder().encode('abc'), null))).toBe(
      'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1' +
        '7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923',
    );
  });

  it('matches an independent implementation', async () => {
    const sodium = await loadSodium();
    fc.assert(
      fc.property(bytes(0, 300), (message) => {
        expect(hex(sodium.crypto_generichash(32, message, null))).toBe(
          hex(blake2b(message, { dkLen: 32 })),
        );
      }),
    );
  });
});

describe('subkey derivation (crypto_kdf)', () => {
  it('matches BLAKE2b with salt and personalisation, as libsodium documents', async () => {
    const sodium = await loadSodium();
    fc.assert(
      fc.property(bytes(32, 32), fc.integer({ min: 0, max: 2 ** 31 - 1 }), (key, id) => {
        const salt = new Uint8Array(16);
        new DataView(salt.buffer).setUint32(0, id, true);
        const personalization = new Uint8Array(16);
        personalization.set(new TextEncoder().encode('tkmaster'));
        expect(hex(sodium.crypto_kdf_derive_from_key(32, id, 'tkmaster', key))).toBe(
          hex(blake2b(new Uint8Array(0), { dkLen: 32, key, salt, personalization })),
        );
      }),
    );
  });
});

describe('Argon2id', () => {
  it('matches an independent implementation', async () => {
    const sodium = await loadSodium();
    fc.assert(
      fc.property(
        bytes(1, 40),
        bytes(16, 16),
        fc.integer({ min: 1, max: 3 }),
        fc.constantFrom(64, 128, 256),
        (password, salt, t, memKib) => {
          expect(hex(sodium.crypto_pwhash(32, password, salt, t, memKib * 1024, ARGON2ID13))).toBe(
            hex(argon2id(password, salt, { t, m: memKib, p: 1, dkLen: 32 })),
          );
        },
      ),
      { numRuns: 25 },
    );
  });
});

describe('XChaCha20-Poly1305', () => {
  it('matches an independent implementation', async () => {
    const sodium = await loadSodium();
    fc.assert(
      fc.property(
        bytes(32, 32),
        bytes(24, 24),
        bytes(0, 200),
        bytes(0, 50),
        (key, nonce, message, aadBytes) => {
          // The additional data is always a hex string in this package (see envelope.ts).
          const aad = hex(aadBytes);
          expect(
            hex(sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(message, aad, null, nonce, key)),
          ).toBe(
            hex(xchacha20poly1305(key, nonce, new TextEncoder().encode(aad)).encrypt(message)),
          );
        },
      ),
    );
  });
});
