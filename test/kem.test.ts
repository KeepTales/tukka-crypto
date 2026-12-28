/**
 * X-Wing for linking a device (ADR 0033). The package uses @noble/post-quantum; these
 * tests hold it against X-Wing from libsodium, which is the reference for the vectors.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  createCrypto,
  CryptoError,
  KEM_CIPHERTEXT_BYTES,
  KEM_PUBLIC_KEY_BYTES,
  KEM_SECRET_KEY_BYTES,
  KEM_SHARED_SECRET_BYTES,
} from '../src';
import vectors from '../vectors/v1.json';
import { counterBytes, fromHex, hex, loadSodium, testCrypto } from './helpers';

const bytes = (length: number) => fc.uint8Array({ minLength: length, maxLength: length });

describe('key encapsulation (X-Wing)', async () => {
  const sodium = await loadSodium();
  const crypto = await testCrypto();

  it('gives the recorded answers from libsodium', async () => {
    const known = vectors.linkKem;
    const pair = crypto.kemKeypairFromSecretKey(fromHex(known.secretKey));
    expect(hex(pair.publicKey)).toBe(known.publicKey);
    expect(hex(pair.secretKey)).toBe(known.secretKey);

    const fixed = await testCrypto({ randomBytes: () => fromHex(known.encapsulationSeed) });
    const sealed = fixed.kemEncapsulate(pair.publicKey);
    expect(hex(sealed.ciphertext)).toBe(known.ciphertext);
    expect(hex(sealed.sharedSecret)).toBe(known.sharedSecret);
    expect(hex(crypto.kemDecapsulate(sealed.ciphertext, pair.secretKey))).toBe(known.sharedSecret);
  });

  it('has the sizes the protocol relies on', () => {
    const pair = crypto.generateKemKeypair();
    const sealed = crypto.kemEncapsulate(pair.publicKey);
    expect(pair.secretKey).toHaveLength(KEM_SECRET_KEY_BYTES);
    expect(pair.publicKey).toHaveLength(KEM_PUBLIC_KEY_BYTES);
    expect(sealed.ciphertext).toHaveLength(KEM_CIPHERTEXT_BYTES);
    expect(sealed.sharedSecret).toHaveLength(KEM_SHARED_SECRET_BYTES);
    expect(crypto.kemDecapsulate(sealed.ciphertext, pair.secretKey)).toEqual(sealed.sharedSecret);
  });

  it('makes a new key pair and a new secret every time', () => {
    const first = crypto.generateKemKeypair();
    const second = crypto.generateKemKeypair();
    expect(hex(first.publicKey)).not.toBe(hex(second.publicKey));
    const one = crypto.kemEncapsulate(first.publicKey);
    const two = crypto.kemEncapsulate(first.publicKey);
    expect(hex(one.sharedSecret)).not.toBe(hex(two.sharedSecret));
  });

  it('does not keep a reference to the caller’s secret key', () => {
    const secretKey = counterBytes()(KEM_SECRET_KEY_BYTES);
    const pair = crypto.kemKeypairFromSecretKey(secretKey);
    secretKey.fill(0);
    expect(pair.secretKey.some((value) => value !== 0)).toBe(true);
  });

  it('agrees with libsodium for any key and any randomness', () => {
    fc.assert(
      fc.property(bytes(32), bytes(64), (secretKey, seed) => {
        const ours = crypto.kemKeypairFromSecretKey(secretKey);
        const theirs = sodium.crypto_kem_xwing_seed_keypair(secretKey);
        expect(hex(ours.publicKey)).toBe(hex(theirs.publicKey));

        // libsodium seals, this package opens.
        const sealed = sodium.crypto_kem_xwing_enc_deterministic(theirs.publicKey, seed);
        expect(hex(crypto.kemDecapsulate(sealed.ciphertext, ours.secretKey))).toBe(
          hex(sealed.sharedSecret),
        );

        // This package seals with the same randomness, libsodium opens.
        const fixed = createCrypto(sodium, { randomBytes: () => seed });
        const mine = fixed.kemEncapsulate(ours.publicKey);
        expect(hex(mine.ciphertext)).toBe(hex(sealed.ciphertext));
        expect(hex(sodium.crypto_kem_xwing_dec(mine.ciphertext, theirs.privateKey))).toBe(
          hex(mine.sharedSecret),
        );
      }),
      { numRuns: 25 },
    );
  });

  it('gives a different secret when the ciphertext was changed', () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 0, max: KEM_CIPHERTEXT_BYTES - 1 }),
        fc.integer({ min: 1, max: 255 }),
        (index, flip) => {
          const pair = crypto.generateKemKeypair();
          const sealed = crypto.kemEncapsulate(pair.publicKey);
          const changed = Uint8Array.from(sealed.ciphertext);
          changed[index] = (changed[index] as number) ^ flip;
          expect(hex(crypto.kemDecapsulate(changed, pair.secretKey))).not.toBe(
            hex(sealed.sharedSecret),
          );
        },
      ),
      { numRuns: 25 },
    );
  });

  it('gives a different secret to another key pair', () => {
    const pair = crypto.generateKemKeypair();
    const other = crypto.generateKemKeypair();
    const sealed = crypto.kemEncapsulate(pair.publicKey);
    expect(hex(crypto.kemDecapsulate(sealed.ciphertext, other.secretKey))).not.toBe(
      hex(sealed.sharedSecret),
    );
  });

  it('refuses keys, ciphertexts and randomness of the wrong length', async () => {
    const pair = crypto.generateKemKeypair();
    const sealed = crypto.kemEncapsulate(pair.publicKey);
    const invalid = (work: () => unknown) => {
      expect(work).toThrow(CryptoError);
      expect(work).toThrow(/must be \d+ bytes/);
    };
    invalid(() => crypto.kemKeypairFromSecretKey(new Uint8Array(31)));
    invalid(() => crypto.kemEncapsulate(pair.publicKey.subarray(1)));
    invalid(() => crypto.kemDecapsulate(sealed.ciphertext.subarray(1), pair.secretKey));
    invalid(() => crypto.kemDecapsulate(sealed.ciphertext, new Uint8Array(33)));
    const short = await testCrypto({ randomBytes: () => new Uint8Array(32) });
    invalid(() => short.kemEncapsulate(pair.publicKey));
  });
});
