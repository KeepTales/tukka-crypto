import { describe, expect, it } from 'vitest';
import { runSelfTest, type SodiumLike } from '../src';
import { fromHex } from '../src/bytes';
import vectors from '../vectors/v1.json';
import vectorsV2 from '../vectors/v2.json';
import { loadSodium } from './helpers';

describe('self-test', () => {
  it('passes every check against the recorded vectors', async () => {
    const results = runSelfTest(await loadSodium());
    expect(results).toHaveLength(31);
    expect(results.filter((result) => !result.ok)).toEqual([]);
  });

  it('reports exactly the checks whose recorded answer does not match', async () => {
    const results = runSelfTest(await loadSodium(), {
      ...vectors,
      authKey: vectors.syncKey,
      recoveryCodeFormatted: '0000-0000-0000-0000-0000-0000-0000-0000',
    });
    expect(results.filter((result) => !result.ok).map((result) => result.name)).toEqual([
      'Auth key',
      'Recovery code text',
      // Hashes the recorded auth key, so it no longer matches its recorded hash either.
      'Server hash',
    ]);
  });

  it('reports a version 2 record or a rotation answer that does not match', async () => {
    const flipped = (envelope: string) =>
      envelope.slice(0, -2) + (envelope.endsWith('00') ? '01' : '00');
    const results = runSelfTest(
      await loadSodium(),
      {
        ...vectors,
        keyring: { ...vectors.keyring, idKey: vectors.syncKey },
        handover: { ...vectors.handover, handover: flipped(vectors.handover.handover) },
      },
      { ...vectorsV2, articleBlock: { ...vectorsV2.articleBlock, plaintext: 'anders' } },
    );
    expect(results.filter((result) => !result.ok).map((result) => result.name)).toEqual([
      'Keyring',
      'Handover package',
      'Open version 2 records',
    ]);
  });

  it('turns a failing library into failed checks instead of crashing', async () => {
    const real = await loadSodium();
    const broken: SodiumLike = {
      ...real,
      randombytes_buf: (length) => real.randombytes_buf(length),
      crypto_pwhash: () => {
        throw new Error('pwhash unavailable');
      },
      crypto_kdf_derive_from_key: () => {
        throw 'not an Error object';
      },
      crypto_generichash: (length, message, key) => real.crypto_generichash(length, message, key),
      crypto_aead_xchacha20poly1305_ietf_encrypt: (m, ad, s, n, k) =>
        real.crypto_aead_xchacha20poly1305_ietf_encrypt(m, ad, s, n, k),
      // Accepts altered data: the tamper check must notice.
      crypto_aead_xchacha20poly1305_ietf_decrypt: () => new Uint8Array(32),
    };
    const byName = new Map(runSelfTest(broken, vectors).map((result) => [result.name, result]));
    expect(byName.get('Argon2id master key')).toEqual({
      name: 'Argon2id master key',
      ok: false,
      detail: 'pwhash unavailable',
    });
    expect(byName.get('Auth key')?.detail).toBe('Unknown error');
    expect(byName.get('Altered data is rejected')?.ok).toBe(false);
    expect(byName.get('Wrap key B')?.ok).toBe(true);
  });
});

describe('fromHex', () => {
  it('rejects odd lengths and non-hex characters', () => {
    expect(() => fromHex('abc')).toThrow(/hex/);
    expect(() => fromHex('zz')).toThrow(/hex/);
    expect(fromHex('00ff')).toEqual(Uint8Array.of(0, 255));
  });
});
