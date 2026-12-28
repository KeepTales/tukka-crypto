import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { CryptoError, ENVELOPE_VERSION, type CryptoErrorCode } from '../src';
import { testCrypto } from './helpers';

const key = fc.uint8Array({ minLength: 32, maxLength: 32 });
const data = fc.uint8Array({ maxLength: 600 });
const context = fc.uint8Array({ maxLength: 60 });

function codeOf(run: () => unknown): CryptoErrorCode | 'no error' {
  try {
    run();
  } catch (error) {
    if (error instanceof CryptoError) return error.code;
    throw error;
  }
  return 'no error';
}

describe('envelope', async () => {
  const crypto = await testCrypto();

  it('opens what it sealed, with and without padding', () => {
    fc.assert(
      fc.property(
        key,
        data,
        context,
        fc.integer({ min: 0, max: 0xffffffff }),
        (k, plaintext, ctx, keyId) => {
          const plain = crypto.seal({ key: k, keyId, plaintext, context: ctx });
          expect(crypto.open({ key: k, envelope: plain, context: ctx })).toEqual(plaintext);
          expect(crypto.readKeyId(plain)).toBe(keyId);

          const padded = crypto.seal({ key: k, keyId, plaintext, context: ctx, padBlockSize: 256 });
          expect(crypto.open({ key: k, envelope: padded, context: ctx, padded: true })).toEqual(
            plaintext,
          );
          expect((padded.length - 6 - 24 - 16) % 256).toBe(0);
        },
      ),
    );
  });

  it('starts with version, algorithm and key id', () => {
    const envelope = crypto.seal({
      key: new Uint8Array(32),
      keyId: 0x01020304,
      plaintext: new Uint8Array(5),
      context: new Uint8Array(0),
    });
    expect(Array.from(envelope.subarray(0, 6))).toEqual([ENVELOPE_VERSION, 1, 1, 2, 3, 4]);
    expect(envelope.length).toBe(6 + 24 + 5 + 16);
  });

  it('never produces the same ciphertext twice', () => {
    const input = {
      key: new Uint8Array(32),
      keyId: 1,
      plaintext: new Uint8Array(8),
      context: new Uint8Array(0),
    };
    expect(crypto.seal(input)).not.toEqual(crypto.seal(input));
  });

  it('fails when any single bit of the envelope is changed', () => {
    fc.assert(
      fc.property(
        key,
        data,
        context,
        fc.nat(),
        fc.integer({ min: 0, max: 7 }),
        (k, plaintext, ctx, at, bit) => {
          const envelope = crypto.seal({ key: k, keyId: 7, plaintext, context: ctx });
          const index = at % envelope.length;
          envelope[index] = (envelope[index] ?? 0) ^ (1 << bit);
          expect(codeOf(() => crypto.open({ key: k, envelope, context: ctx }))).not.toBe(
            'no error',
          );
        },
      ),
    );
  });

  it('fails with another key or another context', () => {
    fc.assert(
      fc.property(key, key, data, context, (k, other, plaintext, ctx) => {
        fc.pre(k.some((byte, i) => byte !== other[i]));
        const envelope = crypto.seal({ key: k, keyId: 1, plaintext, context: ctx });
        expect(codeOf(() => crypto.open({ key: other, envelope, context: ctx }))).toBe(
          'decryption_failed',
        );
        const moved = Uint8Array.of(...ctx, 1);
        expect(codeOf(() => crypto.open({ key: k, envelope, context: moved }))).toBe(
          'decryption_failed',
        );
      }),
    );
  });

  it('refuses unknown versions and algorithms instead of guessing', () => {
    const k = new Uint8Array(32);
    const envelope = crypto.seal({
      key: k,
      keyId: 1,
      plaintext: new Uint8Array(4),
      context: new Uint8Array(0),
    });
    const version3 = Uint8Array.from(envelope);
    version3[0] = 3;
    const algorithm9 = Uint8Array.from(envelope);
    algorithm9[1] = 9;
    expect(
      codeOf(() => crypto.open({ key: k, envelope: version3, context: new Uint8Array(0) })),
    ).toBe('unsupported_version');
    expect(
      codeOf(() => crypto.open({ key: k, envelope: algorithm9, context: new Uint8Array(0) })),
    ).toBe('unsupported_algorithm');
    expect(codeOf(() => crypto.readKeyId(version3))).toBe('unsupported_version');
    expect(codeOf(() => crypto.readEnvelopeVersion(version3))).toBe('unsupported_version');
    expect(
      codeOf(() =>
        crypto.seal({
          key: k,
          keyId: 1,
          plaintext: new Uint8Array(4),
          context: new Uint8Array(0),
          version: 3 as never,
        }),
      ),
    ).toBe('unsupported_version');
  });

  it('rejects truncated envelopes, wrong key sizes and out-of-range key ids', () => {
    const k = new Uint8Array(32);
    const empty = new Uint8Array(0);
    expect(
      codeOf(() => crypto.open({ key: k, envelope: new Uint8Array(45), context: empty })),
    ).toBe('malformed');
    expect(
      codeOf(() =>
        crypto.open({ key: new Uint8Array(31), envelope: new Uint8Array(60), context: empty }),
      ),
    ).toBe('invalid_input');
    expect(
      codeOf(() =>
        crypto.seal({ key: new Uint8Array(16), keyId: 1, plaintext: empty, context: empty }),
      ),
    ).toBe('invalid_input');
    for (const keyId of [-1, 2 ** 32, 1.5]) {
      expect(codeOf(() => crypto.seal({ key: k, keyId, plaintext: empty, context: empty }))).toBe(
        'invalid_input',
      );
    }
  });

  it('refuses a random source that returns the wrong nonce length', async () => {
    const broken = await testCrypto({ randomBytes: () => new Uint8Array(12) });
    expect(
      codeOf(() =>
        broken.seal({
          key: new Uint8Array(32),
          keyId: 1,
          plaintext: new Uint8Array(1),
          context: new Uint8Array(0),
        }),
      ),
    ).toBe('invalid_input');
  });
});

describe('envelope version 2 (ADR 0038)', () => {
  it('writes version 2 on request and reads both versions', async () => {
    const crypto = await testCrypto();
    const key = crypto.generateAccountKey();
    const context = new TextEncoder().encode('acct/change/1');
    const plaintext = new TextEncoder().encode('zelfde inhoud');
    const one = crypto.seal({ key, keyId: 4, plaintext, context, padBlockSize: 64 });
    const two = crypto.seal({ key, keyId: 4, plaintext, context, padBlockSize: 64, version: 2 });
    expect(one[0]).toBe(1);
    expect(two[0]).toBe(2);
    expect(crypto.readEnvelopeVersion(one)).toBe(1);
    expect(crypto.readEnvelopeVersion(two)).toBe(2);
    expect(crypto.readKeyId(two)).toBe(4);
    expect(two.length).toBe(one.length);
    expect(crypto.open({ key, envelope: two, context, padded: true })).toEqual(plaintext);
  });

  it('does not open an envelope whose version byte was changed', async () => {
    const crypto = await testCrypto();
    const key = crypto.generateAccountKey();
    const context = new Uint8Array(0);
    const one = crypto.seal({ key, keyId: 1, plaintext: new Uint8Array(8), context });
    const two = crypto.seal({ key, keyId: 1, plaintext: new Uint8Array(8), context, version: 2 });
    const oneAsTwo = Uint8Array.from(one);
    oneAsTwo[0] = 2;
    const twoAsOne = Uint8Array.from(two);
    twoAsOne[0] = 1;
    expect(codeOf(() => crypto.open({ key, envelope: oneAsTwo, context }))).toBe(
      'decryption_failed',
    );
    expect(codeOf(() => crypto.open({ key, envelope: twoAsOne, context }))).toBe(
      'decryption_failed',
    );
  });
});
