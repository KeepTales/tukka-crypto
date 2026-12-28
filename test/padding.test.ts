import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { CryptoError } from '../src';
import { pad, unpad } from '../src/padding';

describe('padding', () => {
  it('round-trips and always yields a multiple of the block size', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 2000 }),
        fc.integer({ min: 5, max: 512 }),
        (data, block) => {
          const padded = pad(data, block);
          expect(padded.length % block).toBe(0);
          expect(padded.length).toBeGreaterThanOrEqual(data.length + 4);
          expect(padded.length).toBeLessThan(data.length + 4 + block);
          expect(unpad(padded)).toEqual(data);
        },
      ),
    );
  });

  it('hides the exact size: different lengths in one block pad to the same length', () => {
    expect(pad(new Uint8Array(1), 256).length).toBe(pad(new Uint8Array(200), 256).length);
  });

  it.each([0, 4, 1.5, -8, Number.NaN])('rejects block size %s', (block) => {
    expect(() => pad(new Uint8Array(1), block)).toThrow(CryptoError);
  });

  it('rejects data that is too short, has a bad length or non-zero padding', () => {
    expect(() => unpad(new Uint8Array(3))).toThrow(/too short/);
    expect(() => unpad(Uint8Array.of(0, 0, 0, 9, 1, 2))).toThrow(/length prefix/);
    expect(() => unpad(Uint8Array.of(0, 0, 0, 1, 7, 0, 1, 0))).toThrow(/must be zero/);
  });
});
