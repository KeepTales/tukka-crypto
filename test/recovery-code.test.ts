import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { CryptoError } from '../src';
import { formatRecoveryCode, parseRecoveryCode } from '../src/recovery-code';

const code = fc.uint8Array({ minLength: 20, maxLength: 20 });

describe('recovery code', () => {
  it('formats as eight groups of four unambiguous characters', () => {
    fc.assert(
      fc.property(code, (bytes) => {
        expect(formatRecoveryCode(bytes)).toMatch(
          /^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/,
        );
      }),
    );
  });

  it('round-trips', () => {
    fc.assert(
      fc.property(code, (bytes) => {
        expect(parseRecoveryCode(formatRecoveryCode(bytes))).toEqual(bytes);
      }),
    );
  });

  it('forgives lower case, spaces, missing dashes and look-alike letters', () => {
    const bytes = Uint8Array.from({ length: 20 }, (_, i) => i * 13);
    const shown = formatRecoveryCode(bytes);
    const typed = shown.toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o').replace(/1/g, 'l');
    expect(parseRecoveryCode(` ${typed} `)).toEqual(bytes);
    expect(parseRecoveryCode(shown.replace(/1/g, 'I'))).toEqual(bytes);
  });

  it('has a fixed known answer', () => {
    expect(formatRecoveryCode(new Uint8Array(20))).toBe('0000-0000-0000-0000-0000-0000-0000-0000');
    expect(formatRecoveryCode(new Uint8Array(20).fill(255))).toBe(
      'ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ',
    );
  });

  it('rejects wrong lengths and invalid characters', () => {
    expect(() => formatRecoveryCode(new Uint8Array(19))).toThrow(CryptoError);
    expect(() => parseRecoveryCode('ABCD')).toThrow(/32 characters/);
    expect(() => parseRecoveryCode('U'.repeat(32))).toThrow(/invalid character/);
  });
});
