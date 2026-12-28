import { CryptoError } from './errors';

/** Crockford base32: no I, L, O or U, so codes survive being read aloud or retyped. */
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export const RECOVERY_CODE_BYTES = 20; // 160 bits
const CODE_CHARS = 32; // 160 bits / 5 bits per character
const GROUP = 4;

/** Formats 20 random bytes as XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX. */
export function formatRecoveryCode(bytes: Uint8Array): string {
  if (bytes.length !== RECOVERY_CODE_BYTES) {
    throw new CryptoError('invalid_input', `Recovery code must be ${RECOVERY_CODE_BYTES} bytes.`);
  }
  let bits = 0n;
  for (const byte of bytes) bits = (bits << 8n) | BigInt(byte);
  let chars = '';
  for (let i = CODE_CHARS - 1; i >= 0; i--) {
    chars += ALPHABET.charAt(Number((bits >> BigInt(i * 5)) & 31n));
  }
  return chars.replace(new RegExp(`(.{${GROUP}})(?=.)`, 'g'), '$1-');
}

/**
 * Parses what a person typed: case, spaces and dashes are ignored, and the
 * look-alikes O, I and L are read as 0, 1 and 1.
 */
export function parseRecoveryCode(input: string): Uint8Array {
  const normalized = input
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1');
  if (normalized.length !== CODE_CHARS) {
    throw new CryptoError('invalid_input', `Recovery code must have ${CODE_CHARS} characters.`);
  }
  let bits = 0n;
  for (const char of normalized) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) {
      throw new CryptoError('invalid_input', 'Recovery code contains an invalid character.');
    }
    bits = (bits << 5n) | BigInt(value);
  }
  const out = new Uint8Array(RECOVERY_CODE_BYTES);
  for (let i = RECOVERY_CODE_BYTES - 1; i >= 0; i--) {
    out[i] = Number(bits & 255n);
    bits >>= 8n;
  }
  return out;
}
