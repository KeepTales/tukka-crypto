import { concat, readUint32be, uint32be } from './bytes';
import { CryptoError } from './errors';

const LENGTH_PREFIX = 4;

/**
 * Pads data to a multiple of `blockSize` so ciphertext length reveals little about
 * the content. Layout: 4-byte big-endian length | data | zero bytes.
 */
export function pad(data: Uint8Array, blockSize: number): Uint8Array {
  if (!Number.isInteger(blockSize) || blockSize < LENGTH_PREFIX + 1) {
    throw new CryptoError('invalid_input', 'Block size must be an integer of at least 5.');
  }
  const total = Math.ceil((LENGTH_PREFIX + data.length) / blockSize) * blockSize;
  const out = new Uint8Array(total);
  out.set(concat(uint32be(data.length), data));
  return out;
}

export function unpad(padded: Uint8Array): Uint8Array {
  if (padded.length < LENGTH_PREFIX) {
    throw new CryptoError('malformed', 'Padded data is too short.');
  }
  const length = readUint32be(padded, 0);
  if (length > padded.length - LENGTH_PREFIX) {
    throw new CryptoError('malformed', 'Padded data has an invalid length prefix.');
  }
  for (let i = LENGTH_PREFIX + length; i < padded.length; i++) {
    if (padded[i] !== 0) {
      throw new CryptoError('malformed', 'Padding bytes must be zero.');
    }
  }
  return padded.slice(LENGTH_PREFIX, LENGTH_PREFIX + length);
}
