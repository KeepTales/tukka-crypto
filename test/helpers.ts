import sodium from 'libsodium-wrappers-sumo';
import { createCrypto, type CryptoOptions, type KdfParams, type TukkaCrypto } from '../src';

/** Cheap Argon2id settings so tests run fast. Never used outside tests. */
export const TEST_KDF: KdfParams = { opsLimit: 1, memLimitBytes: 64 * 1024 };

export async function loadSodium(): Promise<typeof sodium> {
  await sodium.ready;
  return sodium;
}

export async function testCrypto(options: CryptoOptions = {}): Promise<TukkaCrypto> {
  return createCrypto(await loadSodium(), { minimumKdfParams: TEST_KDF, ...options });
}

/** Predictable "random" bytes: 0, 1, 2, ... continuing across calls. */
export function counterBytes(): (length: number) => Uint8Array {
  let next = 0;
  return (length) => Uint8Array.from({ length }, () => next++ & 255);
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function fromHex(text: string): Uint8Array {
  return Uint8Array.from(text.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}
