/**
 * Text forms shared by the modules that put ids and fingerprints in a code: UUIDs and
 * Crockford base32. No keys and no cipher here, so the browser entry can use it too.
 */
import { encodeParts, utf8 } from './bytes';
import { KEY_BYTES } from './envelope';
import { CryptoError } from './errors';
import type { HashSodium } from './sodium';

export const UUID_BYTES = 16;
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** Crockford base32, as in the recovery code: no I, L, O or U. */
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** Formats 16 random bytes as a lowercase version 4 UUID. Not a secret. */
export function formatUuidV4(random: Uint8Array): string {
  return formatUuid(random, 4);
}

/**
 * Formats 16 bytes as a lowercase UUID of the given version with the RFC 9562
 * variant. Version 8 is for ids derived from other data (ADR 0018).
 */
export function formatUuid(source: Uint8Array, version: 4 | 8): string {
  if (source.length !== UUID_BYTES) {
    throw new CryptoError('invalid_input', `An id needs ${UUID_BYTES} bytes.`);
  }
  const bytes = Uint8Array.from(source);
  bytes[6] = ((bytes[6] as number) & 0x0f) | (version << 4);
  bytes[8] = ((bytes[8] as number) & 0x3f) | 0x80; // RFC 9562 variant
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join('-');
}

export function assertUuid(value: string, name: string): void {
  if (!UUID_PATTERN.test(value)) {
    throw new CryptoError('invalid_input', `${name} must be a lowercase UUID.`);
  }
}

export function base32(bytes: Uint8Array): string {
  const chars = Math.ceil((bytes.length * 8) / 5);
  let out = '';
  for (let index = 0; index < chars; index += 1) {
    // Five bits starting at bit 5 * index; bits past the end count as zero.
    let value = 0;
    for (let bit = 0; bit < 5; bit += 1) {
      const position = index * 5 + bit;
      const byte = bytes[position >> 3] ?? 0;
      value = (value << 1) | ((byte >> (7 - (position & 7))) & 1);
    }
    out += ALPHABET.charAt(value);
  }
  return out;
}

export function fromBase32(text: string, length: number): Uint8Array | null {
  if (text.length !== Math.ceil((length * 8) / 5)) return null;
  const out = new Uint8Array(length);
  let held = 0;
  let bits = 0;
  let at = 0;
  for (const char of text) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) return null;
    held = (held << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[at] = (held >> bits) & 0xff;
      at += 1;
      held &= (1 << bits) - 1;
    }
  }
  // Whatever is left are padding bits; they must be zero, so one key has one text.
  return held === 0 ? out : null;
}

/** BLAKE2b-256 over a domain label and length-prefixed parts, so domains never collide. */
export function domainHash(sodium: HashSodium, domain: string, parts: Uint8Array[]): Uint8Array {
  return sodium.crypto_generichash(KEY_BYTES, encodeParts([utf8(domain), ...parts]), null);
}

/** UTF-8 JSON that must be an object; anything else is `malformed`. */
export function parseJsonObject(plaintext: Uint8Array, what: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
  } catch {
    throw new CryptoError('malformed', `${what} is not understood.`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new CryptoError('malformed', `${what} is not understood.`);
  }
  return parsed as Record<string, unknown>;
}
