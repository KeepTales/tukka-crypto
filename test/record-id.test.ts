import { blake2b } from '@noble/hashes/blake2.js';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { CryptoError, VECTORS_V1 } from '../src';
import { formatUuid } from '../src/account';
import { encodeParts, utf8 } from '../src/bytes';
import { fromHex, hex, testCrypto } from './helpers';

const UUID_V8 = /^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

describe('record ids (ADR 0018)', async () => {
  const crypto = await testCrypto();
  const idKey = fromHex(VECTORS_V1.idKey);

  it('gives the recorded id for the recorded link', () => {
    expect(crypto.deriveRecordId(idKey, VECTORS_V1.recordId.link)).toBe(VECTORS_V1.recordId.id);
  });

  it('matches an independent keyed BLAKE2b implementation', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.webUrl(), (key, link) => {
        const expected = blake2b(encodeParts([utf8('tukka/v1/record-id'), utf8(link)]), {
          key,
          dkLen: 16,
        });
        expect(crypto.deriveRecordId(key, link)).toBe(formatUuid(expected, 8));
      }),
      { numRuns: 200 },
    );
  });

  it('is a version 8 UUID that only depends on key and link', () => {
    fc.assert(
      fc.property(fc.webUrl(), fc.webUrl(), (a, b) => {
        const first = crypto.deriveRecordId(idKey, a);
        expect(first).toMatch(UUID_V8);
        expect(crypto.deriveRecordId(idKey, a)).toBe(first);
        if (a !== b) expect(crypto.deriveRecordId(idKey, b)).not.toBe(first);
      }),
      { numRuns: 200 },
    );
  });

  it('differs per account, so ids cannot be linked across accounts', () => {
    const other = crypto.deriveAccountSubkeys(crypto.generateAccountKey()).idKey;
    const link = VECTORS_V1.recordId.link;
    expect(crypto.deriveRecordId(other, link)).not.toBe(crypto.deriveRecordId(idKey, link));
  });

  it('comes from its own subkey, different from the sync and content keys', () => {
    const keys = crypto.deriveAccountSubkeys(fromHex(VECTORS_V1.accountKey));
    expect(hex(keys.idKey)).toBe(VECTORS_V1.idKey);
    expect(hex(keys.idKey)).not.toBe(hex(keys.syncKey));
    expect(hex(keys.idKey)).not.toBe(hex(keys.contentKey));
  });

  it('refuses a wrong key length or an empty link', () => {
    expect(() => crypto.deriveRecordId(new Uint8Array(16), 'https://a.nl/')).toThrow(/Id key/);
    expect(() => crypto.deriveRecordId(idKey, '')).toThrow(CryptoError);
  });

  it('formats both UUID versions with the RFC 9562 variant', () => {
    const bytes = new Uint8Array(16).fill(0xff);
    expect(formatUuid(bytes, 4)).toBe('ffffffff-ffff-4fff-bfff-ffffffffffff');
    expect(formatUuid(bytes, 8)).toBe('ffffffff-ffff-8fff-bfff-ffffffffffff');
    expect(() => formatUuid(new Uint8Array(15), 8)).toThrow(CryptoError);
  });
});
