/** What the server uses: hashes of secrets, safe comparison and random tokens (ADR 0016). */
import { blake2b } from '@noble/hashes/blake2.js';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { CryptoError, TOKEN_BYTES_DEFAULT, type ServerSecretPurpose } from '../src';
import { encodeParts, utf8 } from '../src/bytes';
import vectors from '../vectors/v1.json';
import { fromHex, hex, testCrypto } from './helpers';

const PURPOSES: ServerSecretPurpose[] = [
  'auth-key',
  'session-token',
  'registration-token',
  'email-code',
  'recovery-key',
  'recovery-token',
  'key-reset-token',
  'link-secret',
  'restart-secret',
  'link-code',
];

describe('hashSecret', async () => {
  const crypto = await testCrypto();
  const secret = fromHex(vectors.authKey);

  it('gives the recorded hashes', () => {
    expect(hex(crypto.hashSecret('auth-key', secret))).toBe(vectors.serverHash.authKey);
    expect(hex(crypto.hashSecret('recovery-key', fromHex(vectors.recoveryKey)))).toBe(
      vectors.serverHash.recoveryKey,
    );
  });

  it('matches an independent BLAKE2b over the domain and the secret', () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...PURPOSES),
        fc.uint8Array({ minLength: 1, maxLength: 80 }),
        (purpose, anySecret) => {
          const expected = blake2b(encodeParts([utf8(`tukka/v1/server/${purpose}`), anySecret]), {
            dkLen: 32,
          });
          expect(hex(crypto.hashSecret(purpose, anySecret))).toBe(hex(expected));
        },
      ),
    );
  });

  it('gives a different hash for every purpose', () => {
    const hashes = PURPOSES.map((purpose) => hex(crypto.hashSecret(purpose, secret)));
    expect(new Set(hashes).size).toBe(PURPOSES.length);
  });

  it('does not reveal the secret and refuses an empty one', () => {
    expect(hex(crypto.hashSecret('auth-key', secret))).not.toContain(vectors.authKey);
    expect(() => crypto.hashSecret('auth-key', new Uint8Array(0))).toThrow(CryptoError);
  });
});

describe('secureEqual', async () => {
  const crypto = await testCrypto();

  it('is true only for identical bytes', () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 64 }), fc.uint8Array({ maxLength: 64 }), (a, b) => {
        expect(crypto.secureEqual(a, Uint8Array.from(a))).toBe(true);
        expect(crypto.secureEqual(a, b)).toBe(hex(a) === hex(b));
      }),
    );
  });

  it('notices a difference in the first, the last and every other byte', () => {
    const a = new Uint8Array(32).fill(7);
    for (let i = 0; i < a.length; i++) {
      const b = Uint8Array.from(a);
      b[i] = 8;
      expect(crypto.secureEqual(a, b)).toBe(false);
    }
  });

  it('treats different lengths as unequal', () => {
    expect(crypto.secureEqual(new Uint8Array(31), new Uint8Array(32))).toBe(false);
    expect(crypto.secureEqual(new Uint8Array(0), new Uint8Array(0))).toBe(true);
  });
});

describe('randomToken', async () => {
  const crypto = await testCrypto();

  it('is 32 bytes by default and different every time', () => {
    const first = crypto.randomToken();
    expect(first).toHaveLength(TOKEN_BYTES_DEFAULT);
    expect(hex(crypto.randomToken())).not.toBe(hex(first));
  });

  it('accepts 16 to 64 bytes', () => {
    expect(crypto.randomToken(16)).toHaveLength(16);
    expect(crypto.randomToken(64)).toHaveLength(64);
  });

  it.each([15, 65, 0, -1, 32.5, Number.NaN])('refuses a length of %s', (length) => {
    expect(() => crypto.randomToken(length)).toThrow(CryptoError);
  });
});

describe('decoySalt', async () => {
  const crypto = await testCrypto();
  const key = Uint8Array.from({ length: 32 }, (_, index) => index);

  it('matches an independent keyed BLAKE2b-128 over the domain and the address', () => {
    fc.assert(
      fc.property(fc.emailAddress(), (email) => {
        const expected = blake2b(encodeParts([utf8('tukka/v1/server/decoy-salt'), utf8(email)]), {
          dkLen: 16,
          key,
        });
        expect(hex(crypto.decoySalt(key, email))).toBe(hex(expected));
      }),
    );
  });

  it('is stable per address, differs per address and per key', () => {
    const other = Uint8Array.from(key, (byte) => byte ^ 0xff);
    const a = hex(crypto.decoySalt(key, 'sanne@voorbeeld.nl'));
    expect(hex(crypto.decoySalt(key, 'sanne@voorbeeld.nl'))).toBe(a);
    expect(hex(crypto.decoySalt(key, 'joost@voorbeeld.nl'))).not.toBe(a);
    expect(hex(crypto.decoySalt(other, 'sanne@voorbeeld.nl'))).not.toBe(a);
    expect(crypto.decoySalt(key, 'sanne@voorbeeld.nl')).toHaveLength(16);
  });

  it('refuses a key of the wrong length', () => {
    expect(() => crypto.decoySalt(new Uint8Array(16), 'a@b.nl')).toThrow(CryptoError);
  });
});
