/**
 * Creating an account in one step (ADR 0006, ADR 0014): the packages must open
 * with the right secrets, only for the right account, and nothing else.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { CryptoError, KDF_PARAMS_DEFAULT, KEY_GENERATION_FIRST } from '../src';
import { createAccountKeys, formatUuidV4, type AccountKeyDeps } from '../src/account';
import vectors from '../vectors/v1.json';
import { counterBytes, hex, TEST_KDF, testCrypto } from './helpers';

const ACCOUNT_ID = '6f1d2c3b-4a59-4e68-8f7a-0b1c2d3e4f50';
const OTHER_ACCOUNT_ID = '0b9f8e7d-6c5b-4a49-9382-716f5e4d3c2b';
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const PACKAGE_BYTES = 78;

describe('ids', async () => {
  const crypto = await testCrypto();

  it('formats 16 bytes as a version 4 UUID', () => {
    expect(formatUuidV4(Uint8Array.from({ length: 16 }, (_, i) => i))).toBe(
      '00010203-0405-4607-8809-0a0b0c0d0e0f',
    );
    expect(formatUuidV4(new Uint8Array(16).fill(255))).toBe('ffffffff-ffff-4fff-bfff-ffffffffffff');
  });

  it('refuses any other number of bytes', () => {
    expect(() => formatUuidV4(new Uint8Array(15))).toThrow(CryptoError);
  });

  it('generates distinct, well-formed ids', () => {
    const ids = Array.from({ length: 50 }, () => crypto.generateId());
    for (const id of ids) expect(id).toMatch(UUID_V4);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('wrap context', async () => {
  const crypto = await testCrypto();

  it('binds the account id and the package', () => {
    expect(new TextDecoder().decode(crypto.wrapContext(ACCOUNT_ID, 'a'))).toBe(
      `${ACCOUNT_ID}/wrap-a`,
    );
    expect(new TextDecoder().decode(crypto.wrapContext(ACCOUNT_ID, 'b'))).toBe(
      `${ACCOUNT_ID}/wrap-b`,
    );
  });

  it.each([
    ['uppercase', ACCOUNT_ID.toUpperCase()],
    ['not version 4', '6f1d2c3b-4a59-1e68-8f7a-0b1c2d3e4f50'],
    ['no dashes', ACCOUNT_ID.replaceAll('-', '')],
    ['trailing text', `${ACCOUNT_ID}/x`],
    ['empty', ''],
  ])('refuses an account id that is %s', (_, accountId) => {
    expect(() => crypto.wrapContext(accountId, 'a')).toThrow(CryptoError);
  });
});

describe('createAccountKeys', async () => {
  const crypto = await testCrypto();
  const password = 'a long enough password';
  const keys = crypto.createAccountKeys({ accountId: ACCOUNT_ID, password, kdfParams: TEST_KDF });

  it('returns the recorded packages for the recorded inputs', async () => {
    const fixed = await testCrypto({ randomBytes: counterBytes() });
    const recorded = fixed.createAccountKeys({
      accountId: vectors.account.accountId,
      password: vectors.password,
    });
    expect(recorded.kdfParams).toEqual(KDF_PARAMS_DEFAULT);
    expect(hex(recorded.salt)).toBe(vectors.salt);
    expect(hex(recorded.recoveryCode)).toBe(vectors.recoveryCode);
    expect(hex(recorded.accountKey)).toBe(vectors.accountKey);
    expect(hex(recorded.authKey)).toBe(vectors.authKey);
    expect(hex(recorded.wrappedKeyA)).toBe(vectors.account.wrappedKeyA);
    expect(hex(recorded.wrappedKeyB)).toBe(vectors.account.wrappedKeyB);
  });

  it('has the shape the server expects', () => {
    expect(keys.accountId).toBe(ACCOUNT_ID);
    expect(keys.keyGeneration).toBe(KEY_GENERATION_FIRST);
    expect(keys.kdfParams).toEqual(TEST_KDF);
    expect(keys.kdfParams).not.toBe(TEST_KDF);
    expect(keys.salt).toHaveLength(16);
    expect(keys.authKey).toHaveLength(32);
    expect(keys.wrappedKeyA).toHaveLength(PACKAGE_BYTES);
    expect(keys.wrappedKeyB).toHaveLength(PACKAGE_BYTES);
    expect(crypto.readKeyId(keys.wrappedKeyA)).toBe(KEY_GENERATION_FIRST);
    expect(crypto.readKeyId(keys.wrappedKeyB)).toBe(KEY_GENERATION_FIRST);
  });

  it('package A opens with the password and the recovery code', () => {
    const master = crypto.deriveMasterKey(password, keys.salt, keys.kdfParams);
    expect(crypto.deriveAuthKey(master)).toEqual(keys.authKey);
    expect(
      crypto.open({
        key: crypto.deriveWrapKeyA(master, keys.recoveryCode),
        envelope: keys.wrappedKeyA,
        context: crypto.wrapContext(ACCOUNT_ID, 'a'),
      }),
    ).toEqual(keys.accountKey);
  });

  it('package B opens with the recovery code alone', () => {
    expect(
      crypto.open({
        key: crypto.deriveWrapKeyB(keys.recoveryCode),
        envelope: keys.wrappedKeyB,
        context: crypto.wrapContext(ACCOUNT_ID, 'b'),
      }),
    ).toEqual(keys.accountKey);
  });

  it('a package moved to another account does not open', () => {
    expect(() =>
      crypto.open({
        key: crypto.deriveWrapKeyB(keys.recoveryCode),
        envelope: keys.wrappedKeyB,
        context: crypto.wrapContext(OTHER_ACCOUNT_ID, 'b'),
      }),
    ).toThrow(CryptoError);
  });

  it('package A does not open as package B or the other way round', () => {
    const master = crypto.deriveMasterKey(password, keys.salt, keys.kdfParams);
    expect(() =>
      crypto.open({
        key: crypto.deriveWrapKeyA(master, keys.recoveryCode),
        envelope: keys.wrappedKeyB,
        context: crypto.wrapContext(ACCOUNT_ID, 'b'),
      }),
    ).toThrow(CryptoError);
    expect(() =>
      crypto.open({
        key: crypto.deriveWrapKeyB(keys.recoveryCode),
        envelope: keys.wrappedKeyA,
        context: crypto.wrapContext(ACCOUNT_ID, 'a'),
      }),
    ).toThrow(CryptoError);
  });

  it('two accounts never share a salt, code, key or package', () => {
    const other = crypto.createAccountKeys({
      accountId: ACCOUNT_ID,
      password,
      kdfParams: TEST_KDF,
    });
    for (const field of [
      'salt',
      'recoveryCode',
      'accountKey',
      'authKey',
      'wrappedKeyA',
      'wrappedKeyB',
    ] as const) {
      expect(hex(other[field])).not.toBe(hex(keys[field]));
    }
  });

  it('refuses a bad account id or an empty password before making anything', async () => {
    let drawn = 0;
    const counting = await testCrypto({
      randomBytes: (length) => {
        drawn += length;
        return new Uint8Array(length);
      },
    });
    expect(() =>
      counting.createAccountKeys({ accountId: 'account-1', password, kdfParams: TEST_KDF }),
    ).toThrow(CryptoError);
    expect(drawn).toBe(0);
    expect(() =>
      counting.createAccountKeys({ accountId: ACCOUNT_ID, password: '', kdfParams: TEST_KDF }),
    ).toThrow(CryptoError);
  });

  it('overwrites the master key and both wrapping keys, also when sealing fails', () => {
    const made: Uint8Array[] = [];
    const remember = (bytes: Uint8Array) => {
      made.push(bytes);
      return bytes;
    };
    const spying = (seal: AccountKeyDeps['seal']): AccountKeyDeps => ({
      ...crypto,
      deriveMasterKey: (...args) => remember(crypto.deriveMasterKey(...args)),
      deriveWrapKeyA: (...args) => remember(crypto.deriveWrapKeyA(...args)),
      deriveWrapKeyB: (...args) => remember(crypto.deriveWrapKeyB(...args)),
      seal,
    });
    const input = { accountId: ACCOUNT_ID, password, kdfParams: TEST_KDF };

    const result = createAccountKeys(spying(crypto.seal), input);
    expect(made).toHaveLength(3);
    for (const secret of made) expect(secret.every((byte) => byte === 0)).toBe(true);
    // What the caller keeps is untouched.
    expect(result.accountKey.some((byte) => byte !== 0)).toBe(true);
    expect(result.authKey.some((byte) => byte !== 0)).toBe(true);

    made.length = 0;
    expect(() =>
      createAccountKeys(
        spying(() => {
          throw new Error('seal failed');
        }),
        input,
      ),
    ).toThrow('seal failed');
    expect(made).toHaveLength(3);
    for (const secret of made) expect(secret.every((byte) => byte === 0)).toBe(true);
  });

  it('for any password and randomness: opens again, and any flipped bit is rejected', () => {
    fc.assert(
      fc.property(
        fc.string({ minLength: 1, maxLength: 40 }),
        fc.integer({ min: 0, max: PACKAGE_BYTES * 8 - 1 }),
        fc.constantFrom('a' as const, 'b' as const),
        (anyPassword, bit, wrap) => {
          const made = crypto.createAccountKeys({
            accountId: ACCOUNT_ID,
            password: anyPassword,
            kdfParams: TEST_KDF,
          });
          const master = crypto.deriveMasterKey(anyPassword, made.salt, made.kdfParams);
          const key =
            wrap === 'a'
              ? crypto.deriveWrapKeyA(master, made.recoveryCode)
              : crypto.deriveWrapKeyB(made.recoveryCode);
          const envelope = wrap === 'a' ? made.wrappedKeyA : made.wrappedKeyB;
          const context = crypto.wrapContext(ACCOUNT_ID, wrap);
          expect(crypto.open({ key, envelope, context })).toEqual(made.accountKey);

          const altered = Uint8Array.from(envelope);
          altered[bit >> 3] = (altered[bit >> 3] as number) ^ (1 << (bit & 7));
          expect(() => crypto.open({ key, envelope: altered, context })).toThrow(CryptoError);
        },
      ),
      { numRuns: 60 },
    );
  });
});
