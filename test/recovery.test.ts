/**
 * Forgotten password (ADR 0025): the recovery key proves the recovery code to the
 * server, and a new password re-wraps the same account key in a new package A.
 */
import { blake2b } from '@noble/hashes/blake2.js';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { CryptoError, KDF_PARAMS_DEFAULT, KEY_GENERATION_FIRST } from '../src';
import { rewrapAccountKey, type AccountKeyDeps } from '../src/account';
import { encodeParts, utf8 } from '../src/bytes';
import vectors from '../vectors/v1.json';
import { fromHex, hex, TEST_KDF, testCrypto } from './helpers';

const ACCOUNT_ID = '6f1d2c3b-4a59-4e68-8f7a-0b1c2d3e4f50';
const OTHER_ACCOUNT_ID = '0b9f8e7d-6c5b-4a49-9382-716f5e4d3c2b';

describe('deriveRecoveryKey', async () => {
  const crypto = await testCrypto();
  const recoveryCode = fromHex(vectors.recoveryCode);

  it('gives the recorded key', () => {
    expect(hex(crypto.deriveRecoveryKey(recoveryCode))).toBe(vectors.recoveryKey);
  });

  it('matches an independent BLAKE2b-256 over its own domain and the code', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 20, maxLength: 20 }), (code) => {
        const expected = blake2b(encodeParts([utf8('tukka/v1/recovery-auth'), code]), {
          dkLen: 32,
        });
        expect(hex(crypto.deriveRecoveryKey(code))).toBe(hex(expected));
      }),
    );
  });

  it('never equals wrap key B from the same code, and differs per code', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 20, maxLength: 20 }),
        fc.uint8Array({ minLength: 20, maxLength: 20 }),
        (code, other) => {
          const key = hex(crypto.deriveRecoveryKey(code));
          expect(key).not.toBe(hex(crypto.deriveWrapKeyB(code)));
          if (hex(code) !== hex(other)) {
            expect(hex(crypto.deriveRecoveryKey(other))).not.toBe(key);
          }
        },
      ),
    );
  });

  it('refuses a code of the wrong length', () => {
    expect(() => crypto.deriveRecoveryKey(new Uint8Array(19))).toThrow(CryptoError);
  });

  it('is part of a new account, derived from its recovery code', () => {
    const made = crypto.createAccountKeys({
      accountId: ACCOUNT_ID,
      password: 'a long enough password',
      kdfParams: TEST_KDF,
    });
    expect(made.recoveryKey).toEqual(crypto.deriveRecoveryKey(made.recoveryCode));
  });
});

describe('rewrapAccountKey', async () => {
  const crypto = await testCrypto();
  const made = crypto.createAccountKeys({
    accountId: ACCOUNT_ID,
    password: 'the old password',
    kdfParams: TEST_KDF,
  });
  const fromPackageB = crypto.open({
    key: crypto.deriveWrapKeyB(made.recoveryCode),
    envelope: made.wrappedKeyB,
    context: crypto.wrapContext(ACCOUNT_ID, 'b'),
  });
  const input = {
    accountId: ACCOUNT_ID,
    accountKey: fromPackageB,
    recoveryCode: made.recoveryCode,
    newPassword: 'the new password',
    keyGeneration: KEY_GENERATION_FIRST,
    kdfParams: TEST_KDF,
  };

  const openA = (password: string, salt: Uint8Array, envelope: Uint8Array, id = ACCOUNT_ID) =>
    crypto.open({
      key: crypto.deriveWrapKeyA(
        crypto.deriveMasterKey(password, salt, TEST_KDF),
        made.recoveryCode,
      ),
      envelope,
      context: crypto.wrapContext(id, 'a'),
    });

  it('opens with the new password and the same code, not with the old password', () => {
    const next = crypto.rewrapAccountKey(input);
    expect(openA('the new password', next.salt, next.wrappedKeyA)).toEqual(made.accountKey);
    expect(() => openA('the old password', next.salt, next.wrappedKeyA)).toThrow(CryptoError);
    expect(() => openA('the old password', made.salt, next.wrappedKeyA)).toThrow(CryptoError);
  });

  it('gives a new salt and auth key, and the auth key the server will check at login', () => {
    const next = crypto.rewrapAccountKey(input);
    expect(hex(next.salt)).not.toBe(hex(made.salt));
    expect(hex(next.authKey)).not.toBe(hex(made.authKey));
    expect(next.authKey).toEqual(
      crypto.deriveAuthKey(crypto.deriveMasterKey('the new password', next.salt, TEST_KDF)),
    );
    expect(next.kdfParams).toEqual(TEST_KDF);
    expect(next.wrappedKeyA).toHaveLength(78);
  });

  it('uses the default Argon2id settings when none are given', () => {
    const { kdfParams, ...rest } = input;
    expect(kdfParams).toEqual(TEST_KDF);
    expect(crypto.rewrapAccountKey(rest).kdfParams).toEqual(KDF_PARAMS_DEFAULT);
  });

  it('keeps the key generation as the key id of package A', () => {
    const next = crypto.rewrapAccountKey({ ...input, keyGeneration: 3 });
    expect(crypto.readKeyId(next.wrappedKeyA)).toBe(3);
  });

  it('binds package A to the account', () => {
    const next = crypto.rewrapAccountKey(input);
    expect(() => openA('the new password', next.salt, next.wrappedKeyA, OTHER_ACCOUNT_ID)).toThrow(
      CryptoError,
    );
  });

  it('refuses a bad key generation, account id or empty password', () => {
    expect(() => crypto.rewrapAccountKey({ ...input, keyGeneration: 0 })).toThrow(CryptoError);
    expect(() => crypto.rewrapAccountKey({ ...input, keyGeneration: 1.5 })).toThrow(CryptoError);
    expect(() => crypto.rewrapAccountKey({ ...input, accountId: 'not-a-uuid' })).toThrow(
      CryptoError,
    );
    expect(() => crypto.rewrapAccountKey({ ...input, newPassword: '' })).toThrow(CryptoError);
  });

  it('overwrites the master key and wrap key A, also when sealing fails', () => {
    const made: Uint8Array[] = [];
    const remember = (bytes: Uint8Array) => {
      made.push(bytes);
      return bytes;
    };
    const spying = (seal: AccountKeyDeps['seal']) => ({
      ...crypto,
      deriveMasterKey: (...args: Parameters<AccountKeyDeps['deriveMasterKey']>) =>
        remember(crypto.deriveMasterKey(...args)),
      deriveWrapKeyA: (...args: Parameters<AccountKeyDeps['deriveWrapKeyA']>) =>
        remember(crypto.deriveWrapKeyA(...args)),
      seal,
    });
    rewrapAccountKey(spying(crypto.seal), input);
    expect(made).toHaveLength(2);
    for (const secret of made) expect(secret.every((byte) => byte === 0)).toBe(true);

    made.length = 0;
    expect(() =>
      rewrapAccountKey(
        spying(() => {
          throw new Error('seal failed');
        }),
        input,
      ),
    ).toThrow('seal failed');
    expect(made).toHaveLength(2);
    for (const secret of made) expect(secret.every((byte) => byte === 0)).toBe(true);
  });

  it('for any new password: package A after recovery gives the same account key as package B', () => {
    fc.assert(
      fc.property(fc.string({ minLength: 1, maxLength: 40 }), (newPassword) => {
        const next = crypto.rewrapAccountKey({ ...input, newPassword });
        expect(openA(newPassword, next.salt, next.wrappedKeyA)).toEqual(fromPackageB);
      }),
      { numRuns: 40 },
    );
  });
});

describe('replaceRecoveryCode', async () => {
  const crypto = await testCrypto();
  const PASSWORD = 'the same password';
  const made = crypto.createAccountKeys({
    accountId: ACCOUNT_ID,
    password: PASSWORD,
    kdfParams: TEST_KDF,
  });
  const input = {
    accountId: ACCOUNT_ID,
    accountKey: made.accountKey,
    password: PASSWORD,
    keyGeneration: KEY_GENERATION_FIRST,
    kdfParams: TEST_KDF,
  };
  const openA = (code: Uint8Array, salt: Uint8Array, envelope: Uint8Array, id = ACCOUNT_ID) =>
    crypto.open({
      key: crypto.deriveWrapKeyA(crypto.deriveMasterKey(PASSWORD, salt, TEST_KDF), code),
      envelope,
      context: crypto.wrapContext(id, 'a'),
    });
  const openB = (code: Uint8Array, envelope: Uint8Array, id = ACCOUNT_ID) =>
    crypto.open({
      key: crypto.deriveWrapKeyB(code),
      envelope,
      context: crypto.wrapContext(id, 'b'),
    });

  it('wraps the same account key in packages that only the new code opens', () => {
    const next = crypto.replaceRecoveryCode(input);
    expect(hex(next.recoveryCode)).not.toBe(hex(made.recoveryCode));
    expect(openA(next.recoveryCode, next.salt, next.wrappedKeyA)).toEqual(made.accountKey);
    expect(openB(next.recoveryCode, next.wrappedKeyB)).toEqual(made.accountKey);
    expect(() => openA(made.recoveryCode, next.salt, next.wrappedKeyA)).toThrow(CryptoError);
    expect(() => openB(made.recoveryCode, next.wrappedKeyB)).toThrow(CryptoError);
  });

  it('gives the recovery key of the new code, a new salt and the auth key for login', () => {
    const next = crypto.replaceRecoveryCode(input);
    expect(next.recoveryKey).toEqual(crypto.deriveRecoveryKey(next.recoveryCode));
    expect(hex(next.recoveryKey)).not.toBe(hex(made.recoveryKey));
    expect(hex(next.salt)).not.toBe(hex(made.salt));
    expect(next.authKey).toEqual(
      crypto.deriveAuthKey(crypto.deriveMasterKey(PASSWORD, next.salt, TEST_KDF)),
    );
    expect(next.kdfParams).toEqual(TEST_KDF);
    expect(next.wrappedKeyA).toHaveLength(78);
    expect(next.wrappedKeyB).toHaveLength(78);
  });

  it('makes a different code every time', () => {
    expect(hex(crypto.replaceRecoveryCode(input).recoveryCode)).not.toBe(
      hex(crypto.replaceRecoveryCode(input).recoveryCode),
    );
  });

  it('wraps with the code it was given, and keeps its own copy', () => {
    const recoveryCode = crypto.generateRecoveryCode();
    const next = crypto.replaceRecoveryCode({ ...input, recoveryCode });
    expect(next.recoveryCode).toEqual(recoveryCode);
    expect(openB(recoveryCode, next.wrappedKeyB)).toEqual(made.accountKey);
    expect(next.recoveryKey).toEqual(crypto.deriveRecoveryKey(recoveryCode));
    next.recoveryCode.fill(0);
    expect(recoveryCode.some((byte) => byte !== 0)).toBe(true);
  });

  it('refuses a code of the wrong length', () => {
    expect(() =>
      crypto.replaceRecoveryCode({ ...input, recoveryCode: new Uint8Array(19) }),
    ).toThrow(CryptoError);
  });

  it('uses the default Argon2id settings when none are given', () => {
    const { kdfParams, ...rest } = input;
    expect(kdfParams).toEqual(TEST_KDF);
    expect(crypto.replaceRecoveryCode(rest).kdfParams).toEqual(KDF_PARAMS_DEFAULT);
  });

  it('keeps the key generation as the key id of both packages, bound to the account', () => {
    const next = crypto.replaceRecoveryCode({ ...input, keyGeneration: 3 });
    expect(crypto.readKeyId(next.wrappedKeyA)).toBe(3);
    expect(crypto.readKeyId(next.wrappedKeyB)).toBe(3);
    expect(() => openB(next.recoveryCode, next.wrappedKeyB, OTHER_ACCOUNT_ID)).toThrow(CryptoError);
    expect(() => openA(next.recoveryCode, next.salt, next.wrappedKeyA, OTHER_ACCOUNT_ID)).toThrow(
      CryptoError,
    );
  });

  it('refuses a bad key generation, account id or empty password', () => {
    expect(() => crypto.replaceRecoveryCode({ ...input, keyGeneration: 0 })).toThrow(CryptoError);
    expect(() => crypto.replaceRecoveryCode({ ...input, keyGeneration: 1.5 })).toThrow(CryptoError);
    expect(() => crypto.replaceRecoveryCode({ ...input, accountId: 'not-a-uuid' })).toThrow(
      CryptoError,
    );
    expect(() => crypto.replaceRecoveryCode({ ...input, password: '' })).toThrow(CryptoError);
  });
});
