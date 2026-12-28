import sodium from 'libsodium-wrappers-sumo';
import { describe, expect, it } from 'vitest';
import { createCrypto, CryptoError, KDF_PARAMS_DEFAULT, KDF_PARAMS_MINIMUM } from '../src';
import { hex, TEST_KDF, testCrypto } from './helpers';

const salt = Uint8Array.from({ length: 16 }, (_, i) => i);
const recovery = Uint8Array.from({ length: 20 }, (_, i) => 200 - i);

describe('key derivation', async () => {
  const crypto = await testCrypto();
  const master = crypto.deriveMasterKey('correct horse battery staple', salt, TEST_KDF);

  it('is deterministic and depends on password, salt and parameters', () => {
    expect(crypto.deriveMasterKey('correct horse battery staple', salt, TEST_KDF)).toEqual(master);
    expect(crypto.deriveMasterKey('correct horse battery stapl', salt, TEST_KDF)).not.toEqual(
      master,
    );
    expect(
      crypto.deriveMasterKey(
        'correct horse battery staple',
        salt.map((b) => b ^ 1),
        TEST_KDF,
      ),
    ).not.toEqual(master);
    expect(
      crypto.deriveMasterKey('correct horse battery staple', salt, { ...TEST_KDF, opsLimit: 2 }),
    ).not.toEqual(master);
  });

  it('treats the same password typed in different Unicode forms as equal', () => {
    expect(crypto.deriveMasterKey('café', salt, TEST_KDF)).toEqual(
      crypto.deriveMasterKey('café', salt, TEST_KDF),
    );
  });

  it('gives five different, unrelated keys for the five purposes', () => {
    const accountKey = crypto.generateAccountKey();
    const { syncKey, contentKey } = crypto.deriveAccountSubkeys(accountKey);
    const all = [
      master,
      crypto.deriveAuthKey(master),
      crypto.deriveWrapKeyA(master, recovery),
      crypto.deriveWrapKeyB(recovery),
      accountKey,
      syncKey,
      contentKey,
    ].map(hex);
    expect(new Set(all).size).toBe(all.length);
    expect(all.every((key) => key.length === 64)).toBe(true);
  });

  it('makes wrap key A depend on both the password and the recovery code', () => {
    const otherMaster = crypto.deriveMasterKey('another password', salt, TEST_KDF);
    const otherRecovery = recovery.map((b) => b ^ 1);
    const a = hex(crypto.deriveWrapKeyA(master, recovery));
    expect(hex(crypto.deriveWrapKeyA(otherMaster, recovery))).not.toBe(a);
    expect(hex(crypto.deriveWrapKeyA(master, otherRecovery))).not.toBe(a);
    expect(hex(crypto.deriveWrapKeyB(otherRecovery))).not.toBe(
      hex(crypto.deriveWrapKeyB(recovery)),
    );
  });

  it('generates values of the right size that differ each time', () => {
    expect(crypto.generateSalt()).toHaveLength(16);
    expect(crypto.generateAccountKey()).toHaveLength(32);
    expect(crypto.generateRecoveryCode()).toHaveLength(20);
    expect(crypto.generateAccountKey()).not.toEqual(crypto.generateAccountKey());
  });

  it('rejects an empty password and wrong sizes', () => {
    expect(() => crypto.deriveMasterKey('', salt, TEST_KDF)).toThrow(/empty/);
    expect(() => crypto.deriveMasterKey('x', new Uint8Array(8), TEST_KDF)).toThrow(/Salt/);
    expect(() => crypto.deriveAuthKey(new Uint8Array(31))).toThrow(CryptoError);
    expect(() => crypto.deriveWrapKeyA(new Uint8Array(31), recovery)).toThrow(/Master key/);
    expect(() => crypto.deriveWrapKeyA(master, new Uint8Array(19))).toThrow(/Recovery code/);
    expect(() => crypto.deriveWrapKeyB(new Uint8Array(21))).toThrow(/Recovery code/);
    expect(() => crypto.deriveAccountSubkeys(new Uint8Array(16))).toThrow(/Account key/);
  });

  it('refuses parameters that are not whole numbers or are absurdly large', () => {
    for (const params of [
      { opsLimit: 1.5, memLimitBytes: 65536 },
      { opsLimit: 1, memLimitBytes: 65536.5 },
      { opsLimit: 17, memLimitBytes: 65536 },
      { opsLimit: 1, memLimitBytes: 2 * 1024 ** 3 },
    ]) {
      expect(() => crypto.deriveMasterKey('x', salt, params)).toThrow(/out of range/);
    }
  });
});

describe('downgrade protection', () => {
  it('refuses weaker parameters than the client minimum, as a hostile server might send', async () => {
    await sodium.ready;
    const strict = createCrypto(sodium); // production defaults
    expect(() => strict.deriveMasterKey('x', salt, TEST_KDF)).toThrow(/out of range/);
    expect(() =>
      strict.deriveMasterKey('x', salt, {
        ...KDF_PARAMS_MINIMUM,
        opsLimit: KDF_PARAMS_MINIMUM.opsLimit - 1,
      }),
    ).toThrow(/out of range/);
    expect(() =>
      strict.deriveMasterKey('x', salt, {
        ...KDF_PARAMS_MINIMUM,
        memLimitBytes: KDF_PARAMS_MINIMUM.memLimitBytes - 1,
      }),
    ).toThrow(/out of range/);
    expect(strict.deriveMasterKey('x', salt, KDF_PARAMS_MINIMUM)).toHaveLength(32);
    expect(KDF_PARAMS_DEFAULT.opsLimit).toBeGreaterThanOrEqual(KDF_PARAMS_MINIMUM.opsLimit);
    expect(KDF_PARAMS_DEFAULT.memLimitBytes).toBeGreaterThanOrEqual(
      KDF_PARAMS_MINIMUM.memLimitBytes,
    );
  });
});
