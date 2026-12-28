/**
 * Walks through the situations in ADR 0006 using only what the server would hold:
 * the salt, the parameters and the two wrapped copies of the account key.
 */
import { describe, expect, it } from 'vitest';
import { CryptoError, type TukkaCrypto } from '../src';
import { TEST_KDF, testCrypto } from './helpers';

const utf8 = (text: string) => new TextEncoder().encode(text);
const KEY_ID = 1;

function createAccount(crypto: TukkaCrypto, accountId: string, password: string) {
  const salt = crypto.generateSalt();
  const recoveryCode = crypto.generateRecoveryCode();
  const accountKey = crypto.generateAccountKey();
  const master = crypto.deriveMasterKey(password, salt, TEST_KDF);
  const server = {
    salt,
    authKey: crypto.deriveAuthKey(master),
    packageA: crypto.seal({
      key: crypto.deriveWrapKeyA(master, recoveryCode),
      keyId: KEY_ID,
      plaintext: accountKey,
      context: utf8(`${accountId}/wrap-a`),
    }),
    packageB: crypto.seal({
      key: crypto.deriveWrapKeyB(recoveryCode),
      keyId: KEY_ID,
      plaintext: accountKey,
      context: utf8(`${accountId}/wrap-b`),
    }),
  };
  return { server, accountKey, shownCode: crypto.formatRecoveryCode(recoveryCode) };
}

describe('account flow', async () => {
  const crypto = await testCrypto();
  const id = 'account-1';
  const { server, accountKey, shownCode } = createAccount(crypto, id, 'first password');

  it('new device: password and recovery code unlock the account key', () => {
    const master = crypto.deriveMasterKey('first password', server.salt, TEST_KDF);
    expect(crypto.deriveAuthKey(master)).toEqual(server.authKey);
    const unlocked = crypto.open({
      key: crypto.deriveWrapKeyA(master, crypto.parseRecoveryCode(shownCode.toLowerCase())),
      envelope: server.packageA,
      context: utf8(`${id}/wrap-a`),
    });
    expect(unlocked).toEqual(accountKey);
  });

  it('forgotten password: the recovery code alone unlocks package B', () => {
    const unlocked = crypto.open({
      key: crypto.deriveWrapKeyB(crypto.parseRecoveryCode(shownCode)),
      envelope: server.packageB,
      context: utf8(`${id}/wrap-b`),
    });
    expect(unlocked).toEqual(accountKey);
  });

  it('a stolen server database is useless without the recovery code', () => {
    const master = crypto.deriveMasterKey('first password', server.salt, TEST_KDF);
    const guess = crypto.generateRecoveryCode();
    expect(() =>
      crypto.open({
        key: crypto.deriveWrapKeyA(master, guess),
        envelope: server.packageA,
        context: utf8(`${id}/wrap-a`),
      }),
    ).toThrow(CryptoError);
    // The auth key the server stores does not open either package.
    for (const [envelope, label] of [
      [server.packageA, 'wrap-a'],
      [server.packageB, 'wrap-b'],
    ] as const) {
      expect(() =>
        crypto.open({ key: server.authKey, envelope, context: utf8(`${id}/${label}`) }),
      ).toThrow(CryptoError);
    }
  });

  it('a package cannot be swapped to another account or slot', () => {
    const key = crypto.deriveWrapKeyB(crypto.parseRecoveryCode(shownCode));
    expect(() =>
      crypto.open({ key, envelope: server.packageB, context: utf8('account-2/wrap-b') }),
    ).toThrow(CryptoError);
    expect(() =>
      crypto.open({ key, envelope: server.packageB, context: utf8(`${id}/wrap-a`) }),
    ).toThrow(CryptoError);
  });

  it('data sealed with the account subkeys survives a password change', () => {
    const { contentKey, syncKey } = crypto.deriveAccountSubkeys(accountKey);
    const article = crypto.seal({
      key: contentKey,
      keyId: KEY_ID,
      plaintext: utf8('An article'),
      context: utf8(`${id}/blob/42`),
      padBlockSize: 4096,
    });
    const change = crypto.seal({
      key: syncKey,
      keyId: KEY_ID,
      plaintext: utf8('{"read":true}'),
      context: utf8(`${id}/change`),
      padBlockSize: 256,
    });

    // Change the password: only package A and the auth key are replaced.
    const newMaster = crypto.deriveMasterKey('second password', server.salt, TEST_KDF);
    const code = crypto.parseRecoveryCode(shownCode);
    const newPackageA = crypto.seal({
      key: crypto.deriveWrapKeyA(newMaster, code),
      keyId: KEY_ID,
      plaintext: accountKey,
      context: utf8(`${id}/wrap-a`),
    });
    expect(crypto.deriveAuthKey(newMaster)).not.toEqual(server.authKey);

    const again = crypto.open({
      key: crypto.deriveWrapKeyA(newMaster, code),
      envelope: newPackageA,
      context: utf8(`${id}/wrap-a`),
    });
    const keys = crypto.deriveAccountSubkeys(again);
    expect(
      new TextDecoder().decode(
        crypto.open({
          key: keys.contentKey,
          envelope: article,
          context: utf8(`${id}/blob/42`),
          padded: true,
        }),
      ),
    ).toBe('An article');
    expect(
      new TextDecoder().decode(
        crypto.open({
          key: keys.syncKey,
          envelope: change,
          context: utf8(`${id}/change`),
          padded: true,
        }),
      ),
    ).toBe('{"read":true}');
    // The two subkeys are not interchangeable.
    expect(() =>
      crypto.open({
        key: keys.syncKey,
        envelope: article,
        context: utf8(`${id}/blob/42`),
        padded: true,
      }),
    ).toThrow(CryptoError);
  });
});
