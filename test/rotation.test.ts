/**
 * Key rotation and in-place conversion (ADR 0038). The central property: whatever a
 * revoked device still holds (the old account key, the old recovery code, a copy of the
 * old package B, even the password) opens nothing that a rotation makes.
 */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  CryptoError,
  HANDOVER_PAD_BYTES,
  KEM_CIPHERTEXT_BYTES,
  type CryptoErrorCode,
  type TukkaCrypto,
} from '../src';
import { deriveKeyringKey } from '../src/keys';
import { handoverContext, keyringContext } from '../src/rotation';
import { loadSodium, TEST_KDF, testCrypto } from './helpers';

const ACCOUNT_ID = '6f1d2c3b-4a59-4e68-8f7a-0b1c2d3e4f50';
const OTHER_ACCOUNT_ID = '0b9f8e7d-6c5b-4a49-9382-716f5e4d3c2b';
const DEVICE_A = '2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d';
const DEVICE_B = '7e6d5c4b-3a29-4817-a6f5-e4d3c2b1a090';
const REVOKED = 'c1d2e3f4-a5b6-4c7d-8e9f-0a1b2c3d4e5f';
const PASSWORD = 'correct horse battery staple';
const utf8 = (text: string) => new TextEncoder().encode(text);

function codeOf(run: () => unknown): CryptoErrorCode | 'no error' {
  try {
    run();
  } catch (error) {
    if (error instanceof CryptoError) return error.code;
    throw error;
  }
  return 'no error';
}

/** An account as it stands at generation n, with what a device keeps of it. */
async function accountAt(crypto: TukkaCrypto) {
  const keys = crypto.createAccountKeys({
    accountId: ACCOUNT_ID,
    password: PASSWORD,
    kdfParams: TEST_KDF,
  });
  return {
    ...keys,
    idKey: crypto.deriveAccountSubkeys(keys.accountKey).idKey,
  };
}

describe('keyring', async () => {
  const crypto = await testCrypto();
  const sodium = await loadSodium();

  it('keeps the id key and the previous key, and opens only with its own generation', () => {
    fc.assert(
      fc.property(fc.integer({ min: 2, max: 1000 }), (generation) => {
        const accountKey = crypto.generateAccountKey();
        const previousKey = crypto.generateAccountKey();
        const idKey = crypto.generateAccountKey();
        const envelope = crypto.sealKeyring({
          accountId: ACCOUNT_ID,
          accountKey,
          generation,
          idKey,
          previous: { generation: generation - 1, accountKey: previousKey },
        });
        const opened = crypto.openKeyring({ accountId: ACCOUNT_ID, accountKey, envelope });
        expect(opened.generation).toBe(generation);
        expect(opened.idKey).toEqual(idKey);
        expect(opened.previous).toEqual({ generation: generation - 1, accountKey: previousKey });
        expect(crypto.readKeyId(envelope)).toBe(generation);
        // The previous key is inside; it can never open the keyring that holds it.
        expect(
          codeOf(() =>
            crypto.openKeyring({ accountId: ACCOUNT_ID, accountKey: previousKey, envelope }),
          ),
        ).toBe('decryption_failed');
        expect(
          codeOf(() => crypto.openKeyring({ accountId: OTHER_ACCOUNT_ID, accountKey, envelope })),
        ).toBe('decryption_failed');
      }),
      { numRuns: 30 },
    );
  });

  it('is one padded block of 1 KiB, and works without a previous key', () => {
    const accountKey = crypto.generateAccountKey();
    const envelope = crypto.sealKeyring({
      accountId: ACCOUNT_ID,
      accountKey,
      generation: 3,
      idKey: crypto.generateAccountKey(),
    });
    expect(envelope.length).toBe(6 + 24 + 1024 + 16);
    expect(
      crypto.openKeyring({ accountId: ACCOUNT_ID, accountKey, envelope }).previous,
    ).toBeUndefined();
  });

  it('refuses a previous generation that is not older, and bad sizes', () => {
    const key = crypto.generateAccountKey();
    const base = { accountId: ACCOUNT_ID, accountKey: key, generation: 2, idKey: key };
    expect(
      codeOf(() => crypto.sealKeyring({ ...base, previous: { generation: 2, accountKey: key } })),
    ).toBe('invalid_input');
    expect(
      codeOf(() => crypto.sealKeyring({ ...base, previous: { generation: 0, accountKey: key } })),
    ).toBe('invalid_input');
    expect(
      codeOf(() =>
        crypto.sealKeyring({
          ...base,
          previous: { generation: 1, accountKey: new Uint8Array(31) },
        }),
      ),
    ).toBe('invalid_input');
    expect(codeOf(() => crypto.sealKeyring({ ...base, generation: 0 }))).toBe('invalid_input');
    expect(codeOf(() => crypto.sealKeyring({ ...base, idKey: new Uint8Array(16) }))).toBe(
      'invalid_input',
    );
    expect(codeOf(() => crypto.sealKeyring({ ...base, accountId: 'not-a-uuid' }))).toBe(
      'invalid_input',
    );
  });

  it('refuses contents it does not understand', () => {
    const accountKey = crypto.generateAccountKey();
    const sealBody = (body: string, generation = 2) =>
      crypto.seal({
        key: deriveKeyringKey(sodium, accountKey),
        keyId: generation,
        plaintext: utf8(body),
        context: keyringContext(ACCOUNT_ID),
        padBlockSize: 1024,
      });
    const idKey = 'ab'.repeat(32);
    const bodies = [
      'not json',
      '[]',
      'null',
      JSON.stringify({ v: 2, idKey }),
      JSON.stringify({ v: 1, idKey: 'ab' }),
      JSON.stringify({ v: 1, idKey, previous: null }),
      JSON.stringify({ v: 1, idKey, previous: { generation: 1, accountKey: 'zz' } }),
      JSON.stringify({ v: 1, idKey, previous: { generation: 2, accountKey: idKey } }),
      JSON.stringify({ v: 1, idKey, previous: { generation: 1.5, accountKey: idKey } }),
    ];
    for (const body of bodies) {
      expect(
        codeOf(() =>
          crypto.openKeyring({ accountId: ACCOUNT_ID, accountKey, envelope: sealBody(body) }),
        ),
      ).toBe('malformed');
    }
    // Generation 0 in the header: understood bytes, impossible generation.
    expect(
      codeOf(() =>
        crypto.openKeyring({
          accountId: ACCOUNT_ID,
          accountKey,
          envelope: sealBody(JSON.stringify({ v: 1, idKey }), 0),
        }),
      ),
    ).toBe('malformed');
  });
});

describe('handover package', async () => {
  const crypto = await testCrypto();

  const payload = () => ({
    accountId: ACCOUNT_ID,
    accountKey: crypto.generateAccountKey(),
    keyGeneration: 2,
    recoveryCode: crypto.generateRecoveryCode(),
  });

  it('opens only on the device it was made for', () => {
    fc.assert(
      fc.property(fc.integer({ min: 2, max: 1 << 20 }), (keyGeneration) => {
        const mine = crypto.generateKemKeypair();
        const other = crypto.generateKemKeypair();
        const content = { ...payload(), keyGeneration };
        const handover = crypto.sealHandover({
          deviceId: DEVICE_A,
          publicKey: mine.publicKey,
          payload: content,
        });
        expect(handover.length).toBe(KEM_CIPHERTEXT_BYTES + 6 + 24 + HANDOVER_PAD_BYTES + 16);
        expect(
          crypto.openHandover({
            accountId: ACCOUNT_ID,
            deviceId: DEVICE_A,
            secretKey: mine.secretKey,
            handover,
          }),
        ).toEqual(content);
        // Another device's key, another device id, another account: nothing opens.
        for (const attempt of [
          { accountId: ACCOUNT_ID, deviceId: DEVICE_A, secretKey: other.secretKey },
          { accountId: ACCOUNT_ID, deviceId: DEVICE_B, secretKey: mine.secretKey },
          { accountId: OTHER_ACCOUNT_ID, deviceId: DEVICE_A, secretKey: mine.secretKey },
        ]) {
          expect(codeOf(() => crypto.openHandover({ ...attempt, handover }))).toBe(
            'decryption_failed',
          );
        }
      }),
      { numRuns: 15 },
    );
  });

  it('does not open after any byte was changed on the way', () => {
    const mine = crypto.generateKemKeypair();
    const handover = crypto.sealHandover({
      deviceId: DEVICE_A,
      publicKey: mine.publicKey,
      payload: payload(),
    });
    fc.assert(
      fc.property(fc.integer({ min: 0, max: handover.length - 1 }), (index) => {
        const altered = Uint8Array.from(handover);
        altered[index] = (altered[index] as number) ^ 0x01;
        const code = codeOf(() =>
          crypto.openHandover({
            accountId: ACCOUNT_ID,
            deviceId: DEVICE_A,
            secretKey: mine.secretKey,
            handover: altered,
          }),
        );
        expect(['decryption_failed', 'unsupported_version', 'unsupported_algorithm']).toContain(
          code,
        );
      }),
      { numRuns: 60 },
    );
  });

  it('refuses bad input and contents it does not understand', () => {
    const mine = crypto.generateKemKeypair();
    const base = { deviceId: DEVICE_A, publicKey: mine.publicKey, payload: payload() };
    expect(codeOf(() => crypto.sealHandover({ ...base, deviceId: 'x' }))).toBe('invalid_input');
    expect(
      codeOf(() => crypto.sealHandover({ ...base, payload: { ...base.payload, accountId: 'x' } })),
    ).toBe('invalid_input');
    expect(
      codeOf(() =>
        crypto.sealHandover({ ...base, payload: { ...base.payload, keyGeneration: 0 } }),
      ),
    ).toBe('invalid_input');
    expect(
      codeOf(() =>
        crypto.sealHandover({
          ...base,
          payload: { ...base.payload, recoveryCode: new Uint8Array(19) },
        }),
      ),
    ).toBe('invalid_input');
    expect(codeOf(() => crypto.sealHandover({ ...base, publicKey: new Uint8Array(32) }))).toBe(
      'invalid_input',
    );
    const open = (handover: Uint8Array, extra: Partial<{ deviceId: string }> = {}) =>
      codeOf(() =>
        crypto.openHandover({
          accountId: ACCOUNT_ID,
          deviceId: DEVICE_A,
          secretKey: mine.secretKey,
          handover,
          ...extra,
        }),
      );
    expect(open(new Uint8Array(KEM_CIPHERTEXT_BYTES))).toBe('malformed');
    expect(open(crypto.sealHandover(base), { deviceId: 'x' })).toBe('invalid_input');
    expect(
      codeOf(() =>
        crypto.openHandover({
          accountId: ACCOUNT_ID,
          deviceId: DEVICE_A,
          secretKey: new Uint8Array(31),
          handover: crypto.sealHandover(base),
        }),
      ),
    ).toBe('invalid_input');
  });

  it('refuses a package whose contents do not match its header or account', async () => {
    // Seal the envelope by hand with the real handover key, so only the contents are wrong.
    const sodium = await loadSodium();
    const mine = crypto.generateKemKeypair();
    const { encodeParts } = await import('../src/bytes');
    const sealContents = (body: string, keyId = 2) => {
      const kem = crypto.kemEncapsulate(mine.publicKey);
      const key = sodium.crypto_generichash(
        32,
        encodeParts([
          utf8('tukka/v1/handover'),
          kem.sharedSecret,
          utf8(ACCOUNT_ID),
          utf8(DEVICE_A),
          mine.publicKey,
          kem.ciphertext,
        ]),
        null,
      );
      const envelope = crypto.seal({
        key,
        keyId,
        plaintext: utf8(body),
        context: handoverContext(ACCOUNT_ID, DEVICE_A),
        padBlockSize: 1024,
      });
      const out = new Uint8Array(kem.ciphertext.length + envelope.length);
      out.set(kem.ciphertext);
      out.set(envelope, kem.ciphertext.length);
      return out;
    };
    const good = {
      v: 1,
      accountId: ACCOUNT_ID,
      accountKey: 'ab'.repeat(32),
      keyGeneration: 2,
      recoveryCode: 'cd'.repeat(20),
    };
    const open = (handover: Uint8Array) =>
      codeOf(() =>
        crypto.openHandover({
          accountId: ACCOUNT_ID,
          deviceId: DEVICE_A,
          secretKey: mine.secretKey,
          handover,
        }),
      );
    expect(open(sealContents(JSON.stringify(good)))).toBe('no error');
    expect(open(sealContents('not json'))).toBe('malformed');
    expect(open(sealContents(JSON.stringify({ ...good, v: 2 })))).toBe('malformed');
    expect(open(sealContents(JSON.stringify({ ...good, accountId: OTHER_ACCOUNT_ID })))).toBe(
      'malformed',
    );
    expect(open(sealContents(JSON.stringify(good), 3))).toBe('malformed');
    expect(open(sealContents(JSON.stringify({ ...good, accountKey: 'ab' })))).toBe('malformed');
    expect(open(sealContents(JSON.stringify({ ...good, recoveryCode: null })))).toBe('malformed');
    expect(open(sealContents(JSON.stringify({ ...good, keyGeneration: 0 }), 0))).toBe('malformed');
  });
});

describe('rotation', async () => {
  const crypto = await testCrypto();

  it('locks out everything a revoked device still holds', async () => {
    const before = await accountAt(crypto);
    const remainingA = crypto.generateKemKeypair();
    const remainingB = crypto.generateKemKeypair();
    const revokedPair = crypto.generateKemKeypair();
    const rotated = crypto.rotateAccountKeys({
      accountId: ACCOUNT_ID,
      password: PASSWORD,
      keyGeneration: before.keyGeneration,
      accountKey: before.accountKey,
      idKey: before.idKey,
      devices: [
        { deviceId: DEVICE_A, publicKey: remainingA.publicKey },
        { deviceId: DEVICE_B, publicKey: remainingB.publicKey },
      ],
      kdfParams: TEST_KDF,
    });

    // A new generation, a new account key and a new recovery code.
    expect(rotated.keyGeneration).toBe(before.keyGeneration + 1);
    expect(rotated.accountKey).not.toEqual(before.accountKey);
    expect(rotated.recoveryCode).not.toEqual(before.recoveryCode);
    for (const envelope of [rotated.wrappedKeyA, rotated.wrappedKeyB, rotated.keyring]) {
      expect(crypto.readKeyId(envelope)).toBe(rotated.keyGeneration);
    }

    // The remaining devices open their own package; it carries the new key and code.
    for (const [deviceId, pair] of [
      [DEVICE_A, remainingA],
      [DEVICE_B, remainingB],
    ] as const) {
      const handover = rotated.handovers.find((item) => item.deviceId === deviceId)?.handover;
      expect(handover).toBeDefined();
      const opened = crypto.openHandover({
        accountId: ACCOUNT_ID,
        deviceId,
        secretKey: pair.secretKey,
        handover: handover as Uint8Array,
      });
      expect(opened.accountKey).toEqual(rotated.accountKey);
      expect(opened.recoveryCode).toEqual(rotated.recoveryCode);
      expect(opened.keyGeneration).toBe(rotated.keyGeneration);
    }
    expect(rotated.handovers.map((item) => item.deviceId)).not.toContain(REVOKED);

    // The keyring opens with the new key and keeps the id key of generation 1.
    const ring = crypto.openKeyring({
      accountId: ACCOUNT_ID,
      accountKey: rotated.accountKey,
      envelope: rotated.keyring,
    });
    expect(ring.idKey).toEqual(before.idKey);
    expect(ring.previous).toEqual({
      generation: before.keyGeneration,
      accountKey: before.accountKey,
    });

    // The new packages open with the password and the new code.
    const master = crypto.deriveMasterKey(PASSWORD, rotated.salt, rotated.kdfParams);
    expect(
      crypto.open({
        key: crypto.deriveWrapKeyA(master, rotated.recoveryCode),
        envelope: rotated.wrappedKeyA,
        context: crypto.wrapContext(ACCOUNT_ID, 'a'),
      }),
    ).toEqual(rotated.accountKey);
    expect(
      crypto.open({
        key: crypto.deriveWrapKeyB(rotated.recoveryCode),
        envelope: rotated.wrappedKeyB,
        context: crypto.wrapContext(ACCOUNT_ID, 'b'),
      }),
    ).toEqual(rotated.accountKey);

    // What the revoked device has: the old account key, the old recovery code, its own
    // X-Wing key, a copy of the old package B, and (in the worst case) the password.
    const oldWrapB = crypto.deriveWrapKeyB(before.recoveryCode);
    expect(
      crypto.open({
        key: oldWrapB,
        envelope: before.wrappedKeyB,
        context: crypto.wrapContext(ACCOUNT_ID, 'b'),
      }),
    ).toEqual(before.accountKey);
    const oldMasterOnNewSalt = crypto.deriveMasterKey(PASSWORD, rotated.salt, rotated.kdfParams);
    const attempts: (() => unknown)[] = [
      () =>
        crypto.open({
          key: oldWrapB,
          envelope: rotated.wrappedKeyB,
          context: crypto.wrapContext(ACCOUNT_ID, 'b'),
        }),
      () =>
        crypto.open({
          key: crypto.deriveWrapKeyA(oldMasterOnNewSalt, before.recoveryCode),
          envelope: rotated.wrappedKeyA,
          context: crypto.wrapContext(ACCOUNT_ID, 'a'),
        }),
      () =>
        crypto.openKeyring({
          accountId: ACCOUNT_ID,
          accountKey: before.accountKey,
          envelope: rotated.keyring,
        }),
      ...rotated.handovers.map(
        (item) => () =>
          crypto.openHandover({
            accountId: ACCOUNT_ID,
            deviceId: REVOKED,
            secretKey: revokedPair.secretKey,
            handover: item.handover,
          }),
      ),
      ...rotated.handovers.map(
        (item) => () =>
          crypto.openHandover({
            accountId: ACCOUNT_ID,
            deviceId: item.deviceId,
            secretKey: revokedPair.secretKey,
            handover: item.handover,
          }),
      ),
    ];
    for (const attempt of attempts) expect(codeOf(attempt)).toBe('decryption_failed');

    // The new recovery key does not match the old one, so the server refuses the old code.
    expect(crypto.deriveRecoveryKey(before.recoveryCode)).not.toEqual(rotated.recoveryKey);
  });

  it('never lets an old key open what is sealed under the new generation', async () => {
    const before = await accountAt(crypto);
    const rotated = crypto.rotateAccountKeys({
      accountId: ACCOUNT_ID,
      password: PASSWORD,
      keyGeneration: before.keyGeneration,
      accountKey: before.accountKey,
      idKey: before.idKey,
      devices: [],
      kdfParams: TEST_KDF,
    });
    const oldKeys = crypto.deriveAccountSubkeys(before.accountKey);
    const newKeys = crypto.deriveAccountSubkeys(rotated.accountKey);
    const oldCandidates = [
      before.accountKey,
      oldKeys.syncKey,
      oldKeys.contentKey,
      oldKeys.idKey,
      crypto.deriveWrapKeyB(before.recoveryCode),
    ];
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 2000 }),
        fc.uuid({ version: 4 }),
        fc.constantFrom<'change' | 'blob'>('change', 'blob'),
        fc.constantFrom<1 | 2>(1, 2),
        (plaintext, id, kind, version) => {
          const key = kind === 'change' ? newKeys.syncKey : newKeys.contentKey;
          const context = utf8(`${ACCOUNT_ID}/${kind}/${id}`);
          const envelope = crypto.seal({
            key,
            keyId: rotated.keyGeneration,
            plaintext,
            context,
            padBlockSize: kind === 'change' ? 1024 : 16384,
            version,
          });
          for (const old of oldCandidates) {
            expect(codeOf(() => crypto.open({ key: old, envelope, context, padded: true }))).toBe(
              'decryption_failed',
            );
          }
          expect(crypto.open({ key, envelope, context, padded: true })).toEqual(plaintext);
        },
      ),
      { numRuns: 40 },
    );
  });

  it('uses the code the user already wrote down', async () => {
    const before = await accountAt(crypto);
    const code = crypto.generateRecoveryCode();
    const rotated = crypto.rotateAccountKeys({
      accountId: ACCOUNT_ID,
      password: PASSWORD,
      keyGeneration: 4,
      accountKey: before.accountKey,
      idKey: before.idKey,
      devices: [],
      kdfParams: TEST_KDF,
      recoveryCode: code,
    });
    expect(rotated.recoveryCode).toEqual(code);
    expect(rotated.keyGeneration).toBe(5);
    expect(rotated.handovers).toEqual([]);
  });

  it('uses the default Argon2id settings when none are given', async () => {
    const before = await accountAt(crypto);
    const rotated = crypto.rotateAccountKeys({
      accountId: ACCOUNT_ID,
      password: PASSWORD,
      keyGeneration: 1,
      accountKey: before.accountKey,
      idKey: before.idKey,
      devices: [],
    });
    expect(rotated.kdfParams.opsLimit).toBeGreaterThanOrEqual(3);
  });

  it('refuses bad input before making anything', async () => {
    const before = await accountAt(crypto);
    const base = {
      accountId: ACCOUNT_ID,
      password: PASSWORD,
      keyGeneration: 1,
      accountKey: before.accountKey,
      idKey: before.idKey,
      devices: [] as { deviceId: string; publicKey: Uint8Array }[],
      kdfParams: TEST_KDF,
    };
    const pair = crypto.generateKemKeypair();
    expect(codeOf(() => crypto.rotateAccountKeys({ ...base, keyGeneration: 0 }))).toBe(
      'invalid_input',
    );
    expect(codeOf(() => crypto.rotateAccountKeys({ ...base, accountKey: new Uint8Array(1) }))).toBe(
      'invalid_input',
    );
    expect(codeOf(() => crypto.rotateAccountKeys({ ...base, idKey: new Uint8Array(1) }))).toBe(
      'invalid_input',
    );
    expect(
      codeOf(() =>
        crypto.rotateAccountKeys({
          ...base,
          devices: [
            { deviceId: DEVICE_A, publicKey: pair.publicKey },
            { deviceId: DEVICE_A, publicKey: pair.publicKey },
          ],
        }),
      ),
    ).toBe('invalid_input');
  });
});

describe('resealing in place', async () => {
  const crypto = await testCrypto();

  it('keeps the plaintext, length and context, and changes only key and format', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 3000 }),
        fc.uint8Array({ maxLength: 80 }),
        fc.integer({ min: 1, max: 100 }),
        fc.integer({ min: 0, max: 5 }),
        fc.constantFrom<1 | 2>(1, 2),
        fc.boolean(),
        (plaintext, context, fromKeyId, step, toVersion, padded) => {
          const fromKey = crypto.generateAccountKey();
          const toKey = crypto.generateAccountKey();
          const padBlockSize = padded ? 1024 : undefined;
          const original = crypto.seal({
            key: fromKey,
            keyId: fromKeyId,
            plaintext,
            context,
            ...(padBlockSize === undefined ? {} : { padBlockSize }),
          });
          const resealed = crypto.resealEnvelope({
            fromKey,
            toKey,
            toKeyId: fromKeyId + step,
            envelope: original,
            context,
            ...(padBlockSize === undefined ? {} : { padBlockSize }),
            version: toVersion,
          });
          expect(resealed.length).toBe(original.length);
          expect(crypto.readKeyId(resealed)).toBe(fromKeyId + step);
          expect(crypto.readEnvelopeVersion(resealed)).toBe(toVersion);
          expect(crypto.open({ key: toKey, envelope: resealed, context, padded })).toEqual(
            plaintext,
          );
          expect(
            codeOf(() => crypto.open({ key: fromKey, envelope: resealed, context, padded })),
          ).toBe('decryption_failed');
        },
      ),
      { numRuns: 80 },
    );
  });

  it('never goes back to an older generation or version', () => {
    const fromKey = crypto.generateAccountKey();
    const context = utf8('acct/change/1');
    const two = crypto.seal({
      key: fromKey,
      keyId: 3,
      plaintext: utf8('x'),
      context,
      version: 2,
    });
    const reseal = (toKeyId: number, version: 1 | 2) =>
      codeOf(() =>
        crypto.resealEnvelope({
          fromKey,
          toKey: fromKey,
          toKeyId,
          envelope: two,
          context,
          version,
        }),
      );
    expect(reseal(2, 2)).toBe('invalid_input');
    expect(reseal(3, 1)).toBe('invalid_input');
    expect(reseal(3, 3 as never)).toBe('unsupported_version');
    expect(reseal(3, 2)).toBe('no error');
  });

  it('fails like opening does when the old key or context is wrong', () => {
    const fromKey = crypto.generateAccountKey();
    const envelope = crypto.seal({
      key: fromKey,
      keyId: 1,
      plaintext: utf8('x'),
      context: utf8('a'),
    });
    const reseal = (key: Uint8Array, context: string) =>
      codeOf(() =>
        crypto.resealEnvelope({
          fromKey: key,
          toKey: fromKey,
          toKeyId: 2,
          envelope,
          context: utf8(context),
          version: 2,
        }),
      );
    expect(reseal(crypto.generateAccountKey(), 'a')).toBe('decryption_failed');
    expect(reseal(fromKey, 'b')).toBe('decryption_failed');
  });
});
