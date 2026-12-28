/**
 * Known answers. If any of these change, existing accounts and stored data would
 * no longer open, so a failure here means: stop, do not "fix" the vector.
 */
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { describe, expect, it } from 'vitest';
import { KDF_PARAMS_DEFAULT } from '../src';
import vectors from '../vectors/v1.json';
import vectorsV2 from '../vectors/v2.json';
import { counterBytes, fromHex, hex, testCrypto } from './helpers';

const utf8 = (text: string) => new TextEncoder().encode(text);

describe('vectors v1', async () => {
  const crypto = await testCrypto({ randomBytes: counterBytes() });
  const recoveryCode = fromHex(vectors.recoveryCode);
  const accountKey = fromHex(vectors.accountKey);

  it('derives every key exactly as recorded', () => {
    const master = crypto.deriveMasterKey(
      vectors.password,
      fromHex(vectors.salt),
      vectors.kdfParams,
    );
    expect(hex(master)).toBe(vectors.masterKey);
    expect(hex(crypto.deriveAuthKey(master))).toBe(vectors.authKey);
    expect(hex(crypto.deriveWrapKeyA(master, recoveryCode))).toBe(vectors.wrapKeyA);
    expect(hex(crypto.deriveWrapKeyB(recoveryCode))).toBe(vectors.wrapKeyB);
    const subkeys = crypto.deriveAccountSubkeys(accountKey);
    expect(hex(subkeys.syncKey)).toBe(vectors.syncKey);
    expect(hex(subkeys.contentKey)).toBe(vectors.contentKey);
    expect(crypto.formatRecoveryCode(recoveryCode)).toBe(vectors.recoveryCodeFormatted);
  });

  it('opens the recorded envelopes', () => {
    expect(
      crypto.open({
        key: fromHex(vectors.wrapKeyA),
        envelope: fromHex(vectors.packageA),
        context: utf8('acct/wrap-a'),
      }),
    ).toEqual(accountKey);
    expect(
      crypto.open({
        key: fromHex(vectors.wrapKeyB),
        envelope: fromHex(vectors.packageB),
        context: utf8('acct/wrap-b'),
      }),
    ).toEqual(accountKey);
    const { sealed } = vectors;
    const opened = crypto.open({
      key: fromHex(vectors.contentKey),
      envelope: fromHex(sealed.envelope),
      context: utf8(sealed.context),
      padded: true,
    });
    expect(new TextDecoder().decode(opened)).toBe(sealed.plaintext);
    expect(crypto.readKeyId(fromHex(sealed.envelope))).toBe(sealed.keyId);
  });

  it('uses a fresh nonce for every recorded envelope under the same key', () => {
    const nonce = (envelope: string) => envelope.slice(12, 60);
    const underSyncKey = [
      vectors.changeSet.envelope,
      vectors.capturedChangeSet.envelope,
      vectors.tagChangeSet.envelope,
      vectors.taggingChangeSet.envelope,
      vectors.highlightChangeSet.envelope,
      vectors.feedChangeSet.envelope,
      vectors.feedEntryChangeSet.envelope,
    ];
    expect(new Set(underSyncKey.map(nonce)).size).toBe(underSyncKey.length);
    const underContentKey = [
      vectors.articleBlock.envelope,
      vectors.imageBlock.envelope,
      vectors.sealed.envelope,
    ];
    expect(new Set(underContentKey.map(nonce)).size).toBe(underContentKey.length);
  });

  it('produces byte-identical envelopes from the same inputs and nonce', () => {
    // counterBytes() restarts at 0; skip the bytes the generator used before sealing.
    crypto.generateSalt();
    crypto.generateRecoveryCode();
    crypto.generateAccountKey();
    expect(
      hex(
        crypto.seal({
          key: fromHex(vectors.wrapKeyA),
          keyId: 1,
          plaintext: accountKey,
          context: utf8('acct/wrap-a'),
        }),
      ),
    ).toBe(vectors.packageA);
  });
});

describe('vectors of the key rotation (ADR 0038)', async () => {
  const crypto = await testCrypto();
  const rotated = vectors.rotatedAccount;

  it('opens package A of generation 2 with the password and the new code', () => {
    const master = crypto.deriveMasterKey(
      vectors.password,
      fromHex(rotated.salt),
      KDF_PARAMS_DEFAULT,
    );
    expect(hex(crypto.deriveAuthKey(master))).toBe(rotated.authKey);
    expect(
      hex(
        crypto.open({
          key: crypto.deriveWrapKeyA(master, fromHex(rotated.recoveryCode)),
          envelope: fromHex(rotated.wrappedKeyA),
          context: crypto.wrapContext(rotated.accountId, 'a'),
        }),
      ),
    ).toBe(rotated.accountKey);
  });

  it('records a generation 2 that differs from generation 1 everywhere it must', () => {
    expect(rotated.accountKey).not.toBe(vectors.accountKey);
    expect(rotated.recoveryCode).not.toBe(vectors.recoveryCode);
    expect(rotated.salt).not.toBe(vectors.salt);
    expect(vectors.keyring.accountKey).toBe(rotated.accountKey);
    expect(vectors.keyring.idKey).toBe(vectors.idKey);
    expect(vectors.keyring.previous.accountKey).toBe(vectors.accountKey);
    expect(vectors.handover.payload.accountKey).toBe(rotated.accountKey);
    expect(vectors.handover.payload.recoveryCode).toBe(rotated.recoveryCode);
    expect(vectorsV2.accountKey).toBe(rotated.accountKey);
  });

  it('resealed the recorded change set without changing its content or size', () => {
    const record = vectors.resealedChange;
    expect(record.changeId).toBe(vectors.changeSet.changeId);
    expect(record.context).toBe(vectors.changeSet.context);
    expect(record.plaintext).toBe(vectors.changeSet.plaintext);
    expect(record.envelope.length).toBe(vectors.changeSet.envelope.length);
    // Version 2, XChaCha20-Poly1305, key generation 2.
    expect(record.envelope.slice(0, 12)).toBe('020100000002');
  });

  it('uses a fresh nonce for every envelope under the keys of generation 2', () => {
    const nonce = (envelope: string) => envelope.slice(12, 60);
    const underSyncKey = [vectors.resealedChange.envelope, vectorsV2.changeSet.envelope];
    const underContentKey = [vectorsV2.articleBlock.envelope, vectorsV2.imageBlock.envelope];
    expect(new Set(underSyncKey.map(nonce)).size).toBe(underSyncKey.length);
    expect(new Set(underContentKey.map(nonce)).size).toBe(underContentKey.length);
  });
});

describe('vectors v2', () => {
  it('are version 2 envelopes that an independent XChaCha20-Poly1305 opens', () => {
    for (const [key, record] of [
      [vectorsV2.syncKey, vectorsV2.changeSet],
      [vectorsV2.contentKey, vectorsV2.articleBlock],
      [vectorsV2.contentKey, vectorsV2.imageBlock],
    ] as const) {
      const envelope = fromHex(record.envelope);
      expect(Array.from(envelope.subarray(0, 6))).toEqual([2, 1, 0, 0, 0, 2]);
      // Authenticated data: the lowercase hex of header and context (ADR 0007).
      const aad = hex(envelope.subarray(0, 6)) + hex(utf8(record.context));
      const opened = xchacha20poly1305(fromHex(key), envelope.subarray(6, 30), utf8(aad)).decrypt(
        envelope.subarray(30),
      );
      const length = new DataView(opened.buffer, opened.byteOffset).getUint32(0);
      const expected = 'plaintext' in record ? hex(utf8(record.plaintext)) : record.plaintextHex;
      expect(hex(opened.subarray(4, 4 + length))).toBe(expected);
      expect((envelope.length - 46) % record.padBlockSize).toBe(0);
    }
  });
});
