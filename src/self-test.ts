import { fromHex, toHex, utf8 } from './bytes';
import { createCrypto } from './index';
import type { KdfParams } from './keys';
import type { SodiumLike } from './sodium';
import recorded from '../vectors/v1.json';
import recordedV2 from '../vectors/v2.json';

/** The shape of vectors/v1.json. */
export interface SelfTestVectors {
  kdfParams: KdfParams;
  password: string;
  salt: string;
  recoveryCode: string;
  recoveryCodeFormatted: string;
  accountKey: string;
  masterKey: string;
  authKey: string;
  wrapKeyA: string;
  wrapKeyB: string;
  recoveryKey: string;
  syncKey: string;
  contentKey: string;
  idKey: string;
  recordId: {
    link: string;
    id: string;
  };
  packageA: string;
  packageB: string;
  account: {
    accountId: string;
    wrappedKeyA: string;
    wrappedKeyB: string;
  };
  changeSet: SealedRecord & { changeId: string };
  articleBlock: SealedRecord & { blobId: string };
  /** A change set with the optional field capturedIn (ADR 0018, addition). */
  capturedChangeSet: SealedRecord & { changeId: string };
  /** Phase 2 record types (ADR 0027). */
  tagChangeSet: SealedRecord & { changeId: string };
  taggingChangeSet: SealedRecord & { changeId: string };
  highlightChangeSet: SealedRecord & { changeId: string };
  feedChangeSet: SealedRecord & { changeId: string };
  feedEntryChangeSet: SealedRecord & { changeId: string };
  /** An image as its own block (ADR 0029); the plaintext is bytes, written as hex. */
  imageBlock: Omit<SealedRecord, 'plaintext'> & { blobId: string; plaintextHex: string };
  /** X-Wing known answers from libsodium (ADR 0033). */
  linkKem: {
    secretKey: string;
    publicKey: string;
    encapsulationSeed: string;
    ciphertext: string;
    sharedSecret: string;
  };
  /** The link exchange on top of linkKem (ADR 0033). */
  linkPackage: {
    channelId: string;
    qr: string;
    nonce: string;
    commitment: string;
    digits: string;
    linkKey: string;
    payload: {
      accountId: string;
      accountKey: string;
      keyGeneration: number;
      email: string;
      recoveryCode: string;
    };
    envelope: string;
  };
  serverHash: {
    authKey: string;
  };
  /** Generation 2 of the account above, made by a rotation (ADR 0038). */
  rotatedAccount: {
    accountId: string;
    keyGeneration: number;
    accountKey: string;
    recoveryCode: string;
    salt: string;
    authKey: string;
    wrapKeyB: string;
    recoveryKey: string;
    wrappedKeyA: string;
    wrappedKeyB: string;
  };
  /** The keyring of generation 2, with the id key and the previous account key. */
  keyring: {
    accountId: string;
    generation: number;
    accountKey: string;
    idKey: string;
    previous: { generation: number; accountKey: string };
    envelope: string;
  };
  /** The handover package of one remaining device (ADR 0038). */
  handover: {
    accountId: string;
    deviceId: string;
    secretKey: string;
    publicKey: string;
    payload: { accountKey: string; keyGeneration: number; recoveryCode: string };
    handover: string;
  };
  /** The change set above, resealed in place under generation 2 and version 2. */
  resealedChange: SealedRecord & {
    changeId: string;
    fromKeyId: number;
    toKeyId: number;
    version: number;
  };
  sealed: {
    keyId: number;
    context: string;
    padBlockSize: number;
    plaintext: string;
    envelope: string;
  };
}

/** The shape of vectors/v2.json: records in envelope version 2 (ADR 0038). */
export interface SelfTestVectorsV2 {
  accountId: string;
  keyGeneration: number;
  accountKey: string;
  syncKey: string;
  contentKey: string;
  changeSet: SealedRecord & { changeId: string };
  articleBlock: SealedRecord & { blobId: string };
  imageBlock: Omit<SealedRecord, 'plaintext'> & { blobId: string; plaintextHex: string };
}

/** A record sealed as the sync layer does (ADR 0018). */
export interface SealedRecord {
  context: string;
  padBlockSize: number;
  plaintext: string;
  envelope: string;
}

export interface SelfTestResult {
  name: string;
  ok: boolean;
  /** Error message when the check threw. Never contains key material. */
  detail?: string;
}

/** The recorded known answers for format v1. */
export const VECTORS_V1: SelfTestVectors = recorded;
/** The recorded known answers for envelope version 2. */
export const VECTORS_V2: SelfTestVectorsV2 = recordedV2 as SelfTestVectorsV2;

/**
 * Checks that this platform's crypto library gives exactly the recorded answers and
 * can open blocks sealed elsewhere. Run on every new platform and library version
 * (ADR 0007); a failure means data would not be readable across devices.
 */
export function runSelfTest(
  sodium: SodiumLike,
  vectors: SelfTestVectors = VECTORS_V1,
  vectorsV2: SelfTestVectorsV2 = VECTORS_V2,
): SelfTestResult[] {
  const crypto = createCrypto(sodium);
  const recoveryCode = fromHex(vectors.recoveryCode);
  const accountKey = fromHex(vectors.accountKey);
  const master = () =>
    crypto.deriveMasterKey(vectors.password, fromHex(vectors.salt), vectors.kdfParams);
  const opens = (key: string, envelope: string, context: string, expected: string) =>
    toHex(
      crypto.open({ key: fromHex(key), envelope: fromHex(envelope), context: utf8(context) }),
    ) === expected;

  const opensRecord = (key: string, record: SealedRecord) =>
    opensBytes(key, { ...record, plaintextHex: toHex(utf8(record.plaintext)) });
  const opensBytes = (
    key: string,
    record: Omit<SealedRecord, 'plaintext'> & { plaintextHex: string },
  ) => {
    const envelope = fromHex(record.envelope);
    const opened = crypto.open({
      key: fromHex(key),
      envelope,
      context: utf8(record.context),
      padded: true,
    });
    // The ciphertext length must be a whole number of padding blocks plus overhead.
    const overhead = 6 + 24 + 16;
    return (
      toHex(opened) === record.plaintextHex &&
      (envelope.length - overhead) % record.padBlockSize === 0
    );
  };

  const checks: [string, () => boolean][] = [
    ['Argon2id master key', () => toHex(master()) === vectors.masterKey],
    ['Auth key', () => toHex(crypto.deriveAuthKey(fromHex(vectors.masterKey))) === vectors.authKey],
    [
      'Wrap key A',
      () =>
        toHex(crypto.deriveWrapKeyA(fromHex(vectors.masterKey), recoveryCode)) === vectors.wrapKeyA,
    ],
    ['Wrap key B', () => toHex(crypto.deriveWrapKeyB(recoveryCode)) === vectors.wrapKeyB],
    ['Recovery key', () => toHex(crypto.deriveRecoveryKey(recoveryCode)) === vectors.recoveryKey],
    [
      'Account subkeys',
      () => {
        const { syncKey, contentKey, idKey } = crypto.deriveAccountSubkeys(accountKey);
        return (
          toHex(syncKey) === vectors.syncKey &&
          toHex(contentKey) === vectors.contentKey &&
          toHex(idKey) === vectors.idKey
        );
      },
    ],
    [
      'Record id',
      () =>
        crypto.deriveRecordId(fromHex(vectors.idKey), vectors.recordId.link) ===
        vectors.recordId.id,
    ],
    [
      'Recovery code text',
      () =>
        crypto.formatRecoveryCode(recoveryCode) === vectors.recoveryCodeFormatted &&
        toHex(crypto.parseRecoveryCode(vectors.recoveryCodeFormatted)) === vectors.recoveryCode,
    ],
    [
      'Open package A',
      () => opens(vectors.wrapKeyA, vectors.packageA, 'acct/wrap-a', vectors.accountKey),
    ],
    [
      'Open package B',
      () => opens(vectors.wrapKeyB, vectors.packageB, 'acct/wrap-b', vectors.accountKey),
    ],
    [
      'Open account package A',
      () =>
        toHex(
          crypto.open({
            key: fromHex(vectors.wrapKeyA),
            envelope: fromHex(vectors.account.wrappedKeyA),
            context: crypto.wrapContext(vectors.account.accountId, 'a'),
          }),
        ) === vectors.accountKey,
    ],
    [
      'Open account package B',
      () =>
        toHex(
          crypto.open({
            key: fromHex(vectors.wrapKeyB),
            envelope: fromHex(vectors.account.wrappedKeyB),
            context: crypto.wrapContext(vectors.account.accountId, 'b'),
          }),
        ) === vectors.accountKey,
    ],
    [
      'Server hash',
      () =>
        toHex(crypto.hashSecret('auth-key', fromHex(vectors.authKey))) ===
        vectors.serverHash.authKey,
    ],
    [
      'Open padded content',
      () => {
        const { sealed } = vectors;
        const opened = crypto.open({
          key: fromHex(vectors.contentKey),
          envelope: fromHex(sealed.envelope),
          context: utf8(sealed.context),
          padded: true,
        });
        return toHex(opened) === toHex(utf8(sealed.plaintext));
      },
    ],
    ['Open change set', () => opensRecord(vectors.syncKey, vectors.changeSet)],
    ['Open article block', () => opensRecord(vectors.contentKey, vectors.articleBlock)],
    [
      'Open phase 2 change sets',
      () =>
        [vectors.tagChangeSet, vectors.taggingChangeSet, vectors.highlightChangeSet].every(
          (record) => opensRecord(vectors.syncKey, record),
        ),
    ],
    ['Open image block', () => opensBytes(vectors.contentKey, vectors.imageBlock)],
    [
      'Open RSS change sets',
      () =>
        [vectors.feedChangeSet, vectors.feedEntryChangeSet].every((record) =>
          opensRecord(vectors.syncKey, record),
        ),
    ],
    [
      'Seal and open with fresh randomness',
      () => {
        const key = crypto.generateAccountKey();
        const input = { key, keyId: 1, plaintext: utf8('round trip'), context: utf8('self-test') };
        const first = crypto.seal(input);
        const second = crypto.seal(input);
        return (
          toHex(first) !== toHex(second) &&
          toHex(crypto.open({ key, envelope: first, context: input.context })) ===
            toHex(input.plaintext)
        );
      },
    ],
    [
      'Altered data is rejected',
      () => {
        const envelope = fromHex(vectors.packageA);
        const view = new DataView(envelope.buffer);
        const last = envelope.length - 1;
        view.setUint8(last, view.getUint8(last) ^ 1);
        try {
          crypto.open({ key: fromHex(vectors.wrapKeyA), envelope, context: utf8('acct/wrap-a') });
        } catch {
          return true;
        }
        return false;
      },
    ],
    [
      'X-Wing public key',
      () =>
        toHex(crypto.kemKeypairFromSecretKey(fromHex(vectors.linkKem.secretKey)).publicKey) ===
        vectors.linkKem.publicKey,
    ],
    [
      'X-Wing encapsulation',
      () => {
        const fixed = createCrypto(sodium, {
          randomBytes: () => fromHex(vectors.linkKem.encapsulationSeed),
        });
        const sealed = fixed.kemEncapsulate(fromHex(vectors.linkKem.publicKey));
        return (
          toHex(sealed.ciphertext) === vectors.linkKem.ciphertext &&
          toHex(sealed.sharedSecret) === vectors.linkKem.sharedSecret
        );
      },
    ],
    [
      'Link code and check digits',
      () => {
        const link = vectors.linkPackage;
        const publicKey = fromHex(vectors.linkKem.publicKey);
        const scanned = crypto.parseLinkQr(link.qr);
        return (
          crypto.formatLinkQr(link.channelId, publicKey) === link.qr &&
          scanned.channelId === link.channelId &&
          crypto.matchesLinkFingerprint(scanned.fingerprint, publicKey) &&
          toHex(crypto.linkCommitment(fromHex(link.nonce))) === link.commitment &&
          crypto.linkCheckDigits(
            publicKey,
            fromHex(vectors.linkKem.ciphertext),
            fromHex(link.nonce),
          ) === link.digits
        );
      },
    ],
    [
      'Link payload',
      () => {
        const link = vectors.linkPackage;
        const linkKey = crypto.linkDecapsulate(
          link.channelId,
          fromHex(vectors.linkKem.ciphertext),
          fromHex(vectors.linkKem.secretKey),
        );
        const opened = crypto.openLinkPayload(linkKey, link.channelId, fromHex(link.envelope));
        return (
          toHex(linkKey) === link.linkKey &&
          opened.accountId === link.payload.accountId &&
          toHex(opened.accountKey) === link.payload.accountKey &&
          opened.keyGeneration === link.payload.keyGeneration &&
          opened.email === link.payload.email &&
          toHex(opened.recoveryCode) === link.payload.recoveryCode
        );
      },
    ],
    [
      'Rotated account: package B and recovery key',
      () => {
        const rotated = vectors.rotatedAccount;
        const code = fromHex(rotated.recoveryCode);
        return (
          rotated.keyGeneration === 2 &&
          toHex(crypto.deriveWrapKeyB(code)) === rotated.wrapKeyB &&
          toHex(crypto.deriveRecoveryKey(code)) === rotated.recoveryKey &&
          crypto.readKeyId(fromHex(rotated.wrappedKeyB)) === 2 &&
          toHex(
            crypto.open({
              key: fromHex(rotated.wrapKeyB),
              envelope: fromHex(rotated.wrappedKeyB),
              context: crypto.wrapContext(rotated.accountId, 'b'),
            }),
          ) === rotated.accountKey
        );
      },
    ],
    [
      'Keyring',
      () => {
        const ring = vectors.keyring;
        const opened = crypto.openKeyring({
          accountId: ring.accountId,
          accountKey: fromHex(ring.accountKey),
          envelope: fromHex(ring.envelope),
        });
        return (
          opened.generation === ring.generation &&
          toHex(opened.idKey) === ring.idKey &&
          opened.previous?.generation === ring.previous.generation &&
          toHex(opened.previous.accountKey) === ring.previous.accountKey
        );
      },
    ],
    [
      'Handover package',
      () => {
        const handover = vectors.handover;
        const opened = crypto.openHandover({
          accountId: handover.accountId,
          deviceId: handover.deviceId,
          secretKey: fromHex(handover.secretKey),
          handover: fromHex(handover.handover),
        });
        return (
          toHex(crypto.kemKeypairFromSecretKey(fromHex(handover.secretKey)).publicKey) ===
            handover.publicKey &&
          toHex(opened.accountKey) === handover.payload.accountKey &&
          opened.keyGeneration === handover.payload.keyGeneration &&
          toHex(opened.recoveryCode) === handover.payload.recoveryCode
        );
      },
    ],
    [
      'Resealed change set',
      () => {
        const record = vectors.resealedChange;
        const envelope = fromHex(record.envelope);
        const syncKey2 = crypto.deriveAccountSubkeys(
          fromHex(vectors.rotatedAccount.accountKey),
        ).syncKey;
        return (
          crypto.readEnvelopeVersion(envelope) === record.version &&
          crypto.readKeyId(envelope) === record.toKeyId &&
          opensRecord(toHex(syncKey2), record)
        );
      },
    ],
    [
      'Open version 2 records',
      () => {
        const v2 = vectorsV2;
        const { syncKey, contentKey } = crypto.deriveAccountSubkeys(fromHex(v2.accountKey));
        const all = [v2.changeSet.envelope, v2.articleBlock.envelope, v2.imageBlock.envelope];
        return (
          toHex(syncKey) === v2.syncKey &&
          toHex(contentKey) === v2.contentKey &&
          all.every(
            (envelope) =>
              crypto.readEnvelopeVersion(fromHex(envelope)) === 2 &&
              crypto.readKeyId(fromHex(envelope)) === v2.keyGeneration,
          ) &&
          opensRecord(v2.syncKey, v2.changeSet) &&
          opensRecord(v2.contentKey, v2.articleBlock) &&
          opensBytes(v2.contentKey, v2.imageBlock)
        );
      },
    ],
    [
      'X-Wing decapsulation',
      () =>
        toHex(
          crypto.kemDecapsulate(
            fromHex(vectors.linkKem.ciphertext),
            fromHex(vectors.linkKem.secretKey),
          ),
        ) === vectors.linkKem.sharedSecret,
    ],
  ];

  return checks.map(([name, check]) => {
    try {
      return { name, ok: check() };
    } catch (error) {
      return { name, ok: false, detail: error instanceof Error ? error.message : 'Unknown error' };
    }
  });
}
