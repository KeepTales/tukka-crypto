/**
 * Writes vectors/v1.json: fixed inputs and the outputs this package must always
 * produce for them. The same file is checked on Android and iOS, which proves a
 * block sealed on one platform opens on another. Regenerating it is a format
 * change and needs a new ADR.
 */
import { writeFileSync } from 'node:fs';
import sodium from 'libsodium-wrappers-sumo';
import { createCrypto, KDF_PARAMS_DEFAULT } from '../src';
import { counterBytes, hex } from '../test/helpers';

await sodium.ready;
const crypto = createCrypto(sodium, { randomBytes: counterBytes() });
const utf8 = (text: string) => new TextEncoder().encode(text);

const password = 'correct horse battery staple';
const salt = crypto.generateSalt();
const recoveryCode = crypto.generateRecoveryCode();
const accountKey = crypto.generateAccountKey();
const master = crypto.deriveMasterKey(password, salt, KDF_PARAMS_DEFAULT);
const wrapA = crypto.deriveWrapKeyA(master, recoveryCode);
const wrapB = crypto.deriveWrapKeyB(recoveryCode);
const { syncKey, contentKey, idKey } = crypto.deriveAccountSubkeys(accountKey);
const recordLink = 'https://voorbeeldkrant.nl/artikel/waddenzee-warmer';
const plaintext = 'Slow reading, safely kept. — 日本語';

// A whole account made in one step, with the account id bound into both packages
// (ADR 0014). Uses its own counter so the values above stay exactly as they were.
const accountId = '6f1d2c3b-4a59-4e68-8f7a-0b1c2d3e4f50';
const account = createCrypto(sodium, { randomBytes: counterBytes() }).createAccountKeys({
  accountId,
  password,
});

// A change set and an article block as the sync layer seals them (ADR 0018). Own
// counter, so every value above stays exactly as it was.
const records = createCrypto(sodium, { randomBytes: counterBytes() });
const deviceId = '9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a';
const changeId = '0b6e5c1a-3f2d-4c8b-9a7e-1d2c3b4a5f60';
const blobId = '3c2b1a09-8f7e-4d6c-b5a4-938271605f4e';
const recordIdValue = crypto.deriveRecordId(idKey, recordLink);
const changePlaintext = JSON.stringify({
  v: 1,
  entity: 'article',
  id: recordIdValue,
  hlc: `019a8b7c6d5e-0000-${deviceId}`,
  set: { url: recordLink, savedAt: 1763300000000, deleted: false },
});
const blobPlaintext = JSON.stringify({
  v: 1,
  type: 'article-body',
  articleId: recordIdValue,
  blocks: [
    { t: 'h', level: 2, c: [{ text: 'Warmer water' }] },
    { t: 'p', c: [{ text: 'Het wad wordt ' }, { text: 'sneller', i: true }, { text: ' warm.' }] },
  ],
});
const changeContext = `${accountId}/change/${changeId}`;

// A change set from the reading browser, with the optional field capturedIn (ADR 0018,
// addition of 17 November 2026). Own counter, so every value above stays as it was;
// it skips the 48 bytes the two records above used, so no nonce repeats under syncKey.
const capturedBytes = counterBytes();
capturedBytes(48);
const captured = createCrypto(sodium, { randomBytes: capturedBytes });
const capturedChangeId = '0b6e5c1a-3f2d-4c8b-9a7e-1d2c3b4a5f62';
const capturedPlaintext = JSON.stringify({
  v: 1,
  entity: 'article',
  id: recordIdValue,
  hlc: `019a8b7c6d5f-0000-${deviceId}`,
  set: { bodyId: blobId, readability: 'ready', capturedIn: 'browser' },
});
const capturedContext = `${accountId}/change/${capturedChangeId}`;
const blobContext = `${accountId}/blob/${blobId}`;

// Phase 2 (ADR 0027 and 0029): a tag, a tagging and a highlight change set, and an image
// block. Own counter that skips the 72 bytes the records above used, so no nonce repeats
// under syncKey or contentKey and every value above stays exactly as it was.
const phase2Bytes = counterBytes();
phase2Bytes(72);
const phase2 = createCrypto(sodium, { randomBytes: phase2Bytes });
const tagId = crypto.deriveRecordId(idKey, 'tag:klimaat');
const taggingId = crypto.deriveRecordId(idKey, `tagging:${recordIdValue}:${tagId}`);
const highlightId = '5e4d3c2b-1a09-4f8e-9d7c-6b5a49382716';
const tagChangeId = '0b6e5c1a-3f2d-4c8b-9a7e-1d2c3b4a5f63';
const taggingChangeId = '0b6e5c1a-3f2d-4c8b-9a7e-1d2c3b4a5f64';
const highlightChangeId = '0b6e5c1a-3f2d-4c8b-9a7e-1d2c3b4a5f65';
const imageBlobId = '3c2b1a09-8f7e-4d6c-b5a4-938271605f4f';
const tagPlaintext = JSON.stringify({
  v: 1,
  entity: 'tag',
  id: tagId,
  hlc: `019a8b7c6d60-0000-${deviceId}`,
  set: { name: 'Klimaat', color: 'green', deleted: false },
});
const taggingPlaintext = JSON.stringify({
  v: 1,
  entity: 'tagging',
  id: taggingId,
  hlc: `019a8b7c6d61-0000-${deviceId}`,
  set: { articleId: recordIdValue, tagId, on: true },
});
const highlightPlaintext = JSON.stringify({
  v: 1,
  entity: 'highlight',
  id: highlightId,
  hlc: `019a8b7c6d62-0000-${deviceId}`,
  set: {
    articleId: recordIdValue,
    anchor: { path: [1], start: 0, end: 13 },
    quote: 'Het wad wordt',
    note: 'Vergelijken met de Noordzee — 日本語',
    createdAt: 1763300000000,
    deleted: false,
  },
});
// The smallest JPEG-like bytes: start of image, a JFIF segment, end of image. The block
// format does not look inside; the text block that refers to it says it is an image.
const imageBytes = Uint8Array.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
  0x00, 0x01, 0x00, 0x00, 0xff, 0xd9,
]);
const sealPhase2Change = (changeId: string, text: string) => ({
  changeId,
  context: `${accountId}/change/${changeId}`,
  padBlockSize: 1024,
  plaintext: text,
  envelope: hex(
    phase2.seal({
      key: syncKey,
      keyId: 1,
      plaintext: utf8(text),
      context: utf8(`${accountId}/change/${changeId}`),
      padBlockSize: 1024,
    }),
  ),
});
const tagChangeSet = sealPhase2Change(tagChangeId, tagPlaintext);
const taggingChangeSet = sealPhase2Change(taggingChangeId, taggingPlaintext);
const highlightChangeSet = sealPhase2Change(highlightChangeId, highlightPlaintext);
// RSS (ADR 0041): a feed and a feed-entry change set. Own counter that skips the 168 bytes
// the records above used under syncKey and contentKey (records 0-47, captured 48-71,
// phase 2 72-167), so no nonce repeats and every value above stays exactly as it was.
const feedBytes = counterBytes();
feedBytes(168);
const feeds = createCrypto(sodium, { randomBytes: feedBytes });
const feedId = crypto.deriveRecordId(idKey, 'feed:https://lotbakt.example/feed');
const feedEntryId = crypto.deriveRecordId(
  idKey,
  `entry:${feedId}:https://lotbakt.example/p/zuurdesem`,
);
const feedChangeId = '0b6e5c1a-3f2d-4c8b-9a7e-1d2c3b4a5f67';
const feedEntryChangeId = '0b6e5c1a-3f2d-4c8b-9a7e-1d2c3b4a5f68';
const feedPlaintext = JSON.stringify({
  v: 1,
  entity: 'feed',
  id: feedId,
  hlc: `019a8b7c6d64-0000-${deviceId}`,
  set: {
    url: 'https://lotbakt.example/feed',
    title: 'Bakken met Lot',
    siteUrl: 'https://lotbakt.example/',
    clearedUntil: null,
    deleted: false,
  },
});
const feedEntryPlaintext = JSON.stringify({
  v: 1,
  entity: 'feed-entry',
  id: feedEntryId,
  hlc: `019a8b7c6d65-0000-${deviceId}`,
  set: { feedId, dismissed: true },
});
const sealFeedChange = (changeId: string, text: string) => ({
  changeId,
  context: `${accountId}/change/${changeId}`,
  padBlockSize: 1024,
  plaintext: text,
  envelope: hex(
    feeds.seal({
      key: syncKey,
      keyId: 1,
      plaintext: utf8(text),
      context: utf8(`${accountId}/change/${changeId}`),
      padBlockSize: 1024,
    }),
  ),
});
const feedChangeSet = sealFeedChange(feedChangeId, feedPlaintext);
const feedEntryChangeSet = sealFeedChange(feedEntryChangeId, feedEntryPlaintext);
const imageBlock = {
  blobId: imageBlobId,
  context: `${accountId}/blob/${imageBlobId}`,
  padBlockSize: 16384,
  plaintextHex: hex(imageBytes),
  envelope: hex(
    phase2.seal({
      key: contentKey,
      keyId: 1,
      plaintext: imageBytes,
      context: utf8(`${accountId}/blob/${imageBlobId}`),
      padBlockSize: 16384,
    }),
  ),
};

// X-Wing for linking a device (ADR 0033). These answers come from libsodium, not from the
// library this package uses, so the vector test and the self-test on the phone prove the
// two implementations agree. Fixed inputs of their own; nothing above changes.
const kemSecretKey = Uint8Array.from({ length: 32 }, (_, index) => 0x40 + index);
const kemEncapsulationSeed = Uint8Array.from({ length: 64 }, (_, index) => 0xbf - index);
const kemPair = sodium.crypto_kem_xwing_seed_keypair(kemSecretKey);
const kemSealed = sodium.crypto_kem_xwing_enc_deterministic(
  kemPair.publicKey,
  kemEncapsulationSeed,
);

// The whole link exchange (ADR 0033) on top of the X-Wing answers above: the QR text,
// the commitment and digits of the typed-code route, and the sealed payload. The
// encapsulation uses the fixed seed above, so the link key is the one libsodium's
// shared secret gives; the envelope nonce comes from a counter of its own, under a key
// that is used for nothing else.
const linkChannelId = '7d3c2b1a-0f9e-4d8c-b7a6-5f4e3d2c1b0a';
const linkNonce = Uint8Array.from({ length: 32 }, (_, index) => 0x80 + index);
const linkSeeds = [kemEncapsulationSeed, ...[counterBytes()(24)]];
const linkCrypto = createCrypto(sodium, {
  randomBytes: () => linkSeeds.shift() as Uint8Array,
});
const linkSealed = linkCrypto.linkEncapsulate(linkChannelId, kemPair.publicKey);
const linkPayload = {
  accountId,
  accountKey,
  keyGeneration: 1,
  email: 'lezer@voorbeeld.nl',
  recoveryCode,
};
const linkEnvelope = linkCrypto.sealLinkPayload(linkSealed.linkKey, linkChannelId, linkPayload);

// Key rotation (ADR 0038). Every value below is new and comes from counters of its own,
// under keys that nothing above uses: the account key of generation 2, its subkeys, the
// keyring key and the handover key. Every value above stays exactly as it was.
const rotationDeviceId = '2a3b4c5d-6e7f-4a8b-9c0d-1e2f3a4b5c6d';
const rotationDeviceSecret = Uint8Array.from({ length: 32 }, (_, index) => 0x60 + index);
const rotationDevicePublic = crypto.kemKeypairFromSecretKey(rotationDeviceSecret).publicKey;
const rotated = createCrypto(sodium, { randomBytes: counterBytes() }).rotateAccountKeys({
  accountId,
  password,
  keyGeneration: 1,
  accountKey,
  idKey,
  devices: [{ deviceId: rotationDeviceId, publicKey: rotationDevicePublic }],
});
const generation2 = crypto.deriveAccountSubkeys(rotated.accountKey);
const generation2Crypto = createCrypto(sodium, { randomBytes: counterBytes() });
const resealedChange = generation2Crypto.resealEnvelope({
  fromKey: syncKey,
  toKey: generation2.syncKey,
  toKeyId: 2,
  // The change set exactly as `records` sealed it first: a fresh counter gives the same
  // nonce, and the counter of `records` is not touched.
  envelope: createCrypto(sodium, { randomBytes: counterBytes() }).seal({
    key: syncKey,
    keyId: 1,
    plaintext: utf8(changePlaintext),
    context: utf8(changeContext),
    padBlockSize: 1024,
  }),
  context: utf8(changeContext),
  padBlockSize: 1024,
  version: 2,
});

// Format version 2 (vectors/v2.json): a change set, an article block and an image block
// under the keys of generation 2, from the same counter as the resealed change above, so
// no nonce repeats under those keys.
const v2ChangeId = '0b6e5c1a-3f2d-4c8b-9a7e-1d2c3b4a5f66';
const v2BlobId = '3c2b1a09-8f7e-4d6c-b5a4-938271605f50';
const v2ImageBlobId = '3c2b1a09-8f7e-4d6c-b5a4-938271605f51';
const v2ChangePlaintext = JSON.stringify({
  v: 1,
  entity: 'article',
  id: recordIdValue,
  hlc: `019a8b7c6d63-0000-${deviceId}`,
  set: { title: 'Warmer water', readability: 'ready' },
});
const sealV2 = (key: Uint8Array, context: string, plaintext: Uint8Array, padBlockSize: number) =>
  hex(
    generation2Crypto.seal({
      key,
      keyId: 2,
      plaintext,
      context: utf8(context),
      padBlockSize,
      version: 2,
    }),
  );
const vectorsV2 = {
  format: 2,
  note: 'Generated by packages/crypto/scripts/generate-vectors.ts. Do not edit by hand.',
  accountId,
  keyGeneration: 2,
  accountKey: hex(rotated.accountKey),
  syncKey: hex(generation2.syncKey),
  contentKey: hex(generation2.contentKey),
  changeSet: {
    changeId: v2ChangeId,
    context: `${accountId}/change/${v2ChangeId}`,
    padBlockSize: 1024,
    plaintext: v2ChangePlaintext,
    envelope: sealV2(
      generation2.syncKey,
      `${accountId}/change/${v2ChangeId}`,
      utf8(v2ChangePlaintext),
      1024,
    ),
  },
  articleBlock: {
    blobId: v2BlobId,
    context: `${accountId}/blob/${v2BlobId}`,
    padBlockSize: 16384,
    plaintext: blobPlaintext,
    envelope: sealV2(
      generation2.contentKey,
      `${accountId}/blob/${v2BlobId}`,
      utf8(blobPlaintext),
      16384,
    ),
  },
  imageBlock: {
    blobId: v2ImageBlobId,
    context: `${accountId}/blob/${v2ImageBlobId}`,
    padBlockSize: 16384,
    plaintextHex: hex(imageBytes),
    envelope: sealV2(
      generation2.contentKey,
      `${accountId}/blob/${v2ImageBlobId}`,
      imageBytes,
      16384,
    ),
  },
};

const vectors = {
  format: 1,
  note: 'Generated by packages/crypto/scripts/generate-vectors.ts. Do not edit by hand.',
  kdfParams: KDF_PARAMS_DEFAULT,
  password,
  salt: hex(salt),
  recoveryCode: hex(recoveryCode),
  recoveryCodeFormatted: crypto.formatRecoveryCode(recoveryCode),
  accountKey: hex(accountKey),
  masterKey: hex(master),
  authKey: hex(crypto.deriveAuthKey(master)),
  wrapKeyA: hex(wrapA),
  wrapKeyB: hex(wrapB),
  // ADR 0025: proof of the recovery code during recovery. No randomness, so every
  // value above stays as it was.
  recoveryKey: hex(crypto.deriveRecoveryKey(recoveryCode)),
  syncKey: hex(syncKey),
  contentKey: hex(contentKey),
  idKey: hex(idKey),
  recordId: {
    link: recordLink,
    id: crypto.deriveRecordId(idKey, recordLink),
  },
  packageA: hex(
    crypto.seal({ key: wrapA, keyId: 1, plaintext: accountKey, context: utf8('acct/wrap-a') }),
  ),
  packageB: hex(
    crypto.seal({ key: wrapB, keyId: 1, plaintext: accountKey, context: utf8('acct/wrap-b') }),
  ),
  account: {
    accountId,
    wrappedKeyA: hex(account.wrappedKeyA),
    wrappedKeyB: hex(account.wrappedKeyB),
  },
  changeSet: {
    changeId,
    context: changeContext,
    padBlockSize: 1024,
    plaintext: changePlaintext,
    envelope: hex(
      records.seal({
        key: syncKey,
        keyId: 1,
        plaintext: utf8(changePlaintext),
        context: utf8(changeContext),
        padBlockSize: 1024,
      }),
    ),
  },
  articleBlock: {
    blobId,
    context: blobContext,
    padBlockSize: 16384,
    plaintext: blobPlaintext,
    envelope: hex(
      records.seal({
        key: contentKey,
        keyId: 1,
        plaintext: utf8(blobPlaintext),
        context: utf8(blobContext),
        padBlockSize: 16384,
      }),
    ),
  },
  serverHash: {
    authKey: hex(crypto.hashSecret('auth-key', crypto.deriveAuthKey(master))),
    recoveryKey: hex(crypto.hashSecret('recovery-key', crypto.deriveRecoveryKey(recoveryCode))),
  },
  sealed: {
    keyId: 7,
    context: 'acct/blob/42',
    padBlockSize: 256,
    plaintext,
    envelope: hex(
      crypto.seal({
        key: contentKey,
        keyId: 7,
        plaintext: utf8(plaintext),
        context: utf8('acct/blob/42'),
        padBlockSize: 256,
      }),
    ),
  },
  capturedChangeSet: {
    changeId: capturedChangeId,
    context: capturedContext,
    padBlockSize: 1024,
    plaintext: capturedPlaintext,
    envelope: hex(
      captured.seal({
        key: syncKey,
        keyId: 1,
        plaintext: utf8(capturedPlaintext),
        context: utf8(capturedContext),
        padBlockSize: 1024,
      }),
    ),
  },
  tagChangeSet,
  taggingChangeSet,
  highlightChangeSet,
  imageBlock,
  feedChangeSet,
  feedEntryChangeSet,
  linkKem: {
    secretKey: hex(kemSecretKey),
    publicKey: hex(kemPair.publicKey),
    encapsulationSeed: hex(kemEncapsulationSeed),
    ciphertext: hex(kemSealed.ciphertext),
    sharedSecret: hex(kemSealed.sharedSecret),
  },
  linkPackage: {
    channelId: linkChannelId,
    qr: crypto.formatLinkQr(linkChannelId, kemPair.publicKey),
    nonce: hex(linkNonce),
    commitment: hex(crypto.linkCommitment(linkNonce)),
    digits: crypto.linkCheckDigits(kemPair.publicKey, linkSealed.kemCiphertext, linkNonce),
    linkKey: hex(linkSealed.linkKey),
    payload: {
      accountId,
      accountKey: hex(accountKey),
      keyGeneration: 1,
      email: linkPayload.email,
      recoveryCode: hex(recoveryCode),
    },
    envelope: hex(linkEnvelope),
  },
  rotatedAccount: {
    accountId,
    keyGeneration: rotated.keyGeneration,
    accountKey: hex(rotated.accountKey),
    recoveryCode: hex(rotated.recoveryCode),
    salt: hex(rotated.salt),
    authKey: hex(rotated.authKey),
    wrapKeyB: hex(crypto.deriveWrapKeyB(rotated.recoveryCode)),
    recoveryKey: hex(rotated.recoveryKey),
    wrappedKeyA: hex(rotated.wrappedKeyA),
    wrappedKeyB: hex(rotated.wrappedKeyB),
  },
  keyring: {
    accountId,
    generation: 2,
    accountKey: hex(rotated.accountKey),
    idKey: hex(idKey),
    previous: { generation: 1, accountKey: hex(accountKey) },
    envelope: hex(rotated.keyring),
  },
  handover: {
    accountId,
    deviceId: rotationDeviceId,
    secretKey: hex(rotationDeviceSecret),
    publicKey: hex(rotationDevicePublic),
    payload: {
      accountKey: hex(rotated.accountKey),
      keyGeneration: 2,
      recoveryCode: hex(rotated.recoveryCode),
    },
    handover: hex((rotated.handovers[0] as { handover: Uint8Array }).handover),
  },
  resealedChange: {
    changeId,
    context: changeContext,
    padBlockSize: 1024,
    fromKeyId: 1,
    toKeyId: 2,
    version: 2,
    plaintext: changePlaintext,
    envelope: hex(resealedChange),
  },
};

writeFileSync(
  new URL('../vectors/v1.json', import.meta.url),
  `${JSON.stringify(vectors, null, 2)}\n`,
);
writeFileSync(
  new URL('../vectors/v2.json', import.meta.url),
  `${JSON.stringify(vectorsV2, null, 2)}\n`,
);
console.log('Wrote vectors/v1.json and vectors/v2.json');
