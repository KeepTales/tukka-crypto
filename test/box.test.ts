/** Linking a browser (ADR 0070): the code, the digits and the package without an account key. */
import { describe, expect, it } from 'vitest';
import {
  BOX_COMMITMENT_BYTES,
  BOX_FINGERPRINT_BYTES,
  BOX_NONCE_BYTES,
  CryptoError,
  KEM_PUBLIC_KEY_BYTES,
  type BoxPayload,
} from '../src';
import { BOX_PACKAGE_PAD_BYTES } from '../src/box';
import vectors from '../vectors/inbox-v1.json';
import { fromHex, hex, testCrypto } from './helpers';

const CHANNEL = '8e4d3c2b-1a0f-4e9d-8c7b-6a5f4e3d2c1b';
const OTHER_CHANNEL = '8e4d3c2b-1a0f-4e9d-8c7b-6a5f4e3d2c1c';
const ACCOUNT = '6f1d2c3b-4a59-4e68-8f7a-0b1c2d3e4f50';
const utf8 = (text: string) => new TextEncoder().encode(text);

describe('linking a browser', async () => {
  const crypto = await testCrypto();
  const pair = crypto.generateKemKeypair();
  const accountKey = crypto.generateAccountKey();
  const recoveryCode = crypto.generateRecoveryCode();
  const payload: BoxPayload = {
    accountId: ACCOUNT,
    keyGeneration: 3,
    inboxPublicKey: crypto.deriveInboxKeypair(accountKey).publicKey,
    browserSecret: crypto.generateBrowserSecret(),
  };
  const code = (work: () => unknown) => {
    try {
      work();
    } catch (error) {
      return error instanceof CryptoError ? error.code : 'other';
    }
    return 'none';
  };
  const exchange = () => {
    const sent = crypto.boxEncapsulate(CHANNEL, pair.publicKey);
    return {
      ...sent,
      received: crypto.boxDecapsulate(CHANNEL, sent.kemCiphertext, pair.secretKey),
    };
  };
  /** A package with arbitrary contents, sealed the way a browser package is. */
  const sealRaw = (boxKey: Uint8Array, contents: string | Uint8Array) =>
    crypto.seal({
      key: boxKey,
      keyId: 0,
      plaintext: typeof contents === 'string' ? utf8(contents) : contents,
      context: utf8(`${CHANNEL}/box`),
      padBlockSize: BOX_PACKAGE_PAD_BYTES,
    });

  it('gives the recorded answers', () => {
    const known = vectors.box;
    const browserPair = crypto.kemKeypairFromSecretKey(fromHex(known.secretKey));
    expect(hex(browserPair.publicKey)).toBe(known.publicKey);
    expect(crypto.formatBoxQr(known.channelId, browserPair.publicKey)).toBe(known.qr);
    expect(hex(crypto.boxCommitment(fromHex(known.nonce)))).toBe(known.commitment);
    const kemCiphertext = fromHex(known.kemCiphertext);
    expect(crypto.boxCheckDigits(browserPair.publicKey, kemCiphertext, fromHex(known.nonce))).toBe(
      known.digits,
    );
    const boxKey = crypto.boxDecapsulate(known.channelId, kemCiphertext, browserPair.secretKey);
    expect(hex(boxKey)).toBe(known.boxKey);
    const opened = crypto.openBoxPayload(boxKey, known.channelId, fromHex(known.envelope));
    expect(opened.accountId).toBe(vectors.accountId);
    expect(opened.keyGeneration).toBe(vectors.keyGeneration);
    expect(hex(opened.inboxPublicKey)).toBe(vectors.inbox.publicKey);
    expect(hex(opened.browserSecret)).toBe(vectors.browserSecret);
  });

  it('carries the channel and the fingerprint in a code of its own kind', () => {
    const text = crypto.formatBoxQr(CHANNEL, pair.publicKey);
    expect(text).toMatch(/^tukka:box\/1\/[0-9A-HJKMNP-TV-Z]{26}\/[0-9A-HJKMNP-TV-Z]{52}$/);
    const scanned = crypto.parseBoxQr(text);
    expect(scanned.channelId).toBe(CHANNEL);
    expect(scanned.fingerprint).toHaveLength(BOX_FINGERPRINT_BYTES);
    expect(crypto.matchesBoxFingerprint(scanned.fingerprint, pair.publicKey)).toBe(true);
    const other = crypto.generateKemKeypair();
    expect(crypto.matchesBoxFingerprint(scanned.fingerprint, other.publicKey)).toBe(false);
    expect(crypto.matchesBoxFingerprint(scanned.fingerprint, pair.publicKey.subarray(1))).toBe(
      false,
    );
    expect(crypto.matchesBoxFingerprint(scanned.fingerprint.subarray(1), pair.publicKey)).toBe(
      false,
    );
  });

  it('reads nothing but a browser code', () => {
    const text = crypto.formatBoxQr(CHANNEL, pair.publicKey);
    const wrong = [
      '',
      'https://readtukka.com',
      text.replace('tukka:box/1/', 'tukka:box/2/'),
      `${text}/EXTRA`,
      text.slice(0, -1),
      text.replace(/.$/, 'U'),
      text.replace(/.$/, text.endsWith('1') ? '2' : '1'),
      text.replace(/\/[^/]+$/, ''),
    ];
    for (const candidate of wrong) {
      expect(code(() => crypto.parseBoxQr(candidate))).toBe('malformed');
    }
  });

  it('never takes a code for a device as a code for a browser, or the other way', () => {
    const forDevice = crypto.formatLinkQr(CHANNEL, pair.publicKey);
    const forBrowser = crypto.formatBoxQr(CHANNEL, pair.publicKey);
    expect(code(() => crypto.parseBoxQr(forDevice))).toBe('malformed');
    expect(code(() => crypto.parseLinkQr(forBrowser))).toBe('malformed');
    // Even with the prefix swapped by hand, the fingerprints are of different kinds.
    const swapped = crypto.parseLinkQr(forBrowser.replace('tukka:box/1/', 'tukka:link/1/'));
    expect(crypto.matchesLinkFingerprint(swapped.fingerprint, pair.publicKey)).toBe(false);
    const back = crypto.parseBoxQr(forDevice.replace('tukka:link/1/', 'tukka:box/1/'));
    expect(crypto.matchesBoxFingerprint(back.fingerprint, pair.publicKey)).toBe(false);
  });

  it('has a commitment and digits of its own kind for the typed code', () => {
    const nonce = crypto.generateBoxNonce();
    expect(nonce).toHaveLength(BOX_NONCE_BYTES);
    const commitment = crypto.boxCommitment(nonce);
    expect(commitment).toHaveLength(BOX_COMMITMENT_BYTES);
    expect(crypto.matchesBoxCommitment(commitment, nonce)).toBe(true);
    expect(crypto.matchesBoxCommitment(commitment, crypto.generateBoxNonce())).toBe(false);
    expect(crypto.matchesBoxCommitment(commitment, nonce.subarray(1))).toBe(false);
    expect(crypto.matchesLinkCommitment(commitment, nonce)).toBe(false);
    expect(hex(crypto.linkCommitment(nonce))).not.toBe(hex(commitment));

    const { kemCiphertext } = crypto.boxEncapsulate(CHANNEL, pair.publicKey);
    const digits = crypto.boxCheckDigits(pair.publicKey, kemCiphertext, nonce);
    expect(digits).toMatch(/^\d{6}$/);
    expect(crypto.boxCheckDigits(pair.publicKey, kemCiphertext, nonce)).toBe(digits);
    // Six digits can collide by chance; the hashes behind them are what must differ.
    const other = crypto.generateKemKeypair();
    const seen = new Set(
      Array.from({ length: 8 }, () =>
        crypto.boxCheckDigits(other.publicKey, kemCiphertext, crypto.generateBoxNonce()),
      ),
    );
    expect(seen.size).toBeGreaterThan(1);
  });

  it('gives both sides the same key, and not the key for linking a device', () => {
    const { boxKey, received, kemCiphertext } = exchange();
    expect(hex(received)).toBe(hex(boxKey));
    expect(hex(crypto.boxDecapsulate(OTHER_CHANNEL, kemCiphertext, pair.secretKey))).not.toBe(
      hex(boxKey),
    );
    expect(hex(crypto.linkDecapsulate(CHANNEL, kemCiphertext, pair.secretKey))).not.toBe(
      hex(boxKey),
    );
  });

  it('hands over the inbox key and the browser secret', () => {
    const { boxKey, received } = exchange();
    const envelope = crypto.sealBoxPayload(boxKey, CHANNEL, payload);
    expect(envelope).toHaveLength(46 + BOX_PACKAGE_PAD_BYTES);
    const opened = crypto.openBoxPayload(received, CHANNEL, envelope);
    expect(opened.accountId).toBe(ACCOUNT);
    expect(opened.keyGeneration).toBe(3);
    expect(opened.inboxPublicKey).toHaveLength(KEM_PUBLIC_KEY_BYTES);
    expect(hex(opened.inboxPublicKey)).toBe(hex(payload.inboxPublicKey));
    expect(hex(opened.browserSecret)).toBe(hex(payload.browserSecret));
  });

  it('never puts an account key, a recovery code or an address in the package', () => {
    const { boxKey } = exchange();
    // A caller that passes more than a browser may have: none of it is written.
    const tooMuch = { ...payload, accountKey, recoveryCode, email: 'lezer@voorbeeld.nl' };
    const envelope = crypto.sealBoxPayload(boxKey, CHANNEL, tooMuch);
    const plaintext = new TextDecoder().decode(
      crypto.open({ key: boxKey, envelope, context: utf8(`${CHANNEL}/box`), padded: true }),
    );
    expect(Object.keys(JSON.parse(plaintext) as object).sort()).toEqual(
      ['accountId', 'browserSecret', 'inboxPublicKey', 'keyGeneration', 'kind', 'v'].sort(),
    );
    const subkeys = crypto.deriveAccountSubkeys(accountKey);
    const inboxSecret = crypto.deriveInboxKeypair(accountKey).secretKey;
    const secrets = [
      accountKey,
      recoveryCode,
      subkeys.syncKey,
      subkeys.contentKey,
      subkeys.idKey,
      inboxSecret,
    ];
    for (const secret of secrets) expect(plaintext).not.toContain(hex(secret));
    expect(plaintext).not.toContain('voorbeeld.nl');
  });

  it('refuses a package that holds anything a browser package does not have', () => {
    const { boxKey } = exchange();
    const good = {
      v: 1,
      kind: 'box',
      accountId: ACCOUNT,
      keyGeneration: 3,
      inboxPublicKey: hex(payload.inboxPublicKey),
      browserSecret: hex(payload.browserSecret),
    };
    expect(
      crypto.openBoxPayload(boxKey, CHANNEL, sealRaw(boxKey, JSON.stringify(good))).accountId,
    ).toBe(ACCOUNT);
    const wrong: unknown[] = [
      { ...good, accountKey: hex(accountKey) },
      { ...good, recoveryCode: hex(recoveryCode) },
      { ...good, v: 2 },
      { ...good, kind: 'link' },
      { ...good, accountId: 7 },
      { ...good, accountId: 'not-an-id' },
      { ...good, keyGeneration: '3' },
      { ...good, keyGeneration: 1.5 },
      { ...good, keyGeneration: 0 },
      { ...good, inboxPublicKey: hex(payload.inboxPublicKey).slice(2) },
      { ...good, inboxPublicKey: 5 },
      { ...good, browserSecret: hex(payload.browserSecret).toUpperCase() },
      [good],
      'box',
      null,
    ];
    for (const contents of wrong) {
      const envelope = sealRaw(boxKey, JSON.stringify(contents));
      expect(code(() => crypto.openBoxPayload(boxKey, CHANNEL, envelope))).toBe('malformed');
    }
    expect(code(() => crypto.openBoxPayload(boxKey, CHANNEL, sealRaw(boxKey, '{"v":1')))).toBe(
      'malformed',
    );
    const notText = sealRaw(boxKey, Uint8Array.of(0xff, 0xfe, 0xfd));
    expect(code(() => crypto.openBoxPayload(boxKey, CHANNEL, notText))).toBe('malformed');
  });

  it('never opens a package for a device as a package for a browser, or the other way', () => {
    const { boxKey } = exchange();
    const forDevice = crypto.sealLinkPayload(boxKey, CHANNEL, {
      accountId: ACCOUNT,
      accountKey,
      keyGeneration: 3,
      email: 'lezer@voorbeeld.nl',
      recoveryCode,
    });
    expect(code(() => crypto.openBoxPayload(boxKey, CHANNEL, forDevice))).toBe('decryption_failed');
    const forBrowser = crypto.sealBoxPayload(boxKey, CHANNEL, payload);
    expect(code(() => crypto.openLinkPayload(boxKey, CHANNEL, forBrowser))).toBe(
      'decryption_failed',
    );
  });

  it('refuses a package from another channel or key, or one that was altered', () => {
    const { boxKey } = exchange();
    const envelope = crypto.sealBoxPayload(boxKey, CHANNEL, payload);
    expect(code(() => crypto.openBoxPayload(boxKey, OTHER_CHANNEL, envelope))).toBe(
      'decryption_failed',
    );
    expect(code(() => crypto.openBoxPayload(exchange().boxKey, CHANNEL, envelope))).toBe(
      'decryption_failed',
    );
    const altered = Uint8Array.from(envelope);
    altered[altered.length - 1] = (altered[altered.length - 1] as number) ^ 1;
    expect(code(() => crypto.openBoxPayload(boxKey, CHANNEL, altered))).toBe('decryption_failed');
  });

  it('checks what it is given', () => {
    const { boxKey, kemCiphertext } = exchange();
    const nonce = crypto.generateBoxNonce();
    const envelope = crypto.sealBoxPayload(boxKey, CHANNEL, payload);
    const invalid: (() => unknown)[] = [
      () => crypto.formatBoxQr('not-an-id', pair.publicKey),
      () => crypto.formatBoxQr(CHANNEL, pair.publicKey.subarray(1)),
      () => crypto.boxCommitment(nonce.subarray(1)),
      () => crypto.boxCheckDigits(pair.publicKey.subarray(1), kemCiphertext, nonce),
      () => crypto.boxCheckDigits(pair.publicKey, kemCiphertext.subarray(1), nonce),
      () => crypto.boxCheckDigits(pair.publicKey, kemCiphertext, nonce.subarray(1)),
      () => crypto.boxEncapsulate('not-an-id', pair.publicKey),
      () => crypto.boxDecapsulate('not-an-id', kemCiphertext, pair.secretKey),
      () => crypto.sealBoxPayload(boxKey, 'not-an-id', payload),
      () => crypto.sealBoxPayload(boxKey, CHANNEL, { ...payload, accountId: 'not-an-id' }),
      () => crypto.sealBoxPayload(boxKey, CHANNEL, { ...payload, keyGeneration: 0 }),
      () => crypto.sealBoxPayload(boxKey, CHANNEL, { ...payload, keyGeneration: 2.5 }),
      () =>
        crypto.sealBoxPayload(boxKey, CHANNEL, {
          ...payload,
          inboxPublicKey: payload.inboxPublicKey.subarray(1),
        }),
      () =>
        crypto.sealBoxPayload(boxKey, CHANNEL, {
          ...payload,
          browserSecret: payload.browserSecret.subarray(1),
        }),
      () => crypto.openBoxPayload(boxKey, 'not-an-id', envelope),
    ];
    for (const work of invalid) expect(code(work)).toBe('invalid_input');
  });
});
