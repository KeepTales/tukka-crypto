/** Linking a device (ADR 0033): QR code, typed-code digits and the sealed payload. */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { createCrypto, CryptoError, type LinkPayload } from '../src';
import vectors from '../vectors/v1.json';
import { fromHex, hex, loadSodium, testCrypto } from './helpers';

const CHANNEL = '7d3c2b1a-0f9e-4d8c-b7a6-5f4e3d2c1b0a';
const OTHER_CHANNEL = '7d3c2b1a-0f9e-4d8c-b7a6-5f4e3d2c1b0b';
const utf8 = (text: string) => new TextEncoder().encode(text);

describe('linking a device', async () => {
  const sodium = await loadSodium();
  const crypto = await testCrypto();
  const pair = crypto.generateKemKeypair();
  const payload: LinkPayload = {
    accountId: '6f1d2c3b-4a59-4e68-8f7a-0b1c2d3e4f50',
    accountKey: crypto.generateAccountKey(),
    keyGeneration: 3,
    email: 'lezer@voorbeeld.nl',
    recoveryCode: crypto.generateRecoveryCode(),
  };
  const code = (work: () => unknown) => {
    try {
      work();
    } catch (error) {
      return error instanceof CryptoError ? error.code : 'other';
    }
    return 'none';
  };

  it('gives the recorded answers', () => {
    const known = vectors.linkPackage;
    const publicKey = fromHex(vectors.linkKem.publicKey);
    const kemCiphertext = fromHex(vectors.linkKem.ciphertext);
    expect(crypto.formatLinkQr(known.channelId, publicKey)).toBe(known.qr);
    expect(hex(crypto.linkCommitment(fromHex(known.nonce)))).toBe(known.commitment);
    expect(crypto.linkCheckDigits(publicKey, kemCiphertext, fromHex(known.nonce))).toBe(
      known.digits,
    );
    const linkKey = crypto.linkDecapsulate(
      known.channelId,
      kemCiphertext,
      fromHex(vectors.linkKem.secretKey),
    );
    expect(hex(linkKey)).toBe(known.linkKey);
    const opened = crypto.openLinkPayload(linkKey, known.channelId, fromHex(known.envelope));
    expect(opened.accountId).toBe(known.payload.accountId);
    expect(hex(opened.accountKey)).toBe(known.payload.accountKey);
    expect(opened.keyGeneration).toBe(1);
    expect(opened.email).toBe(known.payload.email);
    expect(hex(opened.recoveryCode)).toBe(known.payload.recoveryCode);
  });

  it('carries the channel and the fingerprint in the QR code', () => {
    const text = crypto.formatLinkQr(CHANNEL, pair.publicKey);
    expect(text).toMatch(/^tukka:link\/1\/[0-9A-HJKMNP-TV-Z]{26}\/[0-9A-HJKMNP-TV-Z]{52}$/);
    const scanned = crypto.parseLinkQr(text);
    expect(scanned.channelId).toBe(CHANNEL);
    expect(crypto.matchesLinkFingerprint(scanned.fingerprint, pair.publicKey)).toBe(true);
  });

  it('notices a public key the QR code did not promise', () => {
    const scanned = crypto.parseLinkQr(crypto.formatLinkQr(CHANNEL, pair.publicKey));
    const other = crypto.generateKemKeypair();
    expect(crypto.matchesLinkFingerprint(scanned.fingerprint, other.publicKey)).toBe(false);
    expect(crypto.matchesLinkFingerprint(scanned.fingerprint, new Uint8Array(10))).toBe(false);
    expect(crypto.matchesLinkFingerprint(new Uint8Array(31), pair.publicKey)).toBe(false);
  });

  it('reads any channel id back from the QR code', () => {
    fc.assert(
      fc.property(fc.uuid({ version: 4 }), (channelId) => {
        expect(crypto.parseLinkQr(crypto.formatLinkQr(channelId, pair.publicKey)).channelId).toBe(
          channelId,
        );
      }),
    );
  });

  it('refuses texts that are not a link code', () => {
    const good = crypto.formatLinkQr(CHANNEL, pair.publicKey);
    const [, id, fingerprint] = /^tukka:link\/1\/([^/]+)\/(.+)$/.exec(good) as RegExpExecArray;
    const bad = [
      '',
      'https://voorbeeldkrant.nl/actie',
      'tukka:link/2/' + good.slice(13),
      `tukka:link/1/${id}`,
      `tukka:link/1/${id}/${fingerprint}/extra`,
      `tukka:link/1/${(id as string).slice(1)}/${fingerprint}`,
      `tukka:link/1/${id}/${(fingerprint as string).slice(1)}`,
      `tukka:link/1/${(id as string).toLowerCase()}/${fingerprint}`,
      `tukka:link/1/${id}/${(fingerprint as string).slice(0, -1)}I`,
      // The last character of 26 carries two padding bits; they must be zero.
      `tukka:link/1/${(id as string).slice(0, -1)}1/${fingerprint}`,
    ];
    for (const text of bad) expect(code(() => crypto.parseLinkQr(text))).toBe('malformed');
  });

  it('refuses channel ids that are not a lowercase UUID', () => {
    const { linkKey, kemCiphertext } = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
    const envelope = crypto.sealLinkPayload(linkKey, CHANNEL, payload);
    for (const channelId of ['', 'abc', CHANNEL.toUpperCase(), `${CHANNEL}0`]) {
      expect(code(() => crypto.formatLinkQr(channelId, pair.publicKey))).toBe('invalid_input');
      expect(code(() => crypto.linkEncapsulate(channelId, pair.publicKey))).toBe('invalid_input');
      expect(code(() => crypto.linkDecapsulate(channelId, kemCiphertext, pair.secretKey))).toBe(
        'invalid_input',
      );
      expect(code(() => crypto.sealLinkPayload(linkKey, channelId, payload))).toBe('invalid_input');
      expect(code(() => crypto.openLinkPayload(linkKey, channelId, envelope))).toBe(
        'invalid_input',
      );
    }
    expect(code(() => crypto.formatLinkQr(CHANNEL, new Uint8Array(3)))).toBe('invalid_input');
  });

  it('commits to a nonce and recognises only that nonce', () => {
    const nonce = crypto.generateLinkNonce();
    const commitment = crypto.linkCommitment(nonce);
    expect(nonce).toHaveLength(32);
    expect(commitment).toHaveLength(32);
    expect(crypto.matchesLinkCommitment(commitment, nonce)).toBe(true);
    expect(crypto.matchesLinkCommitment(commitment, crypto.generateLinkNonce())).toBe(false);
    expect(crypto.matchesLinkCommitment(commitment, nonce.subarray(1))).toBe(false);
    expect(crypto.matchesLinkCommitment(commitment.subarray(1), nonce)).toBe(false);
    expect(code(() => crypto.linkCommitment(new Uint8Array(31)))).toBe('invalid_input');
  });

  it('shows six digits that depend on the key, the ciphertext and the nonce', () => {
    const nonce = crypto.generateLinkNonce();
    const { kemCiphertext } = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
    const digits = crypto.linkCheckDigits(pair.publicKey, kemCiphertext, nonce);
    expect(digits).toMatch(/^\d{6}$/);
    expect(crypto.linkCheckDigits(pair.publicKey, kemCiphertext, nonce)).toBe(digits);

    // Any other key, ciphertext or nonce gives other digits, save for one case in a million.
    const others = Array.from({ length: 20 }, () => {
      const otherPair = crypto.generateKemKeypair();
      const otherSealed = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
      return [
        crypto.linkCheckDigits(otherPair.publicKey, kemCiphertext, nonce),
        crypto.linkCheckDigits(pair.publicKey, otherSealed.kemCiphertext, nonce),
        crypto.linkCheckDigits(pair.publicKey, kemCiphertext, crypto.generateLinkNonce()),
      ];
    }).flat();
    expect(others.filter((value) => value === digits).length).toBeLessThanOrEqual(1);
    expect(new Set(others).size).toBeGreaterThan(55);

    expect(code(() => crypto.linkCheckDigits(new Uint8Array(1), kemCiphertext, nonce))).toBe(
      'invalid_input',
    );
    expect(code(() => crypto.linkCheckDigits(pair.publicKey, new Uint8Array(1), nonce))).toBe(
      'invalid_input',
    );
    expect(
      code(() => crypto.linkCheckDigits(pair.publicKey, kemCiphertext, new Uint8Array(1))),
    ).toBe('invalid_input');
  });

  it('pads the digits with zeros', () => {
    // Search a nonce whose digits start with a zero, so the padding is seen to work.
    const { kemCiphertext } = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
    let found = '';
    for (let round = 0; round < 500 && !found.startsWith('0'); round += 1) {
      found = crypto.linkCheckDigits(pair.publicKey, kemCiphertext, crypto.generateLinkNonce());
    }
    expect(found).toMatch(/^0\d{5}$/);
  });

  it('hands the payload to the new device and to nobody else', () => {
    const sealed = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
    const envelope = crypto.sealLinkPayload(sealed.linkKey, CHANNEL, payload);
    expect(envelope).toHaveLength(1024 + 46);

    const linkKey = crypto.linkDecapsulate(CHANNEL, sealed.kemCiphertext, pair.secretKey);
    expect(hex(linkKey)).toBe(hex(sealed.linkKey));
    expect(crypto.openLinkPayload(linkKey, CHANNEL, envelope)).toEqual(payload);

    // Another device, another channel, a changed ciphertext or a changed envelope: nothing opens.
    const stranger = crypto.generateKemKeypair();
    const wrongKeys = [
      crypto.linkDecapsulate(CHANNEL, sealed.kemCiphertext, stranger.secretKey),
      crypto.linkDecapsulate(OTHER_CHANNEL, sealed.kemCiphertext, pair.secretKey),
      crypto.linkDecapsulate(
        CHANNEL,
        Uint8Array.from(sealed.kemCiphertext, (value, index) => (index === 7 ? value ^ 1 : value)),
        pair.secretKey,
      ),
    ];
    for (const wrong of wrongKeys) {
      expect(code(() => crypto.openLinkPayload(wrong, CHANNEL, envelope))).toBe(
        'decryption_failed',
      );
    }
    expect(code(() => crypto.openLinkPayload(linkKey, OTHER_CHANNEL, envelope))).toBe(
      'decryption_failed',
    );
    const changed = Uint8Array.from(envelope);
    changed[60] = (changed[60] as number) ^ 1;
    expect(code(() => crypto.openLinkPayload(linkKey, CHANNEL, changed))).toBe('decryption_failed');
  });

  it('seals the same payload differently every time', () => {
    const sealed = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
    const again = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
    expect(hex(sealed.linkKey)).not.toBe(hex(again.linkKey));
    expect(hex(crypto.sealLinkPayload(sealed.linkKey, CHANNEL, payload))).not.toBe(
      hex(crypto.sealLinkPayload(sealed.linkKey, CHANNEL, payload)),
    );
  });

  it('refuses a payload that is not complete', () => {
    const { linkKey } = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
    const invalid: LinkPayload[] = [
      { ...payload, accountKey: new Uint8Array(31) },
      { ...payload, recoveryCode: new Uint8Array(19) },
      { ...payload, accountId: 'nope' },
      { ...payload, keyGeneration: 0 },
      { ...payload, keyGeneration: 1.5 },
      { ...payload, email: '' },
      { ...payload, email: 'a'.repeat(255) },
    ];
    for (const item of invalid) {
      expect(code(() => crypto.sealLinkPayload(linkKey, CHANNEL, item))).toBe('invalid_input');
    }
  });

  it('refuses what opens but is not a link payload', () => {
    const { linkKey } = crypto.linkEncapsulate(CHANNEL, pair.publicKey);
    const raw = createCrypto(sodium);
    const sealRaw = (plaintext: Uint8Array) =>
      raw.seal({
        key: linkKey,
        keyId: 0,
        plaintext,
        context: utf8(`${CHANNEL}/link`),
        padBlockSize: 1024,
      });
    const good = {
      v: 1,
      accountId: payload.accountId,
      accountKey: hex(payload.accountKey),
      keyGeneration: 1,
      email: payload.email,
      recoveryCode: hex(payload.recoveryCode),
    };
    expect(
      crypto.openLinkPayload(linkKey, CHANNEL, sealRaw(utf8(JSON.stringify(good)))).email,
    ).toBe(payload.email);
    const bad: unknown[] = [
      null,
      'text',
      { ...good, v: 2 },
      { ...good, accountId: 7 },
      { ...good, accountId: 'nope' },
      { ...good, keyGeneration: '1' },
      { ...good, keyGeneration: 1.5 },
      { ...good, keyGeneration: 0 },
      { ...good, email: 5 },
      { ...good, email: '' },
      { ...good, accountKey: 'zz' },
      { ...good, accountKey: 5 },
      { ...good, recoveryCode: hex(payload.recoveryCode).toUpperCase() },
    ];
    for (const item of bad) {
      expect(
        code(() => crypto.openLinkPayload(linkKey, CHANNEL, sealRaw(utf8(JSON.stringify(item))))),
      ).toBe('malformed');
    }
    expect(code(() => crypto.openLinkPayload(linkKey, CHANNEL, sealRaw(utf8('{not json'))))).toBe(
      'malformed',
    );
    expect(
      code(() => crypto.openLinkPayload(linkKey, CHANNEL, sealRaw(Uint8Array.from([0xff, 0xfe])))),
    ).toBe('malformed');
  });
});
