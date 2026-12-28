/** The inbox (ADR 0070): its key pair and the message a browser seals for it. */
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  BROWSER_SECRET_BYTES,
  CryptoError,
  INBOX_PAD_BYTES,
  KEM_CIPHERTEXT_BYTES,
  type SealInboxInput,
} from '../src';
import vectors from '../vectors/inbox-v1.json';
import { counterBytes, fromHex, hex, testCrypto } from './helpers';

const utf8 = (text: string) => new TextEncoder().encode(text);
const ACCOUNT = '6f1d2c3b-4a59-4e68-8f7a-0b1c2d3e4f50';
const OTHER_ACCOUNT = '6f1d2c3b-4a59-4e68-8f7a-0b1c2d3e4f51';
const DEVICE = '4e5f6071-8293-4a4b-8c5d-6e7f80910a1b';
const OTHER_DEVICE = '4e5f6071-8293-4a4b-8c5d-6e7f80910a1c';
const MESSAGE = '5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d';
const OTHER_MESSAGE = '5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8e';
/** Header (6), nonce (24) and tag (16) of the envelope. */
const ENVELOPE_OVERHEAD = 46;

describe('the inbox', async () => {
  const crypto = await testCrypto();
  const accountKey = crypto.generateAccountKey();
  const inbox = crypto.deriveInboxKeypair(accountKey);
  const browserSecret = crypto.generateBrowserSecret();
  const base: SealInboxInput = {
    publicKey: inbox.publicKey,
    keyGeneration: 1,
    browserSecret,
    accountId: ACCOUNT,
    deviceId: DEVICE,
    messageId: MESSAGE,
    content: utf8('<p>Het wad wordt warmer.</p>'),
  };
  const opening = {
    secretKey: inbox.secretKey,
    browserSecret,
    accountId: ACCOUNT,
    deviceId: DEVICE,
    messageId: MESSAGE,
  };
  const code = (work: () => unknown) => {
    try {
      work();
    } catch (error) {
      return error instanceof CryptoError ? error.code : 'other';
    }
    return 'none';
  };

  it('gives the recorded answers', async () => {
    const known = fromHex(vectors.accountKey);
    const pair = crypto.deriveInboxKeypair(known);
    expect(hex(pair.secretKey)).toBe(vectors.inbox.secretKey);
    expect(hex(pair.publicKey)).toBe(vectors.inbox.publicKey);

    const fixed = await testCrypto({ randomBytes: counterBytes() });
    const message = fixed.sealInboxMessage({
      publicKey: pair.publicKey,
      keyGeneration: vectors.keyGeneration,
      browserSecret: fromHex(vectors.browserSecret),
      accountId: vectors.accountId,
      deviceId: vectors.message.deviceId,
      messageId: vectors.message.messageId,
      content: utf8(vectors.message.content),
    });
    expect(hex(message)).toBe(vectors.message.message);

    const opened = crypto.openInboxMessage({
      secretKey: pair.secretKey,
      browserSecret: fromHex(vectors.browserSecret),
      accountId: vectors.accountId,
      deviceId: vectors.message.deviceId,
      messageId: vectors.message.messageId,
      message: fromHex(vectors.message.message),
    });
    expect(new TextDecoder().decode(opened)).toBe(vectors.message.content);
    expect(crypto.readInboxKeyGeneration(fromHex(vectors.message.message))).toBe(1);
  });

  it('derives a key pair of its own from the account key', () => {
    const again = crypto.deriveInboxKeypair(accountKey);
    expect(hex(again.secretKey)).toBe(hex(inbox.secretKey));
    expect(hex(again.publicKey)).toBe(hex(inbox.publicKey));
    const subkeys = crypto.deriveAccountSubkeys(accountKey);
    const others = [accountKey, subkeys.syncKey, subkeys.contentKey, subkeys.idKey].map(hex);
    expect(others).not.toContain(hex(inbox.secretKey));
    const stranger = crypto.deriveInboxKeypair(crypto.generateAccountKey());
    expect(hex(stranger.publicKey)).not.toBe(hex(inbox.publicKey));
    expect(code(() => crypto.deriveInboxKeypair(accountKey.subarray(1)))).toBe('invalid_input');
  });

  it('makes a browser secret of 32 random bytes', () => {
    expect(browserSecret).toHaveLength(BROWSER_SECRET_BYTES);
    expect(hex(crypto.generateBrowserSecret())).not.toBe(hex(browserSecret));
  });

  it('opens what was sealed, whatever the content', () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 40_000 }), (content) => {
        const message = crypto.sealInboxMessage({ ...base, content });
        expect(crypto.openInboxMessage({ ...opening, message })).toEqual(content);
      }),
      { numRuns: 15 },
    );
  });

  it('pads to whole blocks of 16 KiB and shows the key generation', () => {
    const small = crypto.sealInboxMessage(base);
    const larger = crypto.sealInboxMessage({ ...base, content: new Uint8Array(9000) });
    const next = crypto.sealInboxMessage({ ...base, content: new Uint8Array(INBOX_PAD_BYTES) });
    expect(small).toHaveLength(KEM_CIPHERTEXT_BYTES + ENVELOPE_OVERHEAD + INBOX_PAD_BYTES);
    expect(larger).toHaveLength(small.length);
    expect(next).toHaveLength(small.length + INBOX_PAD_BYTES);
    expect(hex(small)).not.toBe(hex(crypto.sealInboxMessage(base)));
    expect(
      crypto.readInboxKeyGeneration(crypto.sealInboxMessage({ ...base, keyGeneration: 7 })),
    ).toBe(7);
  });

  it('refuses a message made without the secret of that browser', () => {
    const message = crypto.sealInboxMessage(base);
    const otherBrowser = crypto.generateBrowserSecret();
    expect(
      code(() => crypto.openInboxMessage({ ...opening, browserSecret: otherBrowser, message })),
    ).toBe('decryption_failed');
    // What a server could try: it has the public key, but no browser secret.
    const forged = crypto.sealInboxMessage({ ...base, browserSecret: new Uint8Array(32) });
    expect(code(() => crypto.openInboxMessage({ ...opening, message: forged }))).toBe(
      'decryption_failed',
    );
  });

  it('refuses a message for another account, device, message id or key', () => {
    const message = crypto.sealInboxMessage(base);
    const stranger = crypto.deriveInboxKeypair(crypto.generateAccountKey());
    const attempts = [
      { ...opening, accountId: OTHER_ACCOUNT },
      { ...opening, deviceId: OTHER_DEVICE },
      { ...opening, messageId: OTHER_MESSAGE },
      { ...opening, secretKey: stranger.secretKey },
    ];
    for (const attempt of attempts) {
      expect(code(() => crypto.openInboxMessage({ ...attempt, message }))).toBe(
        'decryption_failed',
      );
    }
  });

  it('refuses a message that was altered anywhere', () => {
    const message = crypto.sealInboxMessage(base);
    fc.assert(
      fc.property(
        fc.nat({ max: message.length - 1 }),
        fc.integer({ min: 1, max: 255 }),
        (at, flip) => {
          const altered = Uint8Array.from(message);
          altered[at] = (altered[at] as number) ^ flip;
          expect(code(() => crypto.openInboxMessage({ ...opening, message: altered }))).not.toBe(
            'none',
          );
        },
      ),
      { numRuns: 60 },
    );
    const cut = message.subarray(0, message.length - INBOX_PAD_BYTES);
    expect(code(() => crypto.openInboxMessage({ ...opening, message: cut }))).toBe(
      'decryption_failed',
    );
  });

  it('calls a message that is too short malformed', () => {
    const stub = new Uint8Array(KEM_CIPHERTEXT_BYTES);
    expect(code(() => crypto.readInboxKeyGeneration(stub))).toBe('malformed');
    expect(code(() => crypto.openInboxMessage({ ...opening, message: stub }))).toBe('malformed');
    const short = new Uint8Array(KEM_CIPHERTEXT_BYTES + 10);
    expect(code(() => crypto.openInboxMessage({ ...opening, message: short }))).toBe('malformed');
  });

  it('checks what it is given', () => {
    const message = crypto.sealInboxMessage(base);
    const sealing: Partial<SealInboxInput>[] = [
      { publicKey: inbox.publicKey.subarray(1) },
      { browserSecret: browserSecret.subarray(1) },
      { keyGeneration: 0 },
      { keyGeneration: 1.5 },
      { accountId: 'not-an-id' },
      { deviceId: DEVICE.toUpperCase() },
      { messageId: '' },
    ];
    for (const change of sealing) {
      expect(code(() => crypto.sealInboxMessage({ ...base, ...change }))).toBe('invalid_input');
    }
    const openings = [
      { secretKey: inbox.secretKey.subarray(1) },
      { browserSecret: new Uint8Array(31) },
      { accountId: 'not-an-id' },
      { deviceId: 'not-an-id' },
      { messageId: 'not-an-id' },
    ];
    for (const change of openings) {
      expect(code(() => crypto.openInboxMessage({ ...opening, ...change, message }))).toBe(
        'invalid_input',
      );
    }
  });
});
