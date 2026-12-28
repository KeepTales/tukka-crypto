/**
 * The entry for a browser extension (ADR 0070). It runs on pure JavaScript instead of
 * libsodium; these tests hold it against libsodium and against the recorded vectors,
 * and guard what a browser is able to do at all.
 */
import { readFileSync } from 'node:fs';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { createBrowserCrypto, systemRandomBytes, type BrowserCrypto } from '../src/browser';
import { nobleSodium } from '../src/noble';
import vectors from '../vectors/inbox-v1.json';
import { counterBytes, fromHex, hex, loadSodium, testCrypto } from './helpers';

const utf8 = (text: string) => new TextEncoder().encode(text);
const sized = (length: number) => fc.uint8Array({ minLength: length, maxLength: length });

/** Every file reachable from `entry` through relative imports, and every package it imports. */
function importsOf(entry: string): { files: string[]; packages: string[] } {
  const files = new Set<string>();
  const packages = new Set<string>();
  const visit = (name: string): void => {
    if (files.has(name)) return;
    files.add(name);
    const source = readFileSync(new URL(`../src/${name}.ts`, import.meta.url), 'utf8');
    for (const match of source.matchAll(/(?:from|import)\s+'([^']+)'/g)) {
      const target = match[1] as string;
      if (target.startsWith('./')) visit(target.slice(2));
      else packages.add(target);
    }
  };
  visit(entry);
  return { files: [...files].sort(), packages: [...packages].sort() };
}

describe('the browser entry', async () => {
  const sodium = await loadSodium();
  const app = await testCrypto();
  const browser = createBrowserCrypto();

  it('imports nothing that handles an account key, and no libsodium', () => {
    const { files, packages } = importsOf('browser');
    expect(files).toEqual([
      'box',
      'browser',
      'bytes',
      'codes',
      'envelope',
      'errors',
      'inbox',
      'kem',
      'noble',
      'padding',
      'sodium',
    ]);
    expect(packages).toEqual([
      '@noble/ciphers/chacha.js',
      '@noble/hashes/blake2.js',
      '@noble/post-quantum/hybrid.js',
    ]);
    // `sodium.ts` holds types only.
    const sodiumTypes = readFileSync(new URL('../src/sodium.ts', import.meta.url), 'utf8');
    expect(sodiumTypes).not.toMatch(/^import /m);
  });

  it('stays out of the app: the main entry never loads the pure JavaScript', () => {
    const { files, packages } = importsOf('index');
    expect(files).not.toContain('noble');
    expect(files).not.toContain('browser');
    expect(packages.filter((name) => name.startsWith('@noble/'))).toEqual([
      '@noble/post-quantum/hybrid.js',
    ]);
  });

  it('can link and seal, and nothing else', () => {
    const names: (keyof BrowserCrypto)[] = [
      'boxCheckDigits',
      'boxCommitment',
      'boxDecapsulate',
      'formatBoxQr',
      'generateBoxNonce',
      'generateId',
      'generateKemKeypair',
      'kemKeypairFromSecretKey',
      'openBoxPayload',
      'sealInboxMessage',
    ];
    expect(Object.keys(browser).sort()).toEqual(names);
  });

  it('gives the recorded answers, byte for byte the same as libsodium', () => {
    const known = vectors.box;
    const pair = browser.kemKeypairFromSecretKey(fromHex(known.secretKey));
    expect(hex(pair.publicKey)).toBe(known.publicKey);
    expect(browser.formatBoxQr(known.channelId, pair.publicKey)).toBe(known.qr);
    expect(hex(browser.boxCommitment(fromHex(known.nonce)))).toBe(known.commitment);
    const kemCiphertext = fromHex(known.kemCiphertext);
    expect(browser.boxCheckDigits(pair.publicKey, kemCiphertext, fromHex(known.nonce))).toBe(
      known.digits,
    );
    const boxKey = browser.boxDecapsulate(known.channelId, kemCiphertext, pair.secretKey);
    expect(hex(boxKey)).toBe(known.boxKey);
    const opened = browser.openBoxPayload(boxKey, known.channelId, fromHex(known.envelope));
    expect(opened.accountId).toBe(vectors.accountId);
    expect(hex(opened.inboxPublicKey)).toBe(vectors.inbox.publicKey);
    expect(hex(opened.browserSecret)).toBe(vectors.browserSecret);

    const fixed = createBrowserCrypto({ randomBytes: counterBytes() });
    const message = fixed.sealInboxMessage({
      publicKey: opened.inboxPublicKey,
      keyGeneration: opened.keyGeneration,
      browserSecret: opened.browserSecret,
      accountId: opened.accountId,
      deviceId: vectors.message.deviceId,
      messageId: vectors.message.messageId,
      content: utf8(vectors.message.content),
    });
    expect(hex(message)).toBe(vectors.message.message);
  });

  it('links to a phone and seals a page the phone opens', () => {
    const channelId = app.generateId();
    const accountId = app.generateId();
    const deviceId = app.generateId();
    const accountKey = app.generateAccountKey();
    // Browser: a key pair and a code. Phone: checks the key and sends the package.
    const pair = browser.generateKemKeypair();
    const scanned = app.parseBoxQr(browser.formatBoxQr(channelId, pair.publicKey));
    expect(app.matchesBoxFingerprint(scanned.fingerprint, pair.publicKey)).toBe(true);
    const nonce = browser.generateBoxNonce();
    expect(app.matchesBoxCommitment(browser.boxCommitment(nonce), nonce)).toBe(true);
    const sent = app.boxEncapsulate(channelId, pair.publicKey);
    expect(browser.boxCheckDigits(pair.publicKey, sent.kemCiphertext, nonce)).toBe(
      app.boxCheckDigits(pair.publicKey, sent.kemCiphertext, nonce),
    );
    const browserSecret = app.generateBrowserSecret();
    const inbox = app.deriveInboxKeypair(accountKey);
    const envelope = app.sealBoxPayload(sent.boxKey, channelId, {
      accountId,
      keyGeneration: 1,
      inboxPublicKey: inbox.publicKey,
      browserSecret,
    });
    const boxKey = browser.boxDecapsulate(channelId, sent.kemCiphertext, pair.secretKey);
    const linked = browser.openBoxPayload(boxKey, channelId, envelope);

    // Browser: seals a page. Phone: opens it with the account key and the browser secret.
    const messageId = browser.generateId();
    expect(messageId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(browser.generateId()).not.toBe(messageId);
    const content = utf8('<p>Bewaard vanuit de browser — 日本語</p>');
    const message = browser.sealInboxMessage({
      publicKey: linked.inboxPublicKey,
      keyGeneration: linked.keyGeneration,
      browserSecret: linked.browserSecret,
      accountId: linked.accountId,
      deviceId,
      messageId,
      content,
    });
    const opened = app.openInboxMessage({
      secretKey: inbox.secretKey,
      browserSecret,
      accountId,
      deviceId,
      messageId,
      message,
    });
    expect(opened).toEqual(content);
  });

  it('hashes exactly as libsodium does, with and without a key', () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 300 }), sized(32), (message, key) => {
        expect(hex(nobleSodium.crypto_generichash(32, message, null))).toBe(
          hex(sodium.crypto_generichash(32, message, null)),
        );
        expect(hex(nobleSodium.crypto_generichash(16, message, key))).toBe(
          hex(sodium.crypto_generichash(16, message, key)),
        );
      }),
      { numRuns: 50 },
    );
  });

  it('encrypts exactly as libsodium does, and each opens the other', () => {
    fc.assert(
      fc.property(
        fc.uint8Array({ maxLength: 2000 }),
        fc.string({ maxLength: 80 }),
        sized(24),
        sized(32),
        (message, additional, nonce, key) => {
          const fromNoble = nobleSodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            message,
            additional,
            null,
            nonce,
            key,
          );
          const fromSodium = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            message,
            additional,
            null,
            nonce,
            key,
          );
          expect(hex(fromNoble)).toBe(hex(fromSodium));
          expect(
            nobleSodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
              null,
              fromSodium,
              additional,
              nonce,
              key,
            ),
          ).toEqual(message);
          const altered = Uint8Array.from(fromSodium);
          altered[0] = (altered[0] as number) ^ 1;
          expect(() =>
            nobleSodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
              null,
              altered,
              additional,
              nonce,
              key,
            ),
          ).toThrow();
        },
      ),
      { numRuns: 50 },
    );
  });

  it('draws its randomness from the system, in pieces when a lot is asked', () => {
    const first = browser.generateBoxNonce();
    expect(first).toHaveLength(32);
    expect(hex(browser.generateBoxNonce())).not.toBe(hex(first));
    // One call to the system generator fills at most 65536 bytes. Ask for more and
    // check that the part after the first piece was filled too.
    const many = systemRandomBytes(70_000);
    expect(many).toHaveLength(70_000);
    expect(many.subarray(65_536).some((value) => value !== 0)).toBe(true);
    expect(systemRandomBytes(0)).toHaveLength(0);
  });
});
