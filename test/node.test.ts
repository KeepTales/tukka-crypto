import { describe, expect, it } from 'vitest';
import { runSelfTest } from '../src';
import { createNodeCrypto, loadNodeSodium } from '../src/node';
import vectors from '../vectors/v1.json';
import { fromHex, hex, loadSodium } from './helpers';

describe('createNodeCrypto', () => {
  it('gives the recorded answers on Node', async () => {
    const crypto = await createNodeCrypto();
    expect(hex(crypto.hashSecret('auth-key', fromHex(vectors.authKey)))).toBe(
      vectors.serverHash.authKey,
    );
    expect(crypto.randomToken()).toHaveLength(32);
    expect(runSelfTest(await loadSodium()).every((check) => check.ok)).toBe(true);
  });

  it('passes options on', async () => {
    const crypto = await createNodeCrypto({ randomBytes: (length) => new Uint8Array(length) });
    expect(crypto.generateId()).toBe('00000000-0000-4000-8000-000000000000');
  });

  it('hands out the initialised library for tooling', async () => {
    expect(runSelfTest(await loadNodeSodium()).every((check) => check.ok)).toBe(true);
  });
});
