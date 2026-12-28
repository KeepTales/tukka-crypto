import sodium from 'libsodium-wrappers-sumo';
import { createCrypto, type CryptoOptions, type SodiumLike, type TukkaCrypto } from './index';

/**
 * The crypto API for Node: the server and tooling (ADR 0007). The app passes its
 * own React Native binding to createCrypto instead and never imports this file.
 */
export async function createNodeCrypto(options: CryptoOptions = {}): Promise<TukkaCrypto> {
  await sodium.ready;
  return createCrypto(sodium, options);
}

/**
 * The initialised library itself, for Node code that takes a SodiumLike: tooling and
 * tests of the proof helpers that also run on the phone.
 */
export async function loadNodeSodium(): Promise<SodiumLike> {
  await sodium.ready;
  return sodium;
}
