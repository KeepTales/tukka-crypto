import { formatUuid } from './account';
import { assertLength, encodeParts, utf8 } from './bytes';
import { KEY_BYTES } from './envelope';
import { CryptoError } from './errors';
import type { SodiumLike } from './sodium';

const DOMAIN_RECORD_ID = 'tukka/v1/record-id';
const RECORD_ID_BYTES = 16;

/**
 * The id of an article, derived from its normalised link with the account's id key
 * (ADR 0018). The same link gives the same id on every device of an account, so two
 * devices saving it offline end up with one article. Without the id key the link
 * cannot be read from the id, nor can ids be linked across accounts.
 *
 * Keyed BLAKE2b over a domain label and the link, 128 bits, written as a version 8
 * UUID. The caller passes the link exactly as packages/reader normalised it.
 */
export function deriveRecordId(sodium: SodiumLike, idKey: Uint8Array, link: string): string {
  assertLength(idKey, KEY_BYTES, 'Id key');
  if (link.length === 0) {
    throw new CryptoError('invalid_input', 'A record id needs a link.');
  }
  const digest = sodium.crypto_generichash(
    RECORD_ID_BYTES,
    encodeParts([utf8(DOMAIN_RECORD_ID), utf8(link)]),
    idKey,
  );
  return formatUuid(digest, 8);
}
