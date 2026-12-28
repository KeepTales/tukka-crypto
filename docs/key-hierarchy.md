# Key hierarchy: the exact derivations

This is the format the code in `src/` implements. The fixed outcomes in `vectors/` let you check
it with an implementation of your own. Changing anything here is a format change and takes a
written decision on our side.

Notation:

- `parts(a, b, …)`: every part preceded by its length as 4 bytes, big-endian.
- `crypto_kdf(key, id, context)`: `crypto_kdf_derive_from_key` of libsodium, 32 bytes out.
- `BLAKE2b-256(x)`: `crypto_generichash` with 32 bytes out; `key = …` where a key is used.
- `<account-id>`: the UUID of the account as text, 36 characters, lower case, with hyphens.
- Account key, salt and recovery code come from the random generator of the system.

## Derivation

| Key            | Computation                                                                          |
| -------------- | ------------------------------------------------------------------------------------ |
| Master key     | `Argon2id(NFKC(password), salt[16], opsLimit, memLimit)` → 32 bytes                  |
| Auth key       | `crypto_kdf(master key, id 1, context "tkmaster")`                                   |
| Wrapping key A | `BLAKE2b-256(parts("tukka/v1/wrap-a", crypto_kdf(master key, 2, "tkmaster"), code))` |
| Wrapping key B | `BLAKE2b-256(parts("tukka/v1/wrap-b", code))`                                        |
| Recovery key   | `BLAKE2b-256(parts("tukka/v1/recovery-auth", code))`                                 |
| Sync key       | `crypto_kdf(account key, id 1, context "tkaccnt_")`                                  |
| Content key    | `crypto_kdf(account key, id 2, context "tkaccnt_")`                                  |
| Id key         | `crypto_kdf(account key, id 3, context "tkaccnt_")`                                  |

`code` is the 20 bytes of the recovery code (160 bits), shown in Crockford base32 as eight
groups of four.

The password alone opens nothing: wrapping key A needs the recovery code as well. The recovery
key and wrapping key B come from the same code under different labels; one cannot be computed
from the other.

## Wrapped account key

The account key (32 bytes) is wrapped twice with the envelope below.

| Package | Key            | Context (UTF-8)       |
| ------- | -------------- | --------------------- |
| A       | Wrapping key A | `<account-id>/wrap-a` |
| B       | Wrapping key B | `<account-id>/wrap-b` |

- Key id: the key generation of the account; the first is 1.
- No padding. Each package is 78 bytes: 6 (header) + 24 (nonce) + 32 + 16 (tag).
- Fixed outcome: `account` in `vectors/v1.json`. Code: `createAccountKeys` and `wrapContext` in
  `src/account.ts`.

## Hashes on the server

`hashSecret(purpose, secret)` = `BLAKE2b-256(parts("tukka/v1/server/<purpose>", secret))`, with
`<purpose>` one of `auth-key`, `session-token`, `registration-token`, `email-code`,
`recovery-key`, `recovery-token`. The server keeps only this hash. Fixed outcomes:
`serverHash.authKey` and `serverHash.recoveryKey` in `vectors/v1.json`.

`decoySalt(server key, address)` =
`BLAKE2b-128(parts("tukka/v1/server/decoy-salt", address), key = server key)`: the fake salt for
an address without an account, so that signing in does not reveal whether an address is known.
The server key is 32 bytes and exists only in the environment of the server.

## A new password after recovery

`rewrapAccountKey` in `src/account.ts`: a new salt, `Argon2id(new password, new salt)` with the
default parameters, from it the auth key and wrapping key A, and package A again around the same
account key, with context `<account-id>/wrap-a` and key id = the current key generation.
Recovery code, package B, account key and generation stay as they are.

## Article id

`deriveRecordId(id key, link)` = the first 16 bytes of
`BLAKE2b(parts("tukka/v1/record-id", link), key = id key)`, written as a version 8 UUID
(version nibble 8, variant of RFC 9562), lower case with hyphens.

- `link` is the normalised link as UTF-8.
- The same link gives the same id on every device of an account. Without the id key the link
  cannot be derived from the id, and ids of different accounts cannot be linked.
- Fixed outcomes: `idKey` and `recordId` in `vectors/v1.json`. Code: `src/record-id.ts`.

## Changes and article blocks

| What          | Key         | Key id     | Context (UTF-8)                   | Padding            |
| ------------- | ----------- | ---------- | --------------------------------- | ------------------ |
| Change set    | Sync key    | Generation | `<account-id>/change/<change-id>` | Multiple of 1 KiB  |
| Article block | Content key | Generation | `<account-id>/blob/<blob-id>`     | Multiple of 16 KiB |

- A change set is UTF-8 JSON with `v`, `entity`, `id`, `hlc` and `set`; the clock is
  `<wall: 12 hex>-<counter: 4 hex>-<device id>`. An article block is the block model of the
  article as JSON. That part lives outside this package.
- Fixed outcomes: `changeSet` and `articleBlock` in `vectors/v1.json`.

## Envelope

`version (1) | algorithm (1) | key id (4, big-endian) | nonce (24) | ciphertext + tag (16)`

- Version 1, algorithm 1 = XChaCha20-Poly1305.
- Additional authenticated data: the 6 header bytes followed by the context of the caller,
  passed to the cipher as lower-case hex. The binding for React Native accepts only text as
  additional data; hex gives the same bytes on every platform.
- Padding (optional): `length (4, big-endian) | data | zeros` up to a multiple of the block size.
- An unknown version or algorithm is refused.

### Envelope version 2

The same as version 1 (layout, algorithm 1, additional data, padding), with version byte 2. A
reader accepts 1 and 2 and refuses anything above. Changes and blocks are written in version 2
once the app can; package A, package B, the keyring and the hand-over package stay version 1.
Fixed outcomes in `vectors/v2.json`. It exists so that moving a whole account to a new format
is practised before it is ever needed.

## Limits of Argon2id

- Default: opsLimit 3, 64 MiB. Minimum a client accepts: opsLimit 2, 32 MiB. Maximum:
  opsLimit 16, 1 GiB.
- The minimum protects against a server that sends back weak parameters.

## Linking a device

The new device makes a one-time X-Wing key pair (X25519 with ML-KEM-768). The signed-in device
learns its public key through the server, which is not trusted with it: either the QR code
carries a fingerprint of the key, or both screens show six digits that only match when both
devices saw the same key. Code: `src/link.ts` and `src/kem.ts`.

| Key or block               | Computation                                                                                                                        |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Fingerprint (QR code)      | `BLAKE2b-256(parts("tukka/v1/link-fingerprint", public key))`                                                                      |
| Commitment (typed code)    | `BLAKE2b-256(parts("tukka/v1/link-commitment", nonce[32]))`                                                                        |
| Six digits (typed code)    | the first 6 bytes of `BLAKE2b-256(parts("tukka/v1/link-digits", public key, KEM ciphertext, nonce))` as a number, modulo 1,000,000 |
| Link key                   | `BLAKE2b-256(parts("tukka/v1/link", shared secret, channel id, public key, KEM ciphertext))`                                       |
| Package for the new device | envelope with the link key, key id 0, context `<channel-id>/link`, padding 1 KiB                                                   |

- QR code: `tukka:link/1/<channel id>/<fingerprint>`.
- Contents of the package (UTF-8 JSON): `v`, `accountId`, `accountKey` (hex), `keyGeneration`,
  `email`, `recoveryCode` (hex).

## Key rotation

Code: `src/rotation.ts`. Fixed outcomes: `rotatedAccount`, `keyring`, `handover` and
`resealedChange` in `vectors/v1.json`, and `vectors/v2.json`.

| Key or block      | Computation                                                                                                                                      |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Keyring key       | `crypto_kdf(account key, id 4, context "tkaccnt_")`                                                                                              |
| Keyring           | envelope under the keyring key, key id = generation, context `<account-id>/keyring`, padding 1 KiB                                               |
| Device key pair   | X-Wing from a seed of 32 bytes in the secure storage of the device; public key 1,216 bytes                                                       |
| Hand-over key     | `BLAKE2b-256(parts("tukka/v1/handover", shared secret, account id, device id, public key, KEM ciphertext))`                                      |
| Hand-over package | `KEM ciphertext (1,120) \| envelope` with the hand-over key, key id = new generation, context `<account-id>/handover/<device-id>`, padding 1 KiB |

- Contents of the keyring (UTF-8 JSON): `{"v":1,"idKey":<hex>}`, and while a rotation is being
  carried through also `"previous":{"generation":<n>,"accountKey":<hex>}`.
- Contents of the hand-over package (UTF-8 JSON): `v`, `accountId`, `accountKey` (hex),
  `keyGeneration`, `recoveryCode` (hex).
- The id key comes from the account key at generation 1 (id 3, as above); from generation 2 it
  comes from the keyring and is still that of generation 1, so article ids stay the same.
- Sync, content and keyring key always come from the account key of the generation in the
  header of the envelope.
- After a rotation, packages A and B are made as above, with the new account key, the new
  recovery code, a new salt and key id = the new generation.

`resealEnvelope` opens an envelope with the old key and encrypts the same contents with the new
key, under the same context and with the same padding, and so at the same size. A lower
generation or version than in the header of the envelope is refused.

## The inbox, and linking a browser

A browser extension can add a page to an account without ever holding the account key. Code:
`src/inbox.ts` and `src/box.ts`; the entry for a browser is `src/browser.ts`. Fixed outcomes:
`vectors/inbox-v1.json`.

| Key or block            | Computation                                                                                                                               |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Inbox secret key        | `crypto_kdf(account key, id 5, context "tkaccnt_")`: the seed (32 bytes) of an X-Wing key pair. Stored nowhere.                           |
| Inbox public key        | The public half of that pair, 1,216 bytes. Goes to the browser when it is linked.                                                         |
| Browser secret          | 32 random bytes per linked browser, made by the phone that links it.                                                                      |
| Message key             | `BLAKE2b-256(parts("tukka/v1/inbox", shared secret, browser secret, account id, device id, message id, public key, KEM ciphertext))`      |
| Message                 | `KEM ciphertext (1,120) \| envelope` with the message key, key id = generation, context `<account-id>/inbox/<message-id>`, padding 16 KiB |
| Fingerprint (QR code)   | `BLAKE2b-256(parts("tukka/v1/box-fingerprint", public key of the browser))`                                                               |
| Commitment (typed code) | `BLAKE2b-256(parts("tukka/v1/box-commitment", nonce[32]))`                                                                                |
| Six digits (typed code) | the first 6 bytes of `BLAKE2b-256(parts("tukka/v1/box-digits", public key, KEM ciphertext, nonce))` as a number, modulo 1,000,000         |
| Link key for a browser  | `BLAKE2b-256(parts("tukka/v1/box", shared secret, channel id, public key, KEM ciphertext))`                                               |
| Package for a browser   | envelope with that key, key id 0, context `<channel-id>/box`, padding 4 KiB                                                               |

- QR code of a browser: `tukka:box/1/<channel id>/<fingerprint>`, both in Crockford base32 (26
  and 52 characters). A code for a device starts with `tukka:link/1/`; the two kinds have labels
  of their own for fingerprint, commitment, digits, key and context, so a code or package of one
  kind never passes for the other.
- Contents of the package for a browser (UTF-8 JSON): `v` (1), `kind` (`"box"`), `accountId`,
  `keyGeneration`, `inboxPublicKey` (hex) and `browserSecret` (hex). No account key, recovery
  code or email address. A browser refuses a package with any other field.
- Who can do what: only a device with the account key can repeat the key exchange, and only a
  sender with the browser secret can make a message such a device accepts. The server has the
  public key but never that secret.
- In the browser, BLAKE2b and XChaCha20-Poly1305 run on `@noble/hashes` and `@noble/ciphers`
  instead of libsodium (`src/noble.ts`); the tests compare every outcome with libsodium. A test
  walks the imports of `src/browser.ts`: if a module that handles an account key is added
  there, it fails.
- After a key rotation, the new account key has a new inbox; the generation is readable in the
  message.

## Decision numbers in the code

The comments in the code refer to our internal decision records by number. They are not
public; this is what each one decided, as far as this package is concerned.

| Number | What it decided                                                                                   |
| ------ | ------------------------------------------------------------------------------------------------- |
| 0006   | The key hierarchy: an account key wrapped under the password with the recovery code, and recovery |
| 0007   | The algorithms, libsodium as the library, and the envelope format                                 |
| 0012   | The test strategy: this package must have full test coverage                                      |
| 0013   | That the format carries a version and a key generation, so it can be migrated and keys rotated    |
| 0014   | Registration, and the authenticated context of a wrapped account key                              |
| 0016   | Which hashes of secrets the server keeps                                                          |
| 0018   | Articles as encrypted records: the record id, change sets, blocks and their padding               |
| 0021   | Signing in on a second device, and the fake salt for an unknown address                           |
| 0025   | A forgotten password: proof of the recovery code, and wrapping the account key again              |
| 0027   | Tags, taggings and highlights as change sets                                                      |
| 0029   | Images kept offline, as encrypted blocks                                                          |
| 0032   | Replacing the password or the recovery code                                                       |
| 0033   | Linking a device with a QR code or a typed code                                                   |
| 0038   | Key rotation, envelope version 2, and re-encrypting in place                                      |
| 0041   | Feeds and feed entries as change sets                                                             |
| 0070   | The browser extension: the inbox, and linking a browser without giving it the account key         |
