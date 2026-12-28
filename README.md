# tukka-crypto

The encryption code of [Tukka](https://www.readtukka.com), a read-later app that cannot read
what you save. We publish it so that anyone can check what we do.

How Tukka protects your data, in plain language: https://www.readtukka.com/en/security

## What this is

- Key derivation from a password and a recovery code (Argon2id, BLAKE2b).
- The envelope format for everything that leaves a device (XChaCha20-Poly1305, with padding).
- Handing the account key from one device to another (X-Wing: X25519 with ML-KEM-768).
- Key rotation, and the letterbox that lets a browser add pages without holding the account key.
- Test vectors in `vectors/`: fixed inputs and outputs, so you can check the format with your
  own implementation.

The exact derivation of every key is in `docs/key-hierarchy.md`.

## What this is not

- **Not the whole app.** The rest of Tukka (the apps, the server, the website) is not public.
  You can read what this code does; you cannot verify from here that the app in the store
  contains exactly this code.
- **Not independently audited yet.** We designed and tested this ourselves. A review by an
  outside party is planned.
- **Not a general-purpose library.** It is written for Tukka. We make no promise of a stable
  API, and we do not support its use in other projects.

## How this repository is kept

Tukka is developed in a private repository. At each release, the encryption package is copied
here as one commit with the version number. A check in our release fails when this copy
differs from what the apps use.

## Running the tests

```sh
pnpm install
pnpm test
```

The tests check the code against the fixed outcomes in `vectors/`.

## Found a vulnerability?

Please do not open an issue. Report it privately: see [SECURITY.md](SECURITY.md).

## Questions and contributions

See [CONTRIBUTING.md](CONTRIBUTING.md). For questions about the app itself, write to
support@readtukka.com.

## Licence

Apache License 2.0, see `LICENSE`.
