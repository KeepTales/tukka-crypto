# Contributing

Thank you for reading this code. That is the reason it is public.

## What helps most

- **Questions about the design.** If something is unclear or looks wrong, open an issue. If
  the same question comes up more often, the answer goes into the README.
- **Bugs.** An issue with the input, what you expected and what happened. A failing test is
  the best report.
- **Vulnerabilities.** Not in an issue: see [SECURITY.md](SECURITY.md).

## How changes get in

This repository is a copy. Tukka is developed in a private repository, and the encryption
package is copied here at each release. So:

- We do not merge pull requests here.
- A pull request is still welcome as a way to show a proposal. If we take it over, we rebuild
  it in our own repository, with tests, and credit you in the commit. It then arrives here
  with the next release.
- A change to keys, the format or the protocol version is a design decision. It needs a
  written decision on our side and takes time. Please open an issue first.

## What we will probably decline

- New features, other algorithms or a different API. This package does what Tukka needs and
  nothing more.
- Changes without tests, or changes that alter the test vectors without a reason.
- Requests to support this code as a library in other projects.

We close such issues and pull requests with a short explanation. That is not a judgement of
the idea.

## Licence of contributions

By proposing a change you agree that it may be used under the licence of this repository
(Apache License 2.0).

## Tone

Be direct and be kind. We remove comments that are abusive or off topic.
