# Notes for AI coding agents: Heimdall protocol

Read [README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md) first.
This file adds what an agent needs most often. Heimdall is a privacy-first,
end-to-end encrypted push-to-talk system, and very experimental.

## Layout

- `crates/heimdall-proto`: the messages between apps and servers (serde
  JSON), keys, signed structures (`keys::signed`, tls_codec), channel
  rules and admins (`moderation.rs`).
- `crates/heimdall-e2ee`: end-to-end encryption on OpenMLS and SFrame:
  accounts, devices, rooms, profiles, who can hear.
- `crates/heimdall-opaque`: OPAQUE password logins (opaque-ke).
- `crates/heimdall-build`: build-script stamp (vergen-gitcl): HEIMDALL_VERSION,
  HEIMDALL_BUILD_INFO etc.; dev builds unless HEIMDALL_RELEASE=1.
- `docs/`: the protocol reference, `encryption.md`, `privacy.md`, and
  `proposals/`.

heimdall-server and heimdall-client include this repository as a submodule
at `protocol/`. A change here lands here first, then each of them moves its
pin; keep the three building together.

## Commands

| What | Command |
|------|---------|
| Set up a clone | `scripts/setup-dev.sh` |
| Everything CI checks | `scripts/check.sh` |

When the protocol changes, update `docs/protocol.md` and, where it touches
what the server sees or what is encrypted, `privacy.md` and
`encryption.md` in the same commit.

## Rules that hold for every change

- **Privacy.** The server must never be able to hear or read what people
  say, or see their lists or keys. It knows who talks to whom and when,
  like other chat servers; content stays end-to-end encrypted (MLS for
  groups, SFrame for audio). Admins cannot snoop, by design. Never log
  conversation content, keys, passwords, tokens or login links.
- **Deniability as in other MLS apps.** Voice is deniable; text and notes
  are signed. Add nothing that proves who said what to a third party, and
  never put signatures in abuse reports.
- **Accessibility, both ways.** Everything works with a screen reader
  (native controls with labels, announcements spoken) and looks right to
  sighted people (clear layout, visible focus, visible text for anything
  spoken or played as a sound, contrast at WCAG 2.2 AA or better).
- **Libraries, not hand-rolled code.** Use well-known, maintained crates,
  above all for cryptography, formats and protocols. Write code by hand
  only where no library fits, and say why in the commit. sqlx stays on
  0.8.
- **Unreleased.** The protocol version stays 1 and there are no
  compatibility shims: change the format and the code together.
- **Names in examples and tests.** Only `example.org`, `example.net`,
  `*.example`, `heimdall.test` and other reserved names, and test people
  such as Kim, Sam and Ana. Never real domains, real people, personal
  details or local paths. Do not name other push-to-talk products.
- **Never commit local data.** `dev/`, databases, `.env` files, keys and
  passwords stay out; the pre-commit hook refuses them.

## How to work here

- Conventional Commits (`feat(rooms): ...`, `fix: ...`, `!` for breaking).
  The hooks check formatting, secrets and commit messages before each
  commit and run the full check before each push. Never bypass them
  (`--no-verify` is not allowed); fix what they report.
- Commit locally on `dev`. Do not push, tag or open pull requests unless
  the maintainer asks.
- Run `scripts/check.sh` before saying something is done. It is what CI
  runs: formatting, clippy with warnings as errors, every test, and
  `scripts/lint-repo.sh` (gitleaks, shellcheck, actionlint).
- Say plainly what you ran and what you did not.
- Docs are for people who already use their tools: do not explain how to
  use a screen reader, a terminal or git. Describe what is on screen as
  well as the keys and what is spoken.
- AI-assisted work follows CONTRIBUTING.md, "Using AI tools".
