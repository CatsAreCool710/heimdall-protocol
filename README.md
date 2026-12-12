# Heimdall protocol

The parts of Heimdall that the server and every client share, kept in one
place so they cannot drift apart. The server and client repositories include
this one as a git submodule at `protocol/`.

Heimdall is a privacy-first push-to-talk app: channels and contacts, live
voice with talk tones, and a server you can host yourself. All talk is
end-to-end encrypted, so the server cannot hear or read what is said.

## Very experimental

Heimdall is very experimental. It has not been released, its encryption
and login code have not had an independent security audit, and its
protocol, database and saved files still change in ways that break what
came before: an update can mean setting passwords again, linking devices
again and losing local history. Don't rely on it yet to keep anything
private or to reach anyone when it matters. It's written with AI help; see
[How Heimdall is made](#how-heimdall-is-made).

## Layout

- `crates/heimdall-proto`: the wire protocol: messages on the account and
  rooms, keys and signatures, channel moderation.
- `crates/heimdall-opaque`: password logins with OPAQUE (RFC 9807), both
  sides: the apps and the web pages run the client, the server the rest.
- `crates/heimdall-build`: names the build a server or app is made from
  (version, commit, protocol commit), for their build scripts.
- `crates/heimdall-e2ee`: end-to-end encryption for clients: account
  secrets and device linking, MLS groups (RFC 9420), SFrame audio
  (RFC 9605), invites, recovery keys, safety words, sealed profiles
  (display names and status messages) and counting who can hear a
  conversation. The server does not use it, only its tests do, to act as
  real clients.
- `docs/encryption.md`: how the encryption works.
- `docs/privacy.md`: what the server can and cannot see.
- `docs/login.md`: logging in: passwords (OPAQUE), second factors,
  passkeys, and letting an app or browser in from another device.

## Addresses

Everyone has an address, `name@domain`, where the domain comes from the
server's config file. The server does not have to run on that domain: users
can be `kim@example.net` while the server lives on
`heimdall.example.net`. Clients find it through
`https://example.net/.well-known/heimdall`, which names the server's QUIC
port and certificate and its WebSocket fallback, so users only type their
address. Channel rules are signed by the channel's owners and admins with their own
identity keys and name people by full address, so members can check them
without trusting the server.

## Changing the protocol

A change here is committed in this repository first. Then the server and
client repositories each commit the new submodule commit, so each records
the protocol version it was built and tested against.

## Tests

```
cargo test --workspace
```

The encryption tests run several devices against a stand-in for the
server's ordering.

## How Heimdall is made

Much of Heimdall's code and documentation is written with AI coding tools,
mainly Claude, directed by its maintainer, a programmer who uses a screen
reader every day. The maintainer reviews the AI's changes before they go in,
and changes are formatted, linted and tested on Windows and Linux before
they're committed. Security-sensitive parts are built on established
libraries (OpenMLS, SFrame, OPAQUE, WebAuthn, SQLCipher and others) rather
than written from scratch, and AI reviews of the design and code are run
along the way, but none of that replaces an independent audit.

AI can get things wrong in ways that aren't obvious, including in security
code. If something looks wrong, reads oddly or doesn't work with your screen
reader, please report it.

If software made with AI isn't for you, that's completely fine, and no hard
feelings.

## License

Copyright 2026 Jeremiah Ticket and the Heimdall contributors.

The protocol crates are under the Apache License, version 2.0
([LICENSE](LICENSE)), so anyone may build their own Heimdall app or
server on them, open or closed, keeping the copyright and license
notices.

The documentation in `docs/` is under the Creative Commons Attribution
4.0 International license ([docs/LICENSE](docs/LICENSE)). Anyone may
share and adapt it, crediting Jeremiah Ticket and the Heimdall
contributors. The code examples in the documentation may also be used
under the Apache License, version 2.0. [NOTICE](NOTICE) says the same.

The Heimdall server and apps are under the GNU Affero General Public
License, version 3 only.

## Contributing

See `CONTRIBUTING.md`: setting up (`scripts/setup-dev.sh`), the `dev` and
`main` branches, commit messages, the checks that run before each push and
in CI, versions, the changelog and releases.
