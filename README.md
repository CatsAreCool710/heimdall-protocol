# Heimdall protocol

The parts of Heimdall that the server and every client share, kept in one
place so they cannot drift apart. The server and client repositories include
this one as a git submodule at `protocol/`.

Heimdall is a privacy-first push-to-talk app: channels and contacts, live
voice with talk tones, and a server you can host yourself. All talk is
end-to-end encrypted, so the server cannot hear or read what is said.

## Layout

- `crates/heimdall-proto`: the wire protocol: messages on the account and
  rooms, keys and signatures, channel moderation.
- `crates/heimdall-opaque`: password logins with OPAQUE (RFC 9807), both
  sides: the apps and the web pages run the client, the server the rest.
- `crates/heimdall-e2ee`: end-to-end encryption for clients: account
  secrets and device linking, MLS groups (RFC 9420), SFrame audio
  (RFC 9605), invitations, recovery keys and safety words. The
  server does not use it, only its tests do, to act as real clients.
- `docs/encryption.md`: how the encryption works.
- `docs/privacy.md`: what the server can and cannot see.
- `docs/login.md`: logging in: passwords (OPAQUE), second factors,
  passkeys, and letting an app or browser in from another device.

## Addresses and federation

Everyone has an address, `name@domain`, where the domain comes from the
server's config file. The server does not have to run on that domain: users
can be `kim@example.net` while the server lives on
`heimdall.example.net`. Clients find it through
`https://example.net/.well-known/heimdall`, which names the server's QUIC
port and certificate and its WebSocket fallback, so users only type their
address. Other servers will find each
other the same way once federation lands. Channel rules are signed by the
channel's admins with their own identity keys and name people by full
address, so any server can check them.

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

## Contributing

See `CONTRIBUTING.md`: setting up (`scripts/setup-dev.sh`), the `dev` and
`main` branches, commit messages, the checks that run before each push and
in CI, versions, the changelog and releases.
