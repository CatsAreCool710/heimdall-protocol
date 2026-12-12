# Changelog

What changed in each release of the Heimdall protocol, the wire protocol and end-to-end encryption that the server and the apps share. Each version starts with Breaking changes, what stops working with older apps or servers, and Upgrading, what to do when moving to it, when it has any. Its changes are then grouped as Added, Changed, Removed, Fixed and Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), one line each, for the people building a server or an app on it; the [documentation](docs/index.md) has the details. Versions follow [Semantic Versioning](https://semver.org); the protocol version on the wire is separate, and is 1.

## [0.1.0] Unreleased

### Breaking changes

- Before version 1.0, messages and encryption can change between releases while `PROTOCOL_VERSION` stays 1, with nothing kept for older peers. A server and the apps that use it must be built against the same release. A mismatch the version does not catch fails when a message does not decode.

### Added

- One logged-in connection per device, carrying the account and its conversations, over QUIC first with the WebSocket as the fallback. The server knows who is in which channel, so it can keep banned accounts out; what is said stays end-to-end encrypted.
- End-to-end encryption: MLS groups (RFC 9420) and SFrame audio (RFC 9605), each audio frame bound to the person talking and when, devices certified by the account's identity key, invitations sealed to the person invited, and an encrypted vault for lists and status.
- OPAQUE password logins with optional two-step verification, sign-up, server invites, changing the password, and a one-time login for another device asked for from an app.
- Several devices per account, linked with an 8-digit code; a 12-word recovery key; changing keys to shut out a lost device.
- Messages, nudges, replies that name what they answer, reactions, missed voice messages, and stored history with deletion tokens, all sealed.
- Sealed profiles, an Invisible status, and who can hear, from the group.
- The conversation lists' entries: pins and their order, Mute voice, and each conversation's volume, for the account and for one device.
- Channel staff levels on the signed roster, Owner, Admin and Moderator: rules are signed by an admin or owner and never ban someone above their signer, and every roster keeps an owner.
- Invite-only channels, sealed welcome messages, moving a channel to a new key, channel links, and Delete channel for its owner.
- Server staff roles, Owner, Admin and Moderator, with the least role each request needs; server tools for channels, removing someone from a channel or letting them back in, and blocked channel names.
- Reports to the server's moderators: a plain copy of what was said, never the signed message, so a report proves nothing outside the server.
- Server settings that owners change from the apps, naming each value changed: the server's name, the talk time limit, history, invites, announcements, and channel rules with the public channels everyone joins, none by default.
- Voice quality from Ultra low to High, and a channel's rule for the least and most.
- Bot marks that admins approve, announcements, restarts planned ahead, and the server's time in the welcome.
- heimdall-build, which names each server or app build by its version, commit and protocol.
