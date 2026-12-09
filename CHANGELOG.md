# Changelog

All notable changes are listed here, newest first. It is written from the
commit messages by [git-cliff](https://git-cliff.org); versions follow
[Semantic Versioning](https://semver.org).

## [Unreleased]

The first version of the protocol shared by the server and the apps:

- One logged-in connection per device, carrying the account and its
  conversations. Like a Matrix server, the server knows who is in which
  room, so it can keep banned accounts out; what is said stays end-to-end
  encrypted. (An earlier draft kept conversations on an anonymous
  connection let in with blind passes; it was dropped.)
- End-to-end encryption: MLS groups (RFC 9420) and SFrame audio (RFC 9605),
  devices certified by the account's identity key, invitations sealed to
  the person invited, an encrypted vault for lists and status.
- Several devices per account, linked with an 8-digit code; a 12-word
  recovery key; changing keys to shut out a lost device.
- Channel moderation signed with the channel's admin key: talk limits,
  taking the floor, kicks, bans, admins and which servers may join.
