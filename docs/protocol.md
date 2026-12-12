# The wire protocol

This page describes how a Heimdall app talks to its server: how it finds
the server, the two transports, how messages are framed, and the
families of messages it sends and receives. The definitions are the Rust
types in `crates/heimdall-proto`, which the server and the apps both use.
This page is a map of them, not a replacement. Where the two disagree,
the code is right.

The protocol is version 1 (`PROTOCOL_VERSION`). Heimdall is unreleased
and very experimental, and the protocol still changes in ways that break
older apps and servers.

## Addresses

Everyone has an address, `name@domain`, such as `kim@example.org`. The
domain is the one in the server's configuration (`[server] domain`). The
server does not have to run on that host. A bare name means "on my own
server".

- Account names are 1 to 32 characters (`MAX_NAME_CHARS`), with the
  PRECIS username profiles (RFC 8265): letters and digits of any script
  and the usual ASCII punctuation, with no spaces and no `@`. A name is
  kept as typed (`UsernameCasePreserved`) and compared without case
  (`UsernameCaseMapped`, `user_key`).
- Channel names are 1 to 32 characters, with the PRECIS nickname profile
  (RFC 8266): nearly any text, spaces included, but no `@`. A name is
  kept with spaces at the ends dropped and runs of spaces made one, and
  compared without case after compatibility normalization
  (`channel_key`).
- Domains are letters, digits, dots and hyphens, with an optional
  `:port`, in lower case (`validate_domain`).

A public channel's room comes from its name and the server's domain, so
anyone who knows the name finds it. An invite-only channel's room comes
from a random key, handed only to those invited.

## Discovery

An app given an address fetches `https://DOMAIN/.well-known/heimdall`,
the discovery document. It is JSON that says where the server for that
domain is. The server makes it; the app reads it.

| Field | Meaning |
|-------|---------|
| `domain` | The domain the document is for. |
| `websocket` | The WebSocket URL, such as `wss://heimdall.example.org/ws`. |
| `protocol` | The protocol version. An app refuses a server whose version is not its own. |
| `server` | The server software's name and version. |
| `name` | The name the server's owners gave it, or null. |
| `signups` | `closed`, `approval` or `open` (`SignupMode`). |
| `push_key` | The server's VAPID public key (base64url), when push is on. |
| `web` | The base URL of the server's web pages, or null when it has none. |
| `web_login` | Whether the web pages, and with them logging in through the browser, are there. An app takes a document without it as `true`. |
| `quic` | Where QUIC is, or null: `port`, `host` (when it is not the WebSocket's host) and `cert_sha256` (lowercase hex, when the server made its own certificate). |
| `oauth` | The address of the OAuth authorization server metadata (RFC 8414), or null when there are no web pages. |

Apps take the WebSocket address and the QUIC certificate only from a
document fetched over HTTPS, or from a test server on the local network.
They connect without TLS (`ws://`) only to such a test server:
`localhost`, a name under `.localhost` or `.test`, or a private IP
address.

## Transports

Each device keeps one connection to its server. It carries everything:
logging in, the account, and every conversation. Both transports carry
the same messages. `DEFAULT_PORT` is 7373, for the WebSocket and web
pages on TCP and for QUIC on UDP.

### QUIC

QUIC (RFC 9000) is the first choice, on the UDP port the discovery
document gives, with ALPN `heimdall/1` (`QUIC_ALPN`) and TLS 1.3.

- When the server has a certificate from a certificate authority, the
  app checks it like any HTTPS site's. When the discovery document gives
  `quic.cert_sha256`, the app accepts exactly that certificate.
- The app opens one bidirectional stream and sends everything on it as
  frames: a 4-byte big-endian length, then a kind byte, then the message.
  The kind is `0` for a JSON message (`FRAME_TEXT`) or `1` for audio
  (`FRAME_BINARY`). A frame is at most 1 MiB (`MAX_FRAME`).
- Audio goes as QUIC datagrams (RFC 9221) both ways, so a lost frame is
  skipped, not waited for. Audio too large for a datagram goes on the
  stream. Datagrams may arrive before the stream message that starts
  their voice message, so a receiver keeps them a moment. A sender holds a stream
  message until 60 ms after its last datagram, so the message that ends
  talking does not overtake its audio.
- The server sends a QUIC Retry to a new connection whose address it has
  not checked yet. A connection must log in within 15 seconds.

### WebSocket

The WebSocket is the fallback, for when UDP does not get through. It is
at the discovery document's `websocket` URL, with JSON messages in text
frames and audio in binary frames. A WebSocket message is at most 1 MiB.
The server pings every 25 seconds. A connection must log in within 15
seconds, as on QUIC.

### Messages

Control messages are JSON objects tagged with `"type"` in snake case,
such as `{"type":"login_start", ...}`. Binary values (keys, MLS messages,
sealed notes and OPAQUE messages) travel as base64url without padding.
Readers also accept padding.

Audio is binary:

| Direction | Layout |
|-----------|--------|
| App to server (`AudioUp`) | `0x01`, a 4-byte big-endian frame number, then the payload. |
| Server to app (`AudioDown`) | `0x02`, a 4-byte big-endian stream number, a 4-byte big-endian frame number, then the payload. |

Each payload is one sealed audio packet: SFrame (RFC 9605) wrapped once
more with AES-SIV (see [How Heimdall encrypts talk](encryption.md#voice-messages)).
A payload is at most 1,500 bytes (`MAX_AUDIO_PAYLOAD`). Audio is mono at
48 kHz. What the packet holds depends on the voice quality, and the
server cannot tell, since it is sealed:

| Quality (`VoiceQuality`) | Codec and bitrate | Packet length |
|---------|-------------------|---------------|
| `ultra_low` | Codec2 at 1,600 bit/s | 120 ms |
| `very_low` | Opus at 8 kbit/s, narrow band | 60 ms |
| `low` | Opus at 12 kbit/s | 60 ms |
| `medium` | Opus at 16 kbit/s, wide band | 40 ms |
| `standard` (the default) | Opus at 24 kbit/s | 20 ms |
| `high` | Opus at 48 kbit/s, full band | 20 ms |

Every quality is a constant bitrate. The sealed talk note names the
codec. The server counts frames as if each were 20 ms (`FRAME_MS`), and
caps bytes too.

The frame numbers are not authenticated. Receivers order frames by the
sealed frame's own counter.

## Logging in

The first message on a connection is one of these, and only over TLS:

- `login_start`: a password login with OPAQUE (RFC 9807), followed by
  `login_finish`, and `login_code` when the account has a second factor;
- `token_login`: a device token from an earlier login, a one-time login
  link's token, or an OAuth token;
- `signup_start`: a new account, followed by `signup_finish`.

Each carries the app's `protocol` version. With `device` set (a name for
the device, such as "Kim's laptop"), the server returns a device token in
`welcome`, to log in with next time. `key_device` is the install's
encryption device id: 8 to 64 base64url characters. Passwords never
leave the device. The steps are in [Logging in](login.md).

The server answers a successful login with `welcome`:

| Field | Meaning |
|-------|---------|
| `name`, `address`, `domain` | The account name as stored, its full address, and the server's domain. |
| `server` | The server software's name and version. |
| `server_name` | The name the server's owners gave it, if any. |
| `role` | The account's place on the server's staff, if any: `moderator`, `admin` or `owner` (`ServerRole`). |
| `auto_join` | Public channels the server's owners have everyone join. A device joins each once. |
| `device_token` | The device token, if one was asked for. It logs in as the account, so the app keeps it secret. |
| `push_key` | The server's VAPID public key, when push is on. |
| `identity`, `devices`, `device_list` | The account's published keys, its devices' certificates, and the device list the account signed. |
| `motd` | The message of the day, if any. |
| `history` | The most history the server keeps (`Retention`). Devices keep past epochs' keys this long at most, so a server that does not say keeps none. |
| `keep` | What this account asked its server to keep for it (`set_keep`). |
| `now` | The server's clock, in seconds since 1970. An app only compares its own clock to it, to say when one of them is off. |

Right after `welcome`, the server sends the room event `ready`, with the
challenge that opens rooms.

## When the server stops

### A restart planned ahead

A server's owners can plan a restart ahead, from the apps
(`plan_restart`) or on the server's command line, so people can finish
what they are saying. The restart is at least ten seconds and at most a
week away (`MAX_RESTART_PLAN_SECONDS`). Every connection is told:

```json
{"type":"restart_planned","seconds":300,"reason":"updating"}
```

`seconds` is how long until the restart. `reason`, if there is one, is
what the owners wrote, at most 200 characters. It comes from the server
and is not end-to-end encrypted. The message comes when the restart is
planned, again ten minutes, one minute and ten seconds before, and at
login while one is planned. A newer plan replaces the last. If the owners
call it off (`cancel_restart`), every connection gets:

```json
{"type":"restart_cancelled"}
```

When the time comes, the server stops as below and is started again.

### Stopping

A server that is stopped on purpose, to be restarted or updated, tells
every connection first:

```json
{"type":"restarting","seconds":10}
```

`seconds` is the server's guess at how long until it is back: 10 unless
its configuration says otherwise. The server then ends anyone's talking,
as if they had let go of the push-to-talk key, and closes the connection:
a WebSocket with close code 1001 (going away), a QUIC connection with
application error code 1001.

An app that gets `restarting` keeps its session, waits that long, then
connects and logs in again with the device's kept login (`token_login`).
A connection that ends without it, after a crash or a lost network, is
treated the same way, without the wait. Either way the app tries again
with growing pauses until it is back in. It gives up only when the
server refuses the login itself or speaks another protocol version.

An app whose user did not ask to stay logged in still asks for a device
token at login, and keeps it in memory only, to come back with. When the
app closes, it sends `end_login`. That ends the token and leaves the
device's certificate in place.

## Message families

These are the groups of messages in `ClientMessage` (app to server) and
`ServerMessage` (server to app). Their fields are in
`crates/heimdall-proto/src/lib.rs`.

| Family | What it covers |
|--------|----------------|
| Login and sign-up | `login_start`, `login_finish`, `login_code`, `token_login`, `signup_start`, `signup_finish`. Answered by `login_challenge`, `second_factor_needed`, `signup_challenge`, `signup_pending`, `welcome` or `error`. |
| Password and login security | Changing the password (`change_password_start` and `change_password_finish`, answered by `password_challenge` and `password_changed`); second factors and approving a browser's login (`security`); the devices that stay logged in (`list_devices`, `forget_device`, answered by `device_list`); a one-time login for another device, such as a phone that scans it from the desktop (`login_link`, answered by `login_token`); and ending this connection's own login and nothing else (`end_login`). |
| Keys and devices | Publishing the account's identity key, device certificates and signed device list (`set_identity`, `set_device`, `set_device_list`; the server sends `identity_changed` and `devices`); linking a new device with a code (`link_start`, `link_fetch`, `link_answer`; `link_waiting`, `link_pending`, `link_answered`); and the sealed recovery copy (`recovery_put`, `recovery_get`, `recovery`). |
| The vault and inbox | The account's lists and settings, sealed with its key (`vault_get`, `vault_put`, answered by `vault`, `vault_saved` or `vault_conflict`; `vault_changed` when another device saved). Sealed notes left by others, such as contact invitations (`inbox`, `inbox_ack`). |
| Profile and history | The sealed profile (`set_profile`, answered by `profile_saved`) and how much history the account wants kept for it (`set_keep`, answered by `keep`). |
| Bots | Asking to have the account marked as a bot, a program and not a person, with a description of at most 500 characters (`bot_request`, answered by `bot_state`). An admin approves it. |
| Reports | Telling the server's moderators about someone (`report`, answered by `reported`): their address, the room if any, a reason, and an optional plain-text copy of what was said, each at most 2,000 characters (`MAX_REPORT_TEXT`). The copy is never the signed message, so it proves nothing. See [the reporting proposal](proposals/reporting.md). |
| Rooms | Everything about conversations, wrapped in `room` requests and events (below). |
| Echo | The built-in test contact, `Echo`, which plays back what you said (`echo_start`, `echo_end`; `echo_granted`, `echo_started`, `echo_ended`). |
| Push | UnifiedPush or Web Push subscriptions for the inbox, for phones that are not connected (`push_subscribe`, `push_unsubscribe`). |
| Server invitations | Codes that let someone sign up (`invite`, with action `create`, `list` or `revoke`; answered by `invite_created` or `invites`). |
| Server staff | `admin` requests, tagged with `"action"`, each answered by `admin_state` (`server_channels` for `channels`) or `error`. Each request needs a least role (`AdminRequest::needs`), and each role may do what the roles below it may. Moderators: the state, reports (`dismiss_report`), the server's channels (`channels`), Delete channel (`close_channel`), and keeping an account out of a channel or letting it back in (`remove_from_channel`, `allow_in_channel`). Admins: sign-ups (`approve`, `reject`), bots (`approve_bot`, `reject_bot`), `disable` and `enable`, `announce`, `set_motd`, and blocked channel names (`block_name`, `unblock_name`). Owners: the server's settings (`set_settings`), its staff (`set_role`, for moderators and admins), and restarts (`plan_restart`, `cancel_restart`). Owners themselves are made on the server, never from the apps. |
| From the server | `announcement`, `motd`, `server_name`, `notice`, `error`, `admin_changed` (the account's role changed), `restart_planned`, `restart_cancelled` and `restarting`. |

### Server settings

`ServerSettings` is what the owners change from the apps, kept in the
server's database. The server's configuration file gives the first
values. `set_settings` carries a `SettingsChange`: what it leaves out
stays as it was. The server checks every value:

| Setting | Range |
|---------|-------|
| `name` | At most 64 characters, one line, no control characters. Empty takes the name away. |
| `signups` | `closed`, `approval` or `open`. |
| `talk_seconds` | The talk time limit, 1 to 600 seconds (`MOST_TALK_SECONDS`). The default is 60 (`DEFAULT_TALK_SECONDS`). Channels may set shorter ones. |
| `history` | `text_days` up to 3,650, `text_count` up to 1,000,000 a conversation, `voice_hours` up to 8,760, `voice_count` up to 100,000 a conversation. Zero keeps none. |
| `invites` | `members` (whether every account may invite, one person per invitation), `days` (1 to 365) and `per_member` (at most 1,000 waiting at once). |
| `announcement_days` | 1 to 365. |
| `channels` | Who may make public and invite-only channels (`everyone`, `staff` or `nobody`), `per_account` and `members` (0 for no limit, at most 100,000), and `auto_join` (at most 20 public channels). |

What could break the server or expose it, such as its domain, addresses,
certificates, storage, limits, logging and push, is set only in the
configuration file.

### Rooms

A room is one conversation: a channel, or two contacts. Its id, its auth
key and its wrapping key all come from a room key only its members know
(for a public channel, from the channel's name). A room id is 32 bytes
in base64url, 43 characters. Room requests and events travel inside
`{"type":"room","request":{...}}` and `{"type":"room","event":{...}}`
messages, tagged with `"type"` in turn.

- **Opening a room** proves knowledge of its key: the app signs the
  server's challenge with the room's auth key (`open`). The server then
  knows this connection is in that room, and answers `opened` with the
  connection's number in the room (`sub`), the others', the talk time
  limit, a channel's staff and rules, the history kept and the newest
  stored item's number. `visibility` hides an invisible account's
  connection from the others in its rooms.
- **The group.** Each room holds an MLS group (RFC 9420) of its members'
  devices. The server keeps the group's epoch, the commits that got it
  there and its latest GroupInfo, all sealed with the wrapping key, and
  accepts the first commit made in each epoch (`fetch`, `create`,
  `commit`; `state`, `accepted`, `rejected`, `committed`). A GroupInfo or
  commit is at most 256 KiB (`MAX_GROUP_MESSAGE`).
- **Notes.** Sealed notes, such as presence, go to the room's other
  connections or to one of them (`post`, `posted`). A note is at most
  4,096 bytes (`MAX_NOTE`).
- **Talking.** The app asks for the floor (`talk_start`, with a sealed
  note of who is talking). The server grants it (`talk_granted`) or says
  the room is busy (`busy`), and tells the others (`talk_started`). Audio
  follows, then `talk_end`, and the others get `talk_ended`. The server
  ends talking past the talk time limit and tells the talker. A channel's
  staff may take the floor.
- **Messages, nudges and stored history.** Sealed text messages
  (`message`, at most 16 KiB sealed, `MAX_MESSAGE`), nudges (`nudge`,
  `nudged`), fetching stored messages and voice messages (`history`,
  `missed`, `fetch_turn`; `history`, `missed`, `turn`, `turn_stored`),
  deleting stored items (`remove`, `removed`), and a contact
  conversation's history setting (`set_retention`, `retention_changed`).
  One answer holds at most 200 items (`MAX_HISTORY_BATCH`) and 512 KiB
  (`MAX_HISTORY_BYTES`). The server keeps at most 640 KiB of one voice
  message (`MAX_STORED_TURN`). Frames past that are relayed live but not
  kept.
- **Channels.** The directory of public channels (`channel_find`),
  creating channels, public (`channel_create`) or invite-only
  (`private_channel_create`), with their first signed staff list and
  rules so they start with them, and signed rules and staff lists
  (`set_policy`, `set_admins`; `channel_changed`, `rules_outdated`).
  Also putting a connection out (`kick`, `kicked`), bans (`banned`),
  moving a channel to a new key (`move_channel`, `moved`), Delete channel
  by an owner (`close_channel`, `closed`), and the channel's sealed
  welcome message (`set_welcome`, `welcome`).
- **Contacts.** Looking up an account's keys, devices, sealed profile and
  bot mark (`directory`, `directory_entry`), leaving a sealed note in its
  inbox (`deliver`, `delivered`), and closing a contact conversation
  (`close`).
- **Push watches** on a room, under a random name (`watch`, `unwatch`).

A refused room request gets a room `error` naming the room and the
request's type, where the request named a room, so an app can tell its
own background requests from what the user asked for.

How the encryption inside rooms works is in
[How Heimdall encrypts talk](encryption.md). What the server learns from
all this is in the [privacy design](privacy.md).

## Versioning

`PROTOCOL_VERSION` goes up whenever the wire format changes
incompatibly. The app sends its version when it logs in, and the server
refuses a different one, saying which to update. The apps also check the
discovery document's `protocol` before connecting. Fields added without
breaking older peers are optional (absent fields take defaults), so they
do not need a new version. While Heimdall is unreleased, breaking
changes may still be made within version 1.

A change to the protocol is committed in this repository first. The
server and client repositories then each commit the new submodule
commit, so each records the protocol it was built and tested against.
