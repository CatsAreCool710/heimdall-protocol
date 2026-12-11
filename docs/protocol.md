# The wire protocol

How a Heimdall app talks to its server: how it finds the server, the two
transports, how messages are framed, and the families of messages it
sends and receives. The definitions themselves, with every field, are the
Rust types in `crates/heimdall-proto`, which the server and the apps both
use; this page is a map of them, not a replacement.

The protocol is version 1 (`PROTOCOL_VERSION`). Heimdall is unreleased
and very experimental, and the protocol can still change in ways that
break older apps and servers.

## Addresses

Everyone has an address, `name@domain`, such as `kim@example.org`. The
domain is the one in the server's config (`[server] domain`); the server
does not have to run on that host. A bare name means "on my own server".

- Account names are 1 to 32 characters, compared with the PRECIS username
  profiles (RFC 8265): letters and digits of any script and the usual
  ASCII punctuation, no spaces, no `@`, kept as typed and compared without
  case.
- Channel names are up to 32 characters, with the PRECIS nickname profile
  (RFC 8266): nearly any text, spaces included, compared without case
  after normalisation.
- Domains are letters, digits, dots and hyphens, with an optional
  `:port`, in lower case.

A public channel's room comes from its name and the server's domain, so
anyone who knows the name finds it. An invite-only channel's room comes
from a random key, handed only to those invited.

## Discovery

An app given an address fetches
`https://DOMAIN/.well-known/heimdall`, the discovery document: JSON
saying where the server for that domain is.

| Field | Meaning |
|-------|---------|
| `domain` | The domain the document is for. |
| `websocket` | The WebSocket URL, such as `wss://heimdall.example.org/ws`. |
| `protocol` | The protocol version. An app refuses a server whose version is not its own. |
| `server` | The server's name and version. |
| `signups` | `closed`, `approval` or `open`. |
| `push_key` | The server's VAPID public key (base64url), when push is on. |
| `web` | The base URL of the server's web pages, or null when there are none. |
| `web_login` | Whether the web pages, and with them logging in through the browser, are there. An app takes a document without it as `true`. |
| `quic` | Where QUIC is, or null: `port`, `host` (when not the WebSocket's host) and `cert_sha256` (lowercase hex, when the server made its own certificate). |
| `oauth` | The address of the OAuth authorization server metadata (RFC 8414), or null. |

Apps take the WebSocket address and QUIC's certificate only from a
document fetched over HTTPS, or from a test server on the local network,
and connect without TLS (`ws://`) only to such a test server: `localhost`,
a name under `.localhost` or `.test`, or a private IP address.

## Transports

Each device keeps one connection to its server, which carries everything:
logging in, the account, and every conversation. Both transports carry the
same messages.

### QUIC

QUIC (RFC 9000) is the first choice, on the UDP port the discovery
document gives (by default 7373, `DEFAULT_PORT`), with ALPN `heimdall/1`
and TLS 1.3.

- The server's certificate is checked like any HTTPS site's when the
  server has one from a certificate authority; when the discovery document
  gives `quic.cert_sha256`, the app accepts exactly that certificate.
- The client opens one bidirectional stream and sends everything on it as
  frames: a 4-byte big-endian length, then a kind byte, `0` for a JSON
  message (`FRAME_TEXT`) or `1` for audio (`FRAME_BINARY`), then the
  message. A frame is at most 1 MiB (`MAX_FRAME`).
- Audio goes as QUIC datagrams (RFC 9221) both ways, so a lost frame is
  skipped, not waited for. Audio too large for a datagram goes on the
  stream. Datagrams may arrive before the stream message that starts their
  turn, so a receiver keeps them a moment. A sender holds a stream message
  until 60 ms after its last datagram, so the message ending a turn does
  not overtake its audio.
- New connections first get a QUIC Retry, and must log in within 15
  seconds.

### WebSocket

The fallback, when UDP does not get through, at the discovery document's
`websocket` URL: JSON messages in text frames, audio in binary frames. A
WebSocket message is at most 1 MiB. The server pings every 25 seconds.

### Messages

Control messages are JSON objects tagged with `"type"` in snake case, such
as `{"type":"login_start", ...}`. Binary values (keys, MLS messages,
sealed notes, OPAQUE messages) travel as base64url without padding.

Audio is binary:

| Direction | Layout |
|-----------|--------|
| Client to server (`AudioUp`) | `0x01`, a 4-byte big-endian frame number, then the payload. |
| Server to client (`AudioDown`) | `0x02`, a 4-byte big-endian stream number, a 4-byte big-endian frame number, then the payload. |

Each payload is one 20 ms Opus frame, 48 kHz mono, sealed with SFrame
(RFC 9605): at most 1,500 bytes. The frame numbers are not authenticated;
receivers order frames by the sealed frame's own counter.

## Logging in

The first message on a connection is one of:

- `login_start`: a password login with OPAQUE (RFC 9807), followed by
  `login_finish`, and `login_code` when the account has a second factor;
- `token_login`: a device token from an earlier login, a one-time login
  link's token, or an OAuth token;
- `signup_start`: a new account, followed by `signup_finish`.

Each carries the client's `protocol` version. A device that asks for one
gets a device token in `welcome`, to log in with next time. Passwords
never leave the device. The steps are in [logging in](login.md).

The server answers a successful login with `welcome`: the account's name
and address, whether it is a server admin or owner, the device token if asked for,
the account's published keys and devices, the message of the day, and the
history limits. Right after, it sends the room `ready` event with the
challenge that opens rooms.

## When the server stops

### A restart planned ahead

A server's owners can plan a restart ahead (an owner's request,
`plan_restart`, or the server's own command line), so people can finish
what they are saying. Every connection is told:

```json
{"type":"restart_planned","seconds":300,"reason":"updating"}
```

`seconds` is how long until the restart; `reason`, if there is one, is
what the admins wrote, from the server and not end-to-end encrypted. It
comes when the restart is planned, again ten minutes, one minute and ten
seconds before, and at login while one is planned. A newer one replaces
the last. If the admins call it off (`cancel_restart`):

```json
{"type":"restart_cancelled"}
```

When the time comes, the server stops as below and is started again.

### Stopping

A server that is stopped on purpose (to be restarted or updated) tells
every connection first:

```json
{"type":"restarting","seconds":10}
```

`seconds` is the server's guess at how long until it is back. It then ends
any talk turn in progress, as if the talker had let go, and closes the
connection: a WebSocket with close code 1001 (going away), a QUIC
connection with application error code 1001.

An app that gets `restarting` keeps its session, waits that long, then
connects and logs in again with the device's kept login (`token_login`).
A connection that ends without it (a crash, a lost network) is treated the
same way, without the wait. Either way the app tries again with growing
pauses until it is back in, and gives up only when the server refuses the
login itself or speaks another protocol version.

An app whose person did not ask to stay logged in still asks for a device
token at login, and keeps it in memory only, to come back with. When it
closes it sends `end_login`, which ends that token and leaves the device's
certificate in place.

## Message families

These are the groups of messages in `ClientMessage` (client to server) and
`ServerMessage` (server to client). Their exact fields are in
`crates/heimdall-proto/src/lib.rs`.

| Family | What it covers |
|--------|----------------|
| Login and sign-up | `login_start`, `login_finish`, `login_code`, `token_login`, `signup_start`, `signup_finish`; answered by `login_challenge`, `second_factor_needed`, `signup_challenge`, `signup_pending`, `welcome` or `error`. |
| Password and login security | Changing the password (`change_password_start` and `_finish`), second factors and approving a browser's login (`security`), the devices that stay logged in (`list_devices`, `forget_device`), a one-time login for another device, as a phone scans from the desktop (`login_link`, answered with `login_token`), ending this connection's own login and nothing else (`end_login`). |
| Keys and devices | Publishing the account's identity key, device certificates and signed device list (`set_identity`, `set_device`, `set_device_list`); linking a new device with a code (`link_start`, `link_fetch`, `link_answer`); the sealed recovery copy (`recovery_put`, `recovery_get`). |
| The vault and inbox | The account's lists and settings, sealed with its key (`vault_get`, `vault_put`, with version checks); sealed notes left by others, such as contact invitations (`inbox`, `inbox_ack`). |
| Rooms | Everything about conversations, wrapped in `room` requests and events (below). |
| Echo | The built-in test contact, `Echo`, which plays a turn back (`echo_start`, `echo_end`). |
| Push | UnifiedPush or Web Push subscriptions for phones that are not connected (`push_subscribe`, `push_unsubscribe`). |
| Server invitations | Codes that let someone sign up (`invite`: create, list, revoke). |
| Administration | For server admins (`admin`): sign-up requests, bot marks, disabling and enabling accounts, announcements and the message of the day. Owners (`owner`), who are admins too, may also set the sign-up mode and the server's longest turn (`set_talk_limit`), choose the admins (`set_admin`), and plan or call off a restart. The server refuses an owner's request from anyone else. |
| From the server | Announcements, the message of the day, notices, errors, a planned restart, and `restarting` (below). |

### Rooms

A room is one conversation: a channel, or two contacts. Its id, its auth
key and its wrapping key all come from a room key only its members know
(for a public channel, from the channel's name). Room requests and events
travel inside `{"type":"room", ...}` messages, tagged with `"type"` in
turn.

- **Opening a room** proves knowledge of its key: the client signs the
  server's challenge with the room's auth key. The server then knows this
  connection is in that room.
- **The group.** Each room holds an MLS group (RFC 9420) of its members'
  devices. The server keeps the group's epoch, the commits that got it
  there and its latest GroupInfo, all sealed with the wrapping key, and
  accepts the first commit made in each epoch.
- **Talk turns.** The client asks for the floor (`talk_start`, with a
  sealed note of who is talking); the server grants it or says the room is
  busy, and tells the others a turn started. Audio follows, then
  `talk_end`. The server ends a turn past the talk limit and tells the
  talker; a channel admin may take the floor.
- **Messages, nudges and stored history.** Sealed text messages,
  nudges, fetching stored history and missed voice turns, deleting stored
  items, and each conversation's history setting.
- **Channels.** The directory of public channels, creating channels
  (public or invite-only, with their first signed rules so they start
  with them), signed rules and admin lists, kicks, bans,
  moving a channel to a new key, and channels' sealed welcome messages.
- **Contacts.** Looking up an account's keys and devices, and closing a
  contact conversation.
- **Push watches** on a room, under a random name.

How the encryption inside rooms works is in
[how Heimdall encrypts talk](encryption.md); what the server learns from
all this is in the [privacy design](privacy.md).

## Versioning

`PROTOCOL_VERSION` goes up whenever the wire format changes incompatibly.
The client sends its version when it logs in and the server refuses a
different one, saying which to update; the apps also check the discovery
document's `protocol` before connecting. Fields added without breaking
older peers are optional (absent fields take defaults), so they do not
need a new version. While Heimdall is unreleased, breaking changes may
still be made within version 1.

A change to the protocol is committed in this repository first; the server
and client repositories then each commit the new submodule commit, so each
records the protocol it was built and tested against.
