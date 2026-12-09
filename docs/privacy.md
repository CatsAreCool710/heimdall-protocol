# Privacy design

Heimdall is built so that the people running a server cannot hear what is
said, and cannot tell who talks to whom. This page says how, and where the
limits are. `docs/encryption.md` covers the audio encryption itself.

## What the server keeps

| Kept | Why |
|---|---|
| Accounts: name, password hash, admin, disabled | To log in. |
| Each account's public identity key and its devices' certificates | So others can find a person's devices and check them. |
| Each account's vault: one encrypted blob | Contacts, channels, verification and status, readable only by the account's own devices. |
| Each account's recovery copy: the account secret sealed with the recovery key | To get back in without another device. The server cannot open it. |
| Each account's inbox: sealed notes | Contact invitations. The server cannot see who sent them. |
| Channel names, and for channels with admins: the public admin key and the signed rules | The public channel directory and its moderation. The rules list banned addresses and admins. |
| In memory only, while connected: which accounts are in which public channel | To keep banned accounts out. Never stored or logged; gone when they disconnect. |
| Rooms: an id, an encrypted MLS group, its encrypted commits, whether it can be closed | A conversation. The server cannot tell whose it is. |
| Room watches: a random name and a push endpoint | To wake a phone when someone talks. Not linked to an account. |
| Spent passes | So a pass is not used twice. Not linked to anyone. |

It does not keep contact lists, channel memberships, who created what, or
anything about talk. It knows who is in a public channel only while they
are connected to it. Logs hold logins and errors, never conversations.
By default (`[logging] addresses = "failures"`) a client's IP address is
logged only for failed logins, for tools like fail2ban; `"none"` drops even
that. Room connections are never logged with an address, and the sample
nginx config turns its access log off for `/ws`, since account and room
connections from one address at one moment would link them. The app keeps
its own diagnostic log on your computer only (Options menu: off, normal or
detailed), never with keys, passwords or audio.

## Two connections

Each device keeps three WebSocket connections to the server.

- The **account connection** logs in. It carries only what belongs to the
  account: the vault, the inbox, linking devices, device certificates,
  passes, admin requests and the Echo test contact.
- The **room connection** never logs in. It opens with a *pass* and then
  joins rooms by proving it knows each room's key. Everything about
  conversations with contacts happens here: group changes, presence, talk
  and audio, and looking people up and leaving them notes.
- The **channel connection** is a room connection signed in as the
  account, with a one-use ticket from the account connection. Public
  channels open only here, so the server knows who is in them and can keep
  out anyone their rules ban.

So the server sees a logged-in account doing account things and being in
public channels, and, separately, anonymous connections in contacts' rooms.
A stock server cannot link those to the account.
A server changed to spy could still match them by IP address and timing;
hiding that needs a relay such as Tor (step C, not built).

### Passes

A pass lets an anonymous connection in without saying who it is. Logged-in
devices get passes in batches through a VOPRF (RFC 9497, ristretto255): the
device blinds random values, the server signs them blind, and the device
unblinds them. When a pass is shown later, the server can check it is one of
its own but cannot tell which account it went to. Each day has its own key,
and passes of the last two days are accepted, so a disabled account's
passes run out within two days. An account gets at most 1000 passes a day.
A device keeps a few spare passes and uses the oldest, so the pass shown
was handed out earlier, not seconds before.

The anonymous connection starts by saying hello; the server answers with
the day's public keys, and only then does the app show its pass. The app
checks the keys are the ones its account connection got, and hangs up if
not, so the server cannot mark one person by giving them a key of their own
and seeing it come back.

## Identity and devices

- Each account has an **account secret** (32 random bytes) made by its first
  device. From it come the account's **identity key** (Ed25519, signs
  device certificates), its **inbox key** (X25519, opens invitations) and its
  **vault key**. Only the account's devices hold it; the server holds the
  public halves.
- Each device has its own **device key** (Ed25519). A device certificate,
  signed by the identity key, says "device D with key K belongs to
  name@domain". Everyone checks it.
- **Adding a device**: log in on the new device. It shows an 8-digit code.
  On a device you already use, choose *Link a device* and type the code. The
  two run SPAKE2 over the server with that code, and the old device sends
  the account secret encrypted with the key they agree on. The server only
  passes the messages on and, without the code, gets one guess at most; a
  wrong guess shows as a failed link.
- **Recovery key**: twelve words shown once when the account is made (and
  again whenever you make a new one, *File, Make a new recovery key*).
  Typed on a new device, they restore the account secret from a sealed copy
  the server keeps but cannot open. Keep them private: they do the same for
  anyone.
- **Lost or stolen device**: on a device you still have, choose *Change
  keys and unlink other devices*. A new account secret is made and your
  lists are kept, sealed with it; every other device and browser is logged
  out and must be linked again; a new recovery key is made, since the old
  one may be with the lost device. Contacts are told your keys changed.
- **No other device and no recovery key**: choose *Start over*. A new account secret is
  made. Contacts and channels in the old vault are gone, and your contacts
  are told your safety key changed.
- **Logging out for good** deletes the device's keys and its certificate.
  Others take it out of every conversation the next time they look.

## Contacts and verification

- Adding a contact is just typing their address. The app looks them up in
  the directory (over the anonymous connection), remembers their identity
  key the first time ("trust on first use", as SSH does), makes a room for
  the two of you, and leaves a sealed invitation in their inbox.
- The invitation is sealed to their inbox key (`crypto_box` sealed box) and
  signed with your identity key. The server sees that someone left a note
  for them, not who.
- When they add you back, they join the room. Once both have, you can talk.
  If both of you add each other at the same moment, the room with the
  smaller id wins on both sides.
- **Verifying is optional.** Each pair of contacts has a safety number:
  twelve words worked out from both identity keys. Read them to each other
  on a call, or in person; if they match, mark the contact verified.
- If a contact's identity key changes, the app tells you. For an
  unverified contact it is a plain notice. For a verified one it is a
  warning, and their audio is held back until you accept the new key.
- Removing a contact closes your room with them.

## Rooms

A room is one conversation: a channel, or two contacts.

- A **room key** (32 bytes) belongs to each room. For two contacts it is
  random, made by whoever adds first, and passed in the invitation. For a
  public channel it comes from the channel's name and domain, so anyone
  with an account can join.
- From the room key come a **room auth key** (Ed25519) that proves
  knowledge of the key, the **room id** the server knows it by (a hash of
  the auth key, so the server checks that whoever opens a room first holds
  its key, and nobody can take a room's id ahead of its members), and the
  **wrapping key** (XChaCha20-Poly1305) that seals every MLS message and
  GroupInfo the server keeps or passes on. The server never sees who is in
  a room, since credentials are inside what is sealed.
- Opening a room: the connection signs the server's challenge with the
  room auth key. Contacts' rooms open on the anonymous connection, public
  channels on the channel connection, where the server also checks the
  channel's signed rules against the account: a banned account, or one
  from a server the rules leave out, is refused, and is put out as soon as
  new rules say so.
- A room for two contacts can be **closed** by either of them, which
  deletes it on the server; the other's app then drops the contact. Channel
  rooms cannot be closed. Leaving a channel just stops following its room
  and deletes this device's keys for it; the device stays listed in the
  group until someone takes it out, but can no longer read anything.
- Inside, the MLS group works as before (see `encryption.md`): devices
  join by external commit, the server takes the first commit in each epoch,
  and every member checks every leaf: the certificate chain, the identity
  key it remembers for that address, that the device is still listed, and
  for two contacts, that it belongs to one of them. Leaves that fail are
  taken out by whoever notices first.
- **Presence and status** travel inside rooms, sealed with the group's keys
  like audio. The server only says that a connection opened or left a room.
- **Talk**: the server keeps one talker per room, as before, and passes on
  a sealed note saying who it is. In contacts' rooms it never learns the
  name; in a public channel it knows which account's connection has the
  floor.

## Push notifications

A phone that is not connected can ask to be woken when someone talks in a
room. It opens the room with a **watch**: a random name, tied to a push
endpoint it registered on its account connection under that name. The
server stores the name and endpoint with the room, not the account. When
someone talks, it pushes to the room's watches whose devices are not
listening already; the push itself says only which room. Inbox pushes go to
the account's devices, since the inbox is the account's own.

## What is still visible

- To the server: who has an account, when they log in and from where, how
  many devices they have, how many invitations they get and how many
  passes they ask for, which anonymous connections are in which room, and
  when someone talks in a room. Not whose connections they are.
- Timing and IP addresses: an account connection and a room connection from
  the same address at the same moment are likely the same device. A stock
  server keeps neither in a way that links them, but a server changed to
  spy could.
- Public channels: who is in them and who talks when. They are open to
  anyone with an account, the server's operator included, since their room
  key comes from the name; hiding their members from the server protected
  little, and knowing them lets it keep banned people out, as other
  services do. Invite-only channels with a secret key (not built yet) would
  stay hidden like contacts, banning by changing the key.
- Members of a conversation share its keys, so one could pass off audio as
  another's.
- Without verifying, a server could give you a false identity key for
  someone the first time you add them. Verifying later shows it.
