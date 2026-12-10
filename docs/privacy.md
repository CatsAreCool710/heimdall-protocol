# Privacy design

Heimdall is built so that the people running a server cannot hear what is
said or read what is kept for you: audio, invitations, your lists and your
keys are end-to-end encrypted. Like a Matrix or Mastodon server, it does
know who has an account, which conversations they are in and when they
talk. This page says what the server keeps and sees, and why.
`docs/encryption.md` covers the encryption itself.

## What the server keeps

| Kept | Why |
|---|---|
| Accounts: name, password hash, admin, disabled | To log in. |
| Each account's public identity key and its devices' certificates | So others can find a person's devices and check them. |
| Each account's vault: one encrypted blob | Contacts, channels, verification and status, readable only by the account's own devices. |
| Each account's recovery copy: the account secret sealed with the recovery key | To get back in without another device. The server cannot open it. |
| Each account's inbox: sealed notes | Contact invitations. The server sees who sent them, not what they say. |
| Channel names, and for channels with admins: the public admin key and the signed rules | The public channel directory and its moderation. The rules list banned addresses and admins. |
| In memory only, while connected: which accounts have which rooms open | To pass conversations on, and keep banned accounts out of channels. Never stored or logged; gone when they disconnect. |
| Rooms: an id, an encrypted MLS group, its encrypted commits, whether it can be closed | A conversation. Stored without its members' names. |
| Room watches: a random name and a push endpoint | To wake a phone when someone talks. Stored without the account. |
| Stored history: each room's sealed messages and recorded turns, with when, how long, how big, the epoch, and the hash of a deletion token | So devices that were away can catch up. The server cannot open them and does not store who sent them. Kept only as long as the server's, the conversation's and (for contacts) both people's settings allow, then deleted. |
| How long each person wants contact conversations kept, if they chose: the account, the room and the setting | The shorter of the two people's choices counts. Only stored for someone who changed it, and it links them to that room. |
| Each account's own history setting, and the last announcement it was shown | What it is given of stored history, and announcements not shown yet. |
| Announcements and the message of the day | From the server's admins to everyone, kept a week by default. |
| Server invitations: a hash of each code, who made it, uses left and when it expires | To let someone sign up when sign-ups are closed. The code itself is not stored, and nothing records who signed up with which invitation. |
| Each device that stays logged in: a hash of its token, the name it gave, when it logged in and was last used | So you can see your devices and log one out. |

It does not store contact lists, channel memberships, who created what,
or who said what: your lists live in your sealed vault, and stored history
does not name its senders. But while you
are connected it knows which rooms you have open, and so who you talk with.
Logs hold logins and errors, never conversations.
By default (`[logging] addresses = "failures"`) a client's IP address is
logged only for failed logins, for tools like fail2ban; `"none"` drops even
that. Rooms are never logged, and the sample nginx config turns its access
log off for `/ws`. The app keeps
its own diagnostic log on your computer only (Options menu: off, normal or
detailed), never with keys, passwords or audio.

## One connection

Each device keeps one connection to the server, logged in: QUIC first, or
a WebSocket when UDP does not get through. Either way the server sees the
device's IP address while it is connected, as any server does. It
carries the vault, the inbox, linking devices, device certificates, admin
requests, the Echo test contact, and conversations: group changes,
presence, talk and audio. Rooms open on it by proving the room's key (see
Rooms), and the server knows whose connection it is.

Earlier versions kept conversations on a second, anonymous connection let
in with blind one-time passes, so the server could not tell who talks to
whom. That was dropped: it made bans and abuse handling nearly impossible,
did not fit federation (MIMI expects a room's server to know its members),
protected little for public channels (anyone, the operator included, can
join one), and still leaked through IP addresses and timing without a
relay such as Tor. What is said stays end-to-end encrypted either way.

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
  the directory, remembers their identity
  key the first time ("trust on first use", as SSH does), makes a room for
  the two of you, and leaves a sealed invitation in their inbox.
- The invitation is sealed to their inbox key (`crypto_box` sealed box) and
  signed with your identity key. The server sees who left a note for whom,
  not what it says.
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
  GroupInfo the server keeps or passes on. The members' credentials are
  inside what is sealed, but the server knows which accounts have the room
  open.
- Opening a room: the connection signs the server's challenge with the
  room auth key. For a channel the server also checks the channel's signed
  rules against the account: a banned account, or one from a server the
  rules leave out, is refused, and is put out as soon as new rules say so.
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
  a sealed note saying who it is; it knows whose connection has the floor.

## Push notifications

A phone that is not connected can ask to be woken when someone talks in a
room. It opens the room with a **watch**: a random name, tied to a push
endpoint it registered under that name. The server stores the name and
endpoint with the room, not the account. When
someone talks, it pushes to the room's watches whose devices are not
listening already; the push itself says only which room. Inbox pushes go to
the account's devices, since the inbox is the account's own.

## What the server sees

- Who has an account, when they log in and from where (IP addresses are
  logged only for failed logins by default), and how many devices they
  have.
- Who is in which conversation while connected, so who talks with whom,
  and when and for how long someone talks. Who leaves an invitation for
  whom.
- Public channels' names, admin keys and rules, and who is in them.
- That an invite-only channel exists, its admin key and rules, and who is
  in it while connected, but not its name. Invitations to it are sealed.
  When a channel moves to a new key, the server knows which room it came
  from and went to, so it can tell the two are the same channel.
- When a conversation's stored messages and turns were sent and how big
  they are, for as long as they are kept. Live, as with talk, it sees who
  sends a message or a nudge to which room.
- Not what anyone says, their lists, their status, or their keys: those are
  sealed on the devices. A server that could read the vault or the audio
  would need the account's own devices to give their keys away.
- Channels' welcome messages are sealed for members; only their hash is
  in the rules. In a public channel the server could still join and read
  one like anyone; in an invite-only channel it cannot join.
- Members of a conversation share its keys, so one could pass off audio as
  another's.
- Without verifying, a server could give you a false identity key for
  someone the first time you add them. Verifying later shows it.
