# How Heimdall encrypts talk

All audio is end-to-end encrypted: sealed on the talker's device and opened
only on the listeners' devices. The server passes it on without being able
to open it, and keeps the groups of devices in order without holding any key.

The client side is in `crates/heimdall-e2ee`, the server side in
`crates/heimdall-server/src/rooms.rs` in the heimdall-server repository,
and the messages in
`crates/heimdall-proto` (protocol version 6). `docs/privacy.md` covers the
rest: accounts, devices, rooms and what the server can see.

## Pieces

- **MLS** (Messaging Layer Security, RFC 9420), through OpenMLS, keeps a
  shared secret among a changing group of devices. Every change (a device
  joins, a device is taken out) is a *commit* that moves the group to a new
  *epoch* with fresh keys. Devices that left cannot follow, and new ones
  cannot read what came before.
- **SFrame** (RFC 9605) seals each 20 ms Opus frame with AES-128-GCM, using
  a key per sender derived from the group's current epoch, as RFC 9605
  section 5.2 describes for MLS.
- Suite: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- Opus runs at a constant bitrate, so every sealed frame is the same size
  and the sizes do not give away what is said (with variable bitrate they
  can, even encrypted).

## Groups

There is one group per conversation, in the conversation's room (see
`privacy.md`): a channel, or two contacts who added each other. The room
key, which only members have, also seals every MLS message and GroupInfo the
server keeps or passes on, so the server cannot see who is in a group.

Every app install is a member in its own right, so someone on a computer
and a phone is two members. A member's credential names its address and
device, and carries the device's certificate, signed by the account's
identity key.

## What the server does

For each room it keeps the epoch, the commits that got it there (for a
month), and the latest *GroupInfo*: the group's public half, which lets a
device join without anyone else online. All of it is sealed with the room
key.

- It lets a connection work on a group only if it proved it holds the room
  key when it opened the room.
- It accepts the first commit made in each epoch and turns the others
  away, so every device sees the same history. The sender is told first,
  then every other connection in the room.

It does not know who belongs in a group: the members decide that, from the
directory of identity keys and device certificates. It cannot read audio,
and the MLS messages it keeps give it nothing that opens audio either.

## What a device does

When it learns of a conversation (logging in, or the lists change), it
fetches the group:

- No group yet: it creates one with only itself in it, and the server
  keeps it unless someone else's arrived first.
- It is already in the group, a few epochs behind: it applies the commits
  it missed.
- Otherwise (new device, or too far behind): it joins with an *external
  commit* from the GroupInfo.

Once current, it checks every member and takes out any that should not be
there, including an old place of its own from before it last joined. A
member stays if its certificate was signed by the identity key its account
publishes, the device is still listed for the account, the key matches the
one remembered for a contact, and, in a room for two contacts, it is one of
the two. Whichever device notices first does this; the others' identical
commits are turned away and they catch up.

Before applying any commit, a device checks the certificate of the member
who made it, and that it adds nobody (devices only ever add themselves). So
a member cannot put in a device under someone else's name, and the server
cannot put in one of its own: it does not have the identity key to sign it.

Audio goes out, and incoming audio is played, only when the conversation's
group is ready on this device and every member checks out against what the
account directory lists. A member with keys or a device the directory did
not list makes the device look the account up again before deciding;
until then the room stays quiet. Otherwise the app says encryption is still
being set up.

Replays are refused:

- Audio: for each SFrame key, a device keeps the highest frame counter it
  has opened and drops anything at or below it.
- Talk notes are signed by the sending device and carry the time; a note
  more than five minutes off, or not signed by a member, is ignored.
- The GroupInfo the server keeps is sealed together with its room and
  epoch, so the server cannot hand back an older one.
- Invitations carry a signed time. One older than the room already shared
  with that contact, or than the 30 days the inbox keeps notes, is ignored.
- The saved lists carry a counter, and each device keeps its last copy. If
  the server hands back an older copy, or none, the device uses its own and
  saves it again. Frames from the
two epochs before the current one can still be opened, for audio that was
on its way when the group changed.

Keys are kept per account in a SQLite database in the app's data folder,
through `openmls_sqlx_storage`. Each app start uses a new number in its
SFrame key ids, so frame counters starting again never repeat a nonce under
the same key. Logging out for good deletes the database.

## Devices and recovery

A device that has the account secret can:

- link a new device, which shows a code to type on the old one;
- make a recovery key: twelve words (BIP39, 128 random bits). The account
  secret, sealed with a key derived from them, is kept by the server, which
  cannot open it. On a new device, the words get the account back with its
  lists, without another device. A new account gets one at once; making a
  new one replaces the old;
- change the account's keys, for a lost or stolen device: a new account
  secret, the lists sealed again with it, every other device and browser
  logged out, and a new recovery key. The lost device keeps only old keys,
  which no longer open the lists or pass the membership checks. Contacts are
  told the keys changed.

Starting over (new keys, empty lists) is only for when none of these is
possible.

Account and room keys are wiped from memory when no longer used.

## Channels

A channel's room key comes from its name and the server's domain, so
anyone who knows the name can join. The server can work out a channel's
room id too: it refuses to let a channel's room be made deletable, and an
admin can start a broken or taken-over channel over
(`heimdall-server channel reset NAME`). Members make a new group the next
time they connect.

## Channel moderation

A channel made in the app gets an **admin key** (Ed25519). Its creator
keeps it in their saved lists; making someone an admin hands them the key
in a sealed invitation, and the server keeps only the public half.
Everything an admin does is signed with it:

- **Rules**: the longest turn, the admins (for showing), banned addresses,
  and which servers' accounts may join (anyone, only some, all but some).
  The rules are a signed document with the channel's room id and a
  version that only goes up, so they cannot be moved to another channel or
  rolled back.
- **Taking the floor** from whoever is talking, and **putting a
  connection out** of the room: signed together with the room connection's
  challenge, so they cannot be replayed on another connection.
- **Removing an admin** makes a new admin key, signed over by the old one;
  the other admins get the new one. Members keep the chain of handovers, so
  a server cannot slip in a key of its own: the first admin key a member
  sees is trusted, and later ones only if they follow from it.

The server enforces the longest turn, taking the floor and putting
connections out by checking signatures. Channels open only on a room
connection signed in as an account (see `privacy.md`), so the server also
enforces bans and server rules: it refuses to open the channel for an
account the rules rule out, and puts it out as soon as new rules do. It
reads the rules signed by the current admin key or one it was handed on
from. The members enforce them too: each takes anyone they rule out out of
the encrypted group and holds audio while such a member is in it, so a
server that ignored the rules still could not let a banned person listen.

All of this is built to work across servers: rules name people by
`name@domain`, and any server or member checks them by signature, not by
trusting the server that holds them.

**Solo** is on the device only: while it is on, turns in other
conversations are not played or announced.

## Echo

The Echo test contact uses a random key made at login that never leaves the
device: the server plays the sealed frames back, and only the app opens
them.

## Limits

- The first time you add someone, you trust the identity key the server
  gives for them. A hostile server could give a false one then; comparing
  safety words shows it. After that, a change of key is announced.
- Members of a conversation share its audio keys, so one member could make
  audio that looks like another's. Who is talking comes from a sealed note
  with the request to talk.
- For contacts' rooms, the server sees which anonymous connections are in
  which room, and when and for how long someone talks there; not whose they
  are. For public channels it sees which accounts are connected and who
  talks when (see `privacy.md`).
- A member who leaves a channel deletes its keys but stays listed in the
  group until another member takes it out, which they only do once its
  account no longer checks out.
- A device that is taken out of a group stops getting the audio from the
  server at once, but can still decrypt until a remaining device commits its
  removal, which happens as soon as one is online.
- A device that joins while someone is mid-turn may miss the start of that
  turn.
- Each device keeps a few passes and opens its room connection with the
  oldest, so the pass shown was not just handed out. The room connection
  still opens soon after the account connection does, so a server that
  watches timing closely could guess they belong together.
- A public channel is open to anyone who knows its name, the server's
  operator included: its room key comes from the name. Bans keep people
  out, but not the server itself.

## Possible next steps

- Announcing a contact's new devices, not only new keys.
- Periodic key updates from each device, for post-compromise security
  without membership changes.
- MIMI, for conversations across servers: it builds on these same MLS
  groups, with the server of the conversation's domain ordering commits.
