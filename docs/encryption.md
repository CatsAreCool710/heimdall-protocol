# How Heimdall encrypts talk

All audio and text is end-to-end encrypted. It is sealed on the sender's
device and opened only on the other members' devices. The server passes
it on without being able to open it, and keeps the groups of devices in
order without holding any key.

The app side is in `crates/heimdall-e2ee`. The server side is in
`crates/heimdall-server/src/rooms.rs` in the heimdall-server repository.
The messages are in `crates/heimdall-proto` (protocol version 1, QUIC
ALPN `heimdall/1`). The [privacy design](privacy.md) covers the rest:
accounts, devices, rooms and what the server can see.

Heimdall is not released yet, and nothing here is kept compatible with
earlier builds. Key stores, history files and saved lists made by an
older build are not read. A key store of an older layout is refused with
a message saying so: delete it and link the device again.

In this page, a voice message is what someone says between pressing and
letting go of the push-to-talk key, live or stored. The code calls it a
turn (`turn`), and its id a turn id.

## Pieces

- **MLS** (Messaging Layer Security, RFC 9420), through the OpenMLS
  library, keeps a shared secret among a changing group of devices. Every
  change is a *commit* that moves the group to a new *epoch* with fresh
  keys: a device joins, a device is taken out, or a device renews its own
  keys. Devices that left cannot follow, and new ones cannot read what
  came before.
- **Text** is sent as MLS application messages (`PrivateMessage`,
  RFC 9420 section 6.3). Each has a key of its own, used once. Each is
  signed by the sending device and padded, and its sender is encrypted
  too.
- **SFrame** (RFC 9605) seals each audio packet with AES-128-GCM, as
  RFC 9605 section 5.2 describes for MLS. A base key is exported from the
  group's current epoch, and each packet's key is derived from it and the
  packet's key id (section 4.4.2). The key id names the epoch, the
  sender's place in the group and a context the sender picks, so every
  sender has keys of its own. Audio and notes have keys and counters of
  their own, and each audio packet is bound to its voice message (see
  [Voice messages](#voice-messages)), so neither passes for the other.
- **AES-SIV** (RFC 5297) wraps every SFrame packet once more. The SFrame
  header names the sender's place in the group, and the wrap keeps the
  server from reading it, live or from what it stores.
- The MLS cipher suite is `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- Every voice quality is a constant bitrate (Opus, or Codec2 at the
  lowest quality), so every sealed packet of a voice message is the same
  size. With a variable bitrate, sizes can give away what is said, even
  encrypted.
- **Signatures** outside MLS are Ed25519: device certificates, device
  lists, channel staff lists and rules, staff actions, invitations and
  room proofs. Each is made over a structure built like MLS's
  `SignWithLabel` (RFC 9420 section 5.1.2), encoded with `tls_codec`: a
  label (`"Heimdall 1.0 "` and what is being signed), then the fields,
  each with its length in front (`keys::signed`). So a signature for one
  purpose never passes for another, and no two lists of fields give the
  same signed bytes.
- **Names** are compared, and room ids made from them, in one normalized
  form: PRECIS (RFC 8264, with the profiles of RFC 8265 and 8266, through
  `precis-profiles`). Account names use `UsernameCaseMapped`, and channel
  names `Nickname` (case folded, spaces trimmed and collapsed). Names the
  profile refuses are not accepted, so two names that look the same are
  the same account or channel.

## Groups

There is one group per conversation, in the conversation's room (see
[Rooms](privacy.md#rooms)): a channel, or two contacts who added each
other. The room key, which only members have, also seals every commit
and GroupInfo the server keeps or passes on (XChaCha20-Poly1305, under a
wrapping key derived with `"heimdall room wrap v1"`).

- For a contact room, whose key is random, the server cannot read the
  group's member list. It does know which accounts have the room open
  (see [Privacy design](privacy.md)).
- A public channel's room key comes from its name, so the server can work
  it out, open the sealed commits and GroupInfo, and read the member list
  from them: which devices of which accounts are in it.

Audio and text stay sealed either way. Their keys come from the group's
secrets, which no commit or GroupInfo gives away.

Each group has an id of its own: the room id and 16 random bytes. A room
that is started over gets a new group with a new id. That is how a device
tells the new group from the old one.

Every app install is a member in its own right, so someone on a computer
and a phone is two members. A member's credential names its address and
device, and carries the device's certificate, signed by the account's
identity key.

## What the server does

For each room the server keeps the epoch, the commits that got it there,
and the latest *GroupInfo*: the group's public half, which lets a device
join without anyone else online. All of it is sealed with the room key.
Commits are kept for 30 days, and at most the newest 64 per room.

- It lets a connection work on a group only if the connection proved it
  holds the room key when it opened the room.
- It accepts the first commit made in each epoch and turns the others
  away, so every device sees the same history. The sender is told first,
  then every other connection in the room.

It does not know who belongs in a group. The members decide that, from
the directory of identity keys, device certificates and signed device
lists. The server cannot read audio or text, and the MLS messages it
keeps give it nothing that opens them either.

## What a device does

When a device learns of a conversation (at login, or when the lists
change), it fetches the group:

- No group yet: it creates one with only itself in it. The server keeps
  it unless someone else's arrived first.
- It is already in the group, a few epochs behind: it applies the
  commits it missed.
- Otherwise (a new device, or too far behind): it joins with an
  *external commit* from the GroupInfo.

A group the device made or joined counts only once the server says it
took it. Until then, the group the room had before is kept. If the
server turns the new one away, or the app stops before the answer comes,
the device carries on with the old one; the next start drops the
unanswered group. Only when the server takes a new group is the old one
left behind for good.

Before joining, the device checks the GroupInfo. It must be sealed with
the room key for the epoch the server names, for an epoch and group the
device has not been past, and with at least one member whose certificate
checks out. A GroupInfo that fails changes nothing.

### Who belongs

Once current, a device checks every member and takes out any that do not
belong, including an old place of its own from before it last joined. A
member belongs if:

- its certificate was signed by the identity key its account publishes;
- its device is on the account's newest **signed device list** (see
  [Devices and recovery](#devices-and-recovery));
- in a channel, the signed rules do not ban its account or its server;
- in a room for two contacts, it is one of the two.

Every member can get all of that data and check it alone, so honest
members come to the same answer. Whichever device notices first makes
the commit. The others' identical commits are turned away, and they
catch up.

What only one account knows does not take anyone out. Say a contact's
identity key is not the one you trust for them: it changed, and you have
not accepted the new one. Their devices stay in the group, but your
device sends nothing to the room and plays nothing of theirs until you
accept the new key (see
[Contacts and verification](privacy.md#contacts-and-verification)).

Before applying any commit, a device checks it:

- the credential of the member who made it must carry a device
  certificate signed by the identity key it shows;
- a member's commit may only take members out, or do nothing but renew
  its maker's own keys;
- a joining device's commit may only add that device itself.

Nobody adds anyone else. A commit that fails is not applied. The device
joins the group afresh and then takes out whoever does not belong. So a
member cannot quietly put in a device under someone else's name, and
the server cannot put in one of its own: it has no identity key the
members would accept.

### Who may take whom out

MLS lets any member propose and commit a removal. Heimdall limits what
that achieves, without letting groups split:

- Every device applies every commit the server ordered that passes the
  check above. It never refuses a removal on its own judgment. If it
  did, members who judged differently (one has seen a new device list,
  another has not yet) would be left in different groups that can never
  be brought together again, since each epoch's keys come from the one
  before.
- After applying a removal made by another account's device, each member
  looks into it with the same shared data as above, fetched fresh from
  the directory. The removal was called for if the one taken out no
  longer belongs, or if the device that made it belongs to one of the
  channel's staff (a kick or a ban, by someone whose identity key is on
  the channel's signed staff list). A device taking out another device
  of its own account is always fine.
- A removal that was not called for is reported to the user, naming who
  made it, once for each person who made one in each conversation. The
  device that was taken out joins again by itself (an external commit,
  as any join), up to 30 times in each run of the app. A channel's staff
  can ban someone who keeps doing it. In a room for two contacts, the
  other person is the only one who could.

So an ordinary member cannot keep anyone out. All they can do is make
them join again, and everyone is told who did it.

### Renewing keys

Every device renews its own keys in each group now and then: a commit
that changes nothing but the device's own place in the group (an MLS
update path with no proposals). It does so a week after it last made a
commit in the group or joined it, plus up to a day chosen at random by
each device, so a room's devices do not all do it at once. It also does
so after sending 100 messages or voice messages there. It never renews
while it is talking. The device checks every ten minutes, so if another
commit came first, it tries again at the next check. Someone who copied
a device's keys once can read on only until that device's next commit.
The server orders these commits like any other.

Audio and text go out, and incoming audio and text are taken, only when
the conversation's group is ready on this device and every member checks
out against what the account directory lists. The same holds for
everything else sealed for the group: the note that says you are there
and your status, a channel's welcome message, and the note that carries
a channel's new key when it moves. A member with keys or a device the
directory did not list makes the device look the account up again
before deciding. Until then the room stays quiet, and the app says
encryption is still being set up.

## Voice messages

When someone starts talking, their app picks a turn id of 16 random
bytes (`TURN_LEN`) and puts it in the signed talk note that asks for the
floor. Every audio packet of that voice message is sealed with
`"heimdall audio "` and the turn id as SFrame associated data (RFC 9605
section 4.4). The associated data is not sent. A listener takes the turn
id from the note, and a packet sealed in any other voice message fails
to open. Notes are sealed with `"heimdall note"` instead.

So audio recorded in one voice message cannot be played as part of
another, even to a device that never heard it. The voice message it
belongs to was signed by the talker less than five minutes before. A
listener also remembers the turn ids it has seen, for ten minutes, and
ignores a note that comes again.

The sender then wraps each sealed SFrame packet (audio and notes) with
AES-SIV, under a 32-byte key exported from the epoch with
`"heimdall frame wrap v1"`. What goes to the server, and what it stores
of a voice message, is one byte, the lowest byte of the epoch number,
followed by the wrapped packet. The wrapped packet is 16 bytes longer
than the SFrame packet. Sealing adds about 41 to 44 bytes to each audio
packet in all (`AUDIO_SEAL_BYTES`).

The byte tells a receiver which epoch's wrap key to try. The SFrame
header inside, with the sender's place in the group and the packet
counter, is readable only to members. AES-SIV needs no nonce and gives
the same output only for the same input, and no two SFrame packets are
the same, since each has its own key id and counter.

Echo's packets are bound the same way, to a turn id that never leaves
the device, so the server can only play back what was just recorded.

### Replays

Replays are refused:

- **Audio and notes.** For each SFrame key, a device keeps which of the
  last 128 counters it has opened (`REPLAY_WINDOW`), as SRTP does. So
  packets that come out of order, as datagrams do, still play, once
  each. Anything further back is dropped. The highest counter is also
  kept in the key store, so it survives a restart. After a restart, or
  once a key is dropped from memory, only counters above it open. A
  replayed or late packet is told apart from one that does not open, so
  the app drops it quietly.
- **Old epochs.** Packets from the two epochs before the current one can
  still be opened, for audio that was on its way when the group changed.
  The device still knows who was where in those epochs, so it can tell
  whose they are. A device that never heard a packet has no counter for
  its key. For it, binding audio to its voice message is what keeps old
  audio out (see [Limits](#limits)).
- **Order.** The counter is sealed with each packet, and a sender counts
  its audio packets one by one. Listeners put audio in order and notice
  lost packets by that counter, not by the server's frame number, which
  the server could change.
- **Text.** MLS gives every message a key of its own and deletes it once
  used, so a message opens once on each device. A copy that comes again
  does not open.
- **Talk notes** are signed by the sending device and carry the time. A
  note more than five minutes off, or not signed by a member, is
  ignored.
- **GroupInfo.** The GroupInfo the server keeps is sealed together with
  its room and epoch, so the server cannot pass an old one off under a
  newer epoch. It could still offer an old one with its older epoch. So
  each device remembers the highest epoch it has seen of each group,
  raised with every change it applies, and which groups a room left
  behind when it was started over, and refuses to join those.
- **Invitations** carry a signed time. One older than the room already
  shared with that contact, or older than 30 days (as long as the inbox
  keeps notes), is ignored.
- **Saved lists** carry a counter, and each device keeps its last copy.
  If the server hands back an older copy, or none, the device uses its
  own and saves it again.

### Never the same counter twice

An SFrame key must never seal two packets with the same counter. A key
id is 64 bits: the low 8 bits are the epoch, the next 16 the sender's
place in the group, and the other 40 a context (RFC 9605 section 9.1):

- 16 bits count how many times this device's key store has been opened.
  The count is kept in the key store and raised before any packet is
  sealed.
- 23 bits are fresh random bits from the operating system at each start.
- The last bit tells audio from notes.

So a restart never reuses a counter under the same key: the run count
differs. If the key store was put back from a backup, or lost its last
writes in a power cut, the count could repeat. The random bits cover
that: two starts pick the same with odds of 2^-23. Keys also change with
every epoch.

## The key store

Keys are kept per account in a SQLite database in the app's data folder,
through `openmls_sqlx_storage`: the account secret, the device key and
the group secrets.

- Only one app opens a database at a time (SQLite's exclusive locking).
  A second is told the account is open in another Heimdall app.
- Deleted secrets (the account secret, groups that are left, and old
  epochs' secrets) are overwritten with zeros in the database
  (`secure_delete`). The write-ahead log, which still holds earlier
  copies, is written back and emptied right after. So what lingers in
  the files does not undo forward secrecy. Copies the file system or the
  disk keeps elsewhere are out of reach.
- Logging out for good deletes the database, the history next to it and
  their key.

The database, and the device's history file next to it, are encrypted
as whole files with **SQLCipher**, under one random 256-bit key made the
first time. SQLCipher is always built in, on every system.

- Normally the key is kept in the operating system's credential store,
  through the `keyring` library. The files alone, from a backup, a synced
  folder or a disk taken out of the computer, cannot be read. Anyone who
  can run programs as you while you are logged in can ask the credential
  store for the key, as with any app's saved logins.
- Some setups have no credential store: a computer without a desktop,
  such as a server or a small board computer reached over the network; a
  portable copy; and a key store kept somewhere other than the app's data
  folder. There the key is in a file beside the key store
  (`NAME.db.key`) that only your user can read (mode 0600, in a folder of
  mode 0700, on Unix). That keeps other users of the computer out, and a
  copy of the database without the key file is unreadable. It does not
  protect against someone who can read all of your files, or a backup
  that holds both: they have the key too. Full disk encryption is what
  protects those.

A key store or history made without encryption, by an older build, does
not open: delete them and link the device again.

## Messages, nudges and stored history

A text message is an MLS application message. Inside is a small JSON
note (`"kind":"text"`) with `body`, the text (at most 2,000 characters,
`MAX_TEXT_CHARS`); `id`, a random UUID version 7, so a copy that comes
twice is kept once; `at`, the sender's time; and, for a reply,
`reply_to`. MLS signs it with the sending device's key and pads it to a
multiple of 256 bytes, so the server learns only a rough length. It is
encrypted under a key used for that one message. The sender is encrypted
as well (MLS sender data). What the server can read of a message is the
MLS framing: the group's id, the epoch, and that it is an application
message.

- Deleting a message for everyone is such a message too.
- A reply's note also holds the id of the message or voice message it
  answers. Ids are at most 64 bytes of printable ASCII (`MAX_ITEM_ID`,
  `is_item_id`). The link is inside the seal and the padding, so the
  server cannot tell a reply from another message, or what answers
  what. A reply is signed with the rest of the message, as all text is,
  and adds no proof of who wrote the original: anyone in the
  conversation can name any id.
- A nudge is a note sealed like presence (SFrame, then wrapped), and is
  never stored.

The server may store messages and the voice messages it relays, still
sealed, for members who were away (see
[Stored history](privacy.md#stored-history) for how long). To open them
later:

- **Text.** A device can open messages of the current epoch and of the
  last 64 epochs it was in (`TEXT_EPOCHS`). Each opens once. What a
  device has opened it keeps in its own history, and never asks MLS for
  again. A device cannot open its own messages (MLS never does): it
  keeps what it sent, and when the server hands a message back with its
  number, the device knows its own by the SHA-256 of the sealed bytes.
  Messages from before a device joined, or from more than 64 epochs
  back, do not open.
- **Voice.** Each device keeps every epoch's audio keys (the SFrame base
  key and the wrap key), with who was in the group then, in its key
  store after the group has moved on. It keeps them as long as the
  server keeps voice: what the server said at login, and never more than
  7 days, whatever it says. A server that says nothing gets none kept.
  The windows are saved, so keys that ran out while the app was closed
  go when it opens. Leaving a conversation ends its last epoch too. Past
  that the keys are deleted, and overwritten as other old secrets are,
  so forward secrecy returns once the history is gone.
- **Welcome messages and move notes** are sealed (XChaCha20-Poly1305)
  with a notes key exported from the epoch (`"heimdall notes v1"`),
  bound to the room, the epoch and what they are. They are not MLS
  messages, because they must open more than once, and on devices that
  join later in the epoch. They name no sender: a welcome message is
  pinned by its hash in the signed rules, and a move by a staff
  member's signature. The notes key of past epochs is kept as long as
  text may be: at most 90 days.

A stored message or voice message must be signed before its epoch ended
(as this device saw it, give or take five minutes), and recently enough
that the server could still keep it. So someone who kept an epoch's keys
after being removed cannot pass new messages off as sent back then. The
server cannot send an old one again as news either: a copy that comes
again does not open (text) or is shown once (voice), and an item deleted
here is remembered by its id, so it is not kept again.

Stored audio is opened without the replay check, since playing a voice
message twice is the point. Its audio still opens only with the turn id
from its signed note, and only packets sealed by the member that note
names are played. The server notes the epoch when a voice message
starts. The byte in front of each packet, and the key id inside, say
which epoch it was actually sealed in, if the talker was an epoch
behind.

### Deleting stored items

The server does not store who sent a stored message or voice message,
and nothing in what it stores says so either. A message's sender is
encrypted by MLS, and a voice message's note and packets are wrapped.
The sending device gives the server the SHA-256 of a deletion token
instead (`owner`): an HMAC of the room and the item's id, under a key
only that device holds.

- Handing over the token deletes the server's copy (`remove` with
  `token`).
- A channel's staff can delete any stored item, with a signature from
  their identity key (`remove` with `admin`).
- Devices delete their own copies only on a message in the conversation
  saying so: from the item's sender, or from a device of one of the
  channel's staff. MLS says which member sent it, and the staff list
  says whether that account is staff. The server saying an item is gone
  (`removed`) deletes nothing a device kept.

### History on the device

Each device also keeps its own history of what it heard, sent or caught
up on, in an SQLite file next to its key store. Who sent each item and
what it says are sealed (XChaCha20-Poly1305) with a key of the device's
own, kept in the key store, never with a room's keys. The file as a
whole is encrypted with SQLCipher like the key store, which also covers
when, how long and whether it was heard. A room's keys can then go on
time while the device's history stays readable, on that device only.
Logging out for good deletes it with the keys.

## Devices and recovery

An account's devices are those on its **signed device list**: every
device's id and signing key, with a version that goes up by one with
each change, signed by the account's identity key. A list holds at most
64 devices (`MAX_DEVICES`). The server keeps the list and hands it out
with the account's directory entry, as it came. It checks only that the
identity key signed it, for that account, and that it is newer than the
one it has.

- A device adds itself to the list when it is linked, as it holds the
  account secret then, and only itself. A device that is logged out for
  good comes off. It takes itself off as it goes, or the account's next
  device online does, when it sees that the server no longer has the
  device's certificate.
- Everyone else counts a device as the account's only if it is on the
  newest list they have seen for that account. Their apps remember the
  highest version seen and refuse an older list. For contacts, and for
  the account's own list, they remember it in the saved lists, so on
  every device and after a restart. For other members of a channel,
  they remember it for as long as the app runs.
- A device that is not on the list, or an account with no list, has no
  place in any group: members take it out.
- So the server cannot keep a removed device in a conversation, or bring
  one back, by handing out its old certificate. The certificate alone
  counts for nothing. At worst the server can hold back a new list,
  which keeps out a newly linked device, not let anyone in.

A device that has the account secret can:

- **link a new device.** The new device shows an 8-digit code, which is
  typed on the old one. The two run SPAKE2 over the server with that
  code, and the old device sends the account secret sealed with the key
  they agree on;
- **make a recovery key**: twelve words (BIP39, 128 random bits). The
  account secret, sealed with a key derived from them, is kept by the
  server, which cannot open it. On a new device, the words get the
  account back with its lists, without another device. A new account
  gets one at once. Making a new one replaces the old;
- **change the account's keys**, for a lost or stolen device: a new
  account secret, the lists sealed again with it, every other device and
  browser logged out, and a new recovery key. The lost device keeps only
  old keys, which no longer open the lists or pass the membership
  checks. Contacts are told the keys changed.

Starting over, with new keys and empty lists, is only for when none of
these is possible.

Account and room keys, the keys derived from them, the linking key and
the audio base keys are wiped from memory when no longer used.

## Safety words

Two contacts can check that nobody sits between them by comparing safety
words. Each account has a fingerprint: SHA-512 over its identity key and
its address (as a labeled, length-prefixed structure), then 5,200 more
rounds of SHA-512 over the result and the key. The first 128 bits are
written as twelve words, the way BIP39 writes a recovery key: 2,048
English words, 11 bits each, the last word carrying four check bits.

The two accounts' rows of twelve words are shown one after the other,
ordered by address, so both people see the same two rows in the same
order and can read them to each other. A false match would take a second
key with the same 128 bits for one of the two rows: about 2^128 tries of
5,200 hashes each. Safety words are not a recovery key and open nothing.

## Channels

A channel's room key comes from its name, normalized (see
[Pieces](#pieces)), and the server's domain, so anyone who knows the
name can join. The server can work out a channel's room id too. It
refuses to let a channel's room be made deletable. The server's operator
can start a broken or taken-over channel over, on the server's command
line (`heimdall-server channel reset NAME`). Members make a new group the next time they connect.

An **invite-only channel** has a random room key instead, so only those
given it can join. Its creator's device makes the key, and tells the
server only the room id and the channel's first staff list. The server
keeps it as a channel (its staff lists, rules and bans) without its name,
and lists it nowhere.

Members invite others with a sealed inbox invitation carrying the key
and the channel's name, signed, or share a link:
`heimdall://channel/DOMAIN/NAME#KEY`, with the key in the fragment, which
browsers and servers do not send on. Anyone holding the key can invite,
as they could pass it on anyway. An invitation never adds a channel by
itself. It waits for the user to join or decline it, unless they chose to
join at once those from contacts they verified. The rules say whether the
channel is invite-only (`Policy.private`), and the server refuses rules
that change that.

### Moving a channel to a new key

A key handed around cannot be taken back, so a channel moves instead.
That shuts out someone banned from an invite-only channel, who still
holds its key, perhaps as a link, and could come back on another
account. Moving also makes a channel invite-only or public. Only a
channel's owners can move it.

1. An owner's device looks up whoever is in the group and waits until
   everyone in it checks out, as for audio and text: nobody the rules
   shut out, nobody whose keys or devices the directory does not list,
   and no contact whose changed keys wait to be accepted.
2. It makes a new room key (for going public, the one the name gives)
   and a `MoveNote` with the new key. It seals the note with the old
   room's notes key of the current epoch, so only the members of the
   group at that moment can read it.
3. It asks the server to move the channel (`move_channel`), with rules
   signed for the new room and the owner's signature over the old room,
   the new room and the rules' version.

The server moves the channel's staff lists, rules and bans to the new
room. It keeps the old room for 90 days (`MOVED_ROOM_DAYS`) only to hand
out the note and the commits leading to it, and refuses anything else
there. Members check the move's signature against the identity keys of
the staff they trust for the channel, kept in their saved lists. They
follow it, and carry their own history over. Anyone else who opens the
old room gets a note they cannot open: with an old invitation, an old
link, or the banned person's key on a new account. Stored history on the
server stays behind and goes.

### Welcome messages

A channel's welcome message is sealed for its members, not put in its
rules. An admin or owner writes it as a `WelcomeNote`: the text, at most
2,000 characters, and a random nonce, so a short message cannot be
guessed from its hash. The SHA-256 of that note goes in the signed rules
(`Policy.welcome`). The note is sealed with the room's notes key of the
current epoch, under its own binding, so it cannot pass for anything
else.

The server keeps up to 3 sealed copies per room, one per account, for
the newest epoch, at most 12 KiB each. It sends them after `opened` and
whenever one changes. When the group moves to a new epoch (someone joins
or leaves), a member whose copy is older seals it again for the new
epoch, once everyone in the group checks out. The server takes a copy
for a newer epoch from any member, and a different message in the same
epoch only with the signature of an admin or owner. A newcomer reads it
once a member who has it has been online since they joined. Members take
only a copy whose hash the signed rules pin, so the server cannot hand
back an older or different one. They keep it on the device, sealed like
stored history.

The server cannot read a welcome message. In a public channel, it can
join and read it like anyone else. In an invite-only channel, it cannot.

## Channel staff

A channel's staff are accounts. Each signs what they do as staff with
their own account's **identity key**. There is no key that staff share.

Each staff member has a level (`moderation::Level`), and nobody acts on
someone above them:

| Level | What they may do |
|-------|------------------|
| Moderator | Put a connection out of the room, delete a stored message or voice message, take the floor from whoever is talking, and nudge the channel. |
| Admin | That, and bans, the channel's settings (talk time limit, history, voice quality and welcome message), and choosing its moderators. |
| Owner | Everything: choosing its admins and owners, moving it to a new key (to make it invite-only or public), and Delete channel. |

### Staff lists

A channel's **staff lists** (`Roster`) say who its staff are: each one's
address, identity key and level.

- The channel's creator signs the first staff list, naming themselves as
  an owner, when the channel is made.
- Every later list is signed by a staff member of the one before. It
  carries its number in the chain, and the hash of the list before it.
  The first carries a value made from the id of the room the channel was
  made in.
- An owner may sign any next list. An admin may sign one that adds,
  takes off or changes only moderators. A moderator signs none.
- Every list names at least one owner, has at most 64 staff
  (`MAX_ADMINS`), and names each key and address once.

So the lists form one chain from the creator on. A list cannot be moved
to another place or another channel, and nobody who is not staff can add
to it. Making someone staff, or taking them off, is one more list. A
staff member who was taken off holds nothing that still works, and
nothing has to be handed to those who stay. The server keeps the newest
128 lists (`MAX_ROSTERS`).

### Rules

The **rules** (`Policy`) are a signed document. They hold:

- the channel's room id, so they cannot be moved to another channel;
- a version that only goes up, so they cannot be rolled back;
- the number of the staff list they were signed under;
- the talk time limit, in seconds (0 for the server's);
- banned addresses;
- how much history is kept, below the server's limits;
- the welcome message's hash;
- the least and most voice quality members send at, kept to by their
  apps, as the server cannot see the audio;
- whether the channel is invite-only.

Only rules signed by an admin or owner of the newest staff list, under
that list, count. Rules never ban anyone above their signer. A staff
member who was taken off cannot sign new rules. A new staff list always
comes with the rules signed again under it.

### Staff actions

Taking the floor (`talk`), putting a connection out (`kick SUB`),
nudging the channel (`nudge`), setting the welcome message (`welcome`),
deleting a stored item (`remove SEQ`), moving the channel (`move
NEW_ROOM`) and Delete channel (`close`) are signed together with the
connection's challenge, the room and the action
(`keys::channel_admin_message`). So they cannot be replayed on another
connection. Every signature names its signer's key, or is checked
against each staff member's key in turn, so what a staff member did can
be traced to them.

### Pinning the staff list

Members pin the staff list (`RosterPin`), so a server cannot slip in
staff of its own. The first chain a member sees for a channel is
trusted, as a contact's key is the first time. After that, only lists
that follow from the pinned one in an unbroken chain count. The pin and
the staff's keys are kept in the account's saved lists, so all its
devices follow the same chain and know the staff before the server says
anything. A chain that does not follow is ignored, with its rules, and
the user is told. The creator pins the first list at the moment of
making the channel.

### Who enforces what

The server enforces the talk time limit, taking the floor and putting
connections out, by checking signatures against the keys of the newest
staff list it kept. It checked each list as it came in. It knows whose
each connection is (see [One connection](privacy.md#one-connection)), so
it also enforces bans and server rules: it refuses to open the channel
for an account the rules rule out, and puts it out as soon as new rules
do.

The members enforce the rules too. Each takes anyone the rules rule out
out of the encrypted group, and holds audio and text while such a member
is in it. So a server that ignored the rules still could not let a
banned person listen.

All of this is built to work across servers. Staff lists and rules name
people by `name@domain` and identity key, and any server or member checks
them by signature, not by trusting the server that holds them.

**Solo** is on the device only. While it is on, others talking in other
conversations is not played or announced.

## Profiles

An account's display name and status message are its **profile**
(`heimdall_e2ee::profile`). The account keeps a random 32-byte **profile
key** and a version number in its vault.

To publish, a device signs the address, the version and the profile
(JSON) with the account's identity key (`"Heimdall 1.0 profile"`). It
pads the signed profile with spaces to a multiple of 512 bytes, so its
size says little. It seals it with XChaCha20-Poly1305 under a key derived
from the profile key (HKDF-SHA256, `"heimdall profile v1"`), bound to the
address as associated data (`"Heimdall 1.0 profile seal"`). The server
stores the sealed bytes, at most 2 KiB (`MAX_PROFILE`), and hands them
out with the account's directory entry. The server forgets them when the
account's keys change.

A display name is at most 64 characters and a status message at most
100 (`MAX_DISPLAY_NAME`, `MAX_STATUS_MESSAGE`).

The profile key and its version reach:

- **contacts**, in the contact invitation, whose identity-key signature
  covers them, so nobody can swap in a key of their own;
- **members of each conversation**, in the presence notes sealed for its
  group (`profile` beside the availability).

A device opens a profile only with a key it was given for that address.
It checks the identity-key signature and the address, and keeps the
newest version it opened. A version lower than one seen is refused, and
one higher than the profile it has makes it fetch the profile again. A
new display name or status message is a new version under the same key.

When a contact is removed, the account moves to a new key. It seals the
profile again and passes the key on, in a new invitation to each
remaining contact and in its rooms' presence notes. So the removed
contact cannot open what it says from then on.

An invisible account posts no presence notes. The members of its
channels who are not its contacts get the key only once it shows itself
again. Until then they see its address.

## Who can hear

Each device counts a conversation's listeners from its own copy of the
MLS group (`heimdall_e2ee::audience`): the distinct accounts, other than
its own, that have a device in the group whose credential passes the
checks of [Who belongs](#who-belongs). That is everyone who gets the
keys to what is said, online or not and invisible or not. The server's
word plays no part. The online count is a hint from the presence notes.

- Comparing the accounts in the group before and after each commit tells
  who joined and who left.
- A device remembers who was in each invite-only conversation when its
  account last spoke there. It warns before you next talk if an account
  you have not verified joined since.
- In a contact's conversation, any account besides the two of you is
  named in a warning. Such a device also fails
  [Who belongs](#who-belongs), so it is taken out.

## Echo

The Echo test contact uses a random key, made at login, that never
leaves the device. The server plays the sealed packets back, and only
the app opens them.

## Limits

- The first time you add someone, you trust the identity key the server
  gives for them. A hostile server could give a false one then.
  Comparing safety words shows it. After that, a change of key is
  announced.
- Members of a conversation share its audio keys, so one member could
  make audio that looks like another's. Who is talking comes from a
  signed note with the request to talk. Text is signed message by message
  by the sending device, so it cannot be passed off as someone else's.
- Text messages and notes (talking, presence, status and nudges) are not
  deniable, as in other MLS apps. Anyone they were sent to can show a
  third party, with the signatures, that your account's device sent
  them. Voice is deniable: any member holds the keys that made it.
  Heimdall adds nothing that proves authorship, and reports carry no
  signatures (see [the reporting proposal](proposals/reporting.md)).
  This is revisited if a deniability extension for MLS is standardized.
- The server sees which accounts are in which room while connected, and
  when and for how long someone talks there (see
  [Privacy design](privacy.md)).
- A member who leaves a channel deletes its keys but stays listed in the
  group until another member takes it out. They do that only once its
  account no longer checks out.
- A device that is taken out of a group stops getting the audio from the
  server at once. It can still decrypt until a remaining device commits
  its removal, which happens as soon as one is online.
- A device that joins while someone is talking may miss the start of
  that voice message.
- Someone who copies a device's keys from its key store can open
  everything in the current epoch, and everything after until that
  device next makes a commit: at most about a week and a day, or 100
  messages or voice messages sent, while the device is running. A device
  that is switched off renews nothing until it is on again.
- Text of the last 64 epochs can still be opened by a device that has
  not yet opened it. The message keys for those epochs stay in its key
  store until 64 newer epochs have passed, however long that takes.
  Someone who copies the key store can open stored messages of those
  epochs that the device never opened. Messages it did open have no key
  left.
- Every linked device holds the account secret. So a device that was
  taken off the device list could still sign a list with itself on it,
  if whoever holds it also controls the server or can log in as the
  account. The device list stops the server alone from keeping a removed
  device. For a device that may be in the wrong hands, change the
  account's keys.
- For a channel member who is not a contact, the newest device list
  version seen is remembered only while the app runs. After a restart,
  the server could hand out an older list of theirs once, with a device
  they had removed, until a newer one is seen.
- A member who was away while a channel's staff changed, and comes back
  after the channel also moved to a new key, cannot check the move. The
  old room no longer has the staff lists that lead from the staff they
  knew to the owner who signed it. The app says so and does not follow.
  They need a new invitation.
- A removal nobody called for cannot be refused (see
  [Who may take whom out](#who-may-take-whom-out)). It is reported, and
  the device joins again. Someone who keeps at it can keep a group busy
  rejoining until the channel's staff ban them.
- For five minutes after a voice message starts, the server could play
  the whole voice message, note and audio as they were, to a device of
  the room that did not hear it the first time (it was offline, or the
  device was just linked). It cannot change or reorder what was said,
  mix it into another voice message, or play it later than that.
- The server can always claim a room has no group, so that the next
  device makes a new one, as starting a channel over does. Devices then
  take out anyone who should not be there, as for any group.
- A member who sees a channel for the first time takes the chain of
  staff lists the server gives. A hostile server could give a new member
  a chain of its own then. Members who saw the real one refuse it.
- A public channel is open to anyone who knows its name, the server's
  operator included: its room key comes from the name. Bans keep people
  out, but not the server itself.
- Someone who had your profile key keeps it until it changes, which
  happens when you remove a contact. A member who leaves a channel can
  still open your profile until then, and so can anyone who left your
  conversations, though they get no new versions from presence notes.
- The count of who can hear includes a device that left a public channel
  until someone takes it out of the group (see above), as it is still in
  the group.
- Being invisible hides presence from the others in your rooms, not from
  the server, and not your membership: your devices stay in the groups.

## Possible next steps

- Announcing a contact's new devices, not only new keys.
- Dropping the text keys of past epochs by age as well as by count.
- MIMI, for conversations across servers. It builds on these same MLS
  groups, with the server of the conversation's domain ordering commits.
