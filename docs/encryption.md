# How Heimdall encrypts talk

All audio is end-to-end encrypted: sealed on the talker's device and opened
only on the listeners' devices. The server passes it on without being able
to open it, and keeps the groups of devices in order without holding any key.

The client side is in `crates/heimdall-e2ee`, the server side in
`crates/heimdall-server/src/rooms.rs` in the heimdall-server repository,
and the messages in
`crates/heimdall-proto` (protocol version 1, QUIC ALPN `heimdall/1`). `docs/privacy.md` covers the
rest: accounts, devices, rooms and what the server can see.

## Pieces

- **MLS** (Messaging Layer Security, RFC 9420), through OpenMLS, keeps a
  shared secret among a changing group of devices. Every change (a device
  joins, a device is taken out) is a *commit* that moves the group to a new
  *epoch* with fresh keys. Devices that left cannot follow, and new ones
  cannot read what came before.
- **SFrame** (RFC 9605) seals each 20 ms Opus frame with AES-128-GCM, as
  RFC 9605 section 5.2 describes for MLS: a base key is exported from the
  group's current epoch, and each frame's key is derived from it and the
  frame's key id (section 4.4.2). The key id names the epoch, the sender's
  place in the group and a context the sender picks, so every sender has
  keys of its own. Audio and notes have keys and frame counters of their
  own, and each frame is bound to its turn (see Turns), so neither passes
  for the other.
- Suite: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- Opus runs at a constant bitrate, so every sealed frame is the same size
  and the sizes do not give away what is said (with variable bitrate they
  can, even encrypted).

## Groups

There is one group per conversation, in the conversation's room (see
`privacy.md`): a channel, or two contacts who added each other. The room
key, which only members have, also seals every MLS message and GroupInfo the
server keeps or passes on. For a contact room, whose key is random, the
server therefore cannot read the group's member list (it does know which
accounts have the room open; see `privacy.md`). A public channel's room key
comes from its name, so the server can work it out, open the sealed commits
and GroupInfo, and read the member list from them: which devices of which
accounts are in it. Audio stays sealed either way, since its keys come from
the group's secrets, which no commit or GroupInfo gives away.

Each group has an id of its own: the room id and 16 random bytes. A room
that is started over gets a new group with a new id, which is how a device
tells the new group from the old one.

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

A group it made or joined counts only once the server says it took it.
Until then, the group the room had before is kept: if the server turns
the new one away, or the app stops before the answer comes (the next
start drops the unanswered group), the device carries on with the old
one. Only when the server takes a new group is the old one left behind
for good. Before joining, the device checks the GroupInfo (sealed with the
room key for the epoch the server names, an epoch and group it has not
been past, and at least one member whose certificate checks out), so a
GroupInfo that fails changes nothing.

Once current, it checks every member and takes out any that should not be
there, including an old place of its own from before it last joined. A
member stays if its certificate was signed by the identity key its account
publishes, the device is still listed for the account, the key matches the
one remembered for a contact, and, in a room for two contacts, it is one of
the two. Whichever device notices first does this; the others' identical
commits are turned away and they catch up.

Before applying any commit, a device checks it: the credential of the
member who made it must carry a device certificate signed by the identity
key it shows, a member's commit may only take members out, and a joining
device's commit may only add that device itself. Nobody adds anyone else.
A commit that fails is not applied; the device joins the group afresh and
then takes out whoever should not be there. So a member cannot quietly put
in a device under someone else's name, and the server cannot put in one of
its own: it does not have an identity key the members would accept.

Audio goes out, and incoming audio is played, only when the conversation's
group is ready on this device and every member checks out against what the
account directory lists. A member with keys or a device the directory did
not list makes the device look the account up again before deciding;
until then the room stays quiet. Otherwise the app says encryption is still
being set up.

## Turns

When someone starts talking, their app picks a turn id of 16 random bytes
and puts it in the signed talk note that asks for the floor. Every audio
frame of that turn is sealed with `"heimdall audio "` and the turn id as
SFrame associated data (RFC 9605 section 4.4). The associated data is not
sent: a listener takes the turn id from the note, and a frame sealed in
any other turn fails to open. Notes are sealed with `"heimdall note"`
instead. So audio recorded in one turn cannot be played as part of
another, even to a device that never heard it, and the turn it belongs to
was signed by the talker less than five minutes before. A listener also
remembers the turn ids it has seen for those five minutes and ignores a
note that comes again.

Echo frames are bound the same way to a turn id that never leaves the
device, so the server can only play back the turn just recorded.

Replays are refused:

- Audio and notes: for each SFrame key, a device keeps which of the last
  128 frame counters it has opened, as SRTP does, so frames that come out
  of order (datagrams do) still play, once each; anything further back is
  dropped. The highest counter is also kept in the key store, so it
  survives a restart; after one, or once a key is dropped from memory,
  only counters above it open. A replayed or too late frame is told apart
  from one that does not open, so the app drops it quietly. Frames from the
  two epochs before the current one can still be opened, for audio that
  was on its way when the group changed, and the device still knows who
  was where in those epochs, so it can tell whose they are. A device that
  never heard a frame has no counter for its key; for it, the turn binding
  is what keeps old audio out (see Turns and Limits).
- The counter is sealed with each frame, and a sender counts its audio
  frames one by one, so listeners put audio in order and notice lost
  frames by it, not by the server's frame number, which the server could
  change.
- Talk notes are signed by the sending device and carry the time; a note
  more than five minutes off, or not signed by a member, is ignored.
- The GroupInfo the server keeps is sealed together with its room and
  epoch, so the server cannot pass an old one off under a newer epoch. It
  could still offer an old one with its older epoch, so each device
  remembers the highest epoch it has seen of each group (raised with every
  change it applies), and which groups a room left behind when it was
  started over, and refuses to join those.
- Invitations carry a signed time. One older than the room already shared
  with that contact, or than the 30 days the inbox keeps notes, is ignored.
- The saved lists carry a counter, and each device keeps its last copy. If
  the server hands back an older copy, or none, the device uses its own and
  saves it again.

Keys are kept per account in a SQLite database in the app's data folder,
through `openmls_sqlx_storage`. The database itself is not encrypted: the
account secret, the device key and the group secrets lie in it as they
are, protected only by the operating system's file permissions (on Unix,
its folder is readable by the user alone). Anyone who can read the file,
from a backup or a stolen unlocked computer, holds the account. Each app
start fills its SFrame key ids' context with 39 fresh random bits from the
operating system (the 40th tells audio from notes), so frame counters
starting again never repeat a nonce under the same key, even if the
database was restored from a backup or lost its last writes in a power
cut: two starts pick the same with odds of 2^-39. Only one app opens a
database at a time (SQLite's exclusive locking); a second is told the
account is open in another Heimdall app. Deleted secrets (the account
secret, groups that are left, old epochs' secrets) are overwritten with
zeros in the database (`secure_delete`), and the write-ahead log, which
still holds earlier copies, is written back and emptied right after, so
forward secrecy is not undone by what lingers in the files. Copies the
file system or the disk keeps elsewhere are out of reach. Logging out for
good deletes the database.

## Messages, nudges and stored history

A text message is a note like the talk note: signed by the sending device,
stamped with the time and padded to a multiple of 256 bytes, so the server
learns only a rough length. It carries a random id (a UUID, version 7), so
a copy that comes twice is kept once. It is sealed with keys of its own:
each epoch's text key is an MLS exporter secret with the label
`"heimdall text v1"`, apart from the audio one, and its frames are bound
to `"heimdall text"`. The epoch number goes in front of the sealed frame,
so a device can find the key for a message sent epochs ago. A nudge is a
note sealed with the audio key, like presence, and never stored.

The server may store messages and the turns it relays, still sealed, for
members who were away (see the privacy page for how long). To open them
later, each device keeps every epoch's text and audio keys, with who was
in the group then, in its key store after the group has moved on: text
keys as long as the server keeps text, audio keys as long as it keeps
voice: what the server said at login, and never more than 90 days of text
or 7 days of voice, whatever it says (a server that says nothing gets
none kept). The windows are saved, so keys that ran out while the app was
closed go when it opens; leaving a conversation ends its last epoch too.
Past that they are deleted (and overwritten, as other old secrets are),
so forward secrecy returns once the history is gone.

Old keys open only stored items. A live message opens only with the
epochs live audio uses, and a stored message or turn must be signed
before its epoch ended (as this device saw it, give or take five
minutes) and recently enough that the server could still keep it. So
someone who kept an epoch's keys after being removed cannot pass new
messages off as sent back then, and the server cannot send an old one
again as news: a copy that comes again is shown once, and an item deleted
here is remembered (by its id) so it is not kept again. Stored frames are opened without the replay
check, since playing a turn twice is the point, but a stored turn's audio
still opens only with the turn id from its signed note, and only frames
sealed by the member that note names are played. The server notes the
epoch when a turn starts; the frames' key ids say which epoch they were
actually sealed in, if the talker was an epoch behind.

The server does not store who sent a stored message or turn. The sending
device gives it the SHA-256 of a deletion token instead: an HMAC of the
room and the message's or turn's id, under a key only that device holds.
Handing over the token deletes the server's copy; a channel's admins can
delete any with a signature from the channel's admin key. Devices delete
their own copies only on a signed note in the conversation: from the
item's sender, or carrying a channel admin's signature over the room and
the item's id, which members check with the admin key in the channel's
rules. The server saying an item is gone deletes nothing a device kept.

Each device also keeps its own history of what it heard, sent or caught
up on, in an SQLite file next to its key store. Who sent each item and
what it says are sealed (XChaCha20-Poly1305) with a key of the device's
own, kept in the key store, never with a room's keys; when, how long and
whether it was heard are not, so it can be listed and pruned. A room's
keys can then go on time while the device's history stays readable, on
that device only. Logging out for good deletes it with the keys.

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

Account and room keys, the keys derived from them, the linking key and the
audio base keys are wiped from memory when no longer used.

## Channels

A channel's room key comes from its name and the server's domain, so
anyone who knows the name can join. The server can work out a channel's
room id too: it refuses to let a channel's room be made deletable, and an
admin can start a broken or taken-over channel over
(`heimdall-server channel reset NAME`). Members make a new group the next
time they connect.

An **invite-only channel** has a random room key instead, so only those
given it can join. Its creator's device makes the key and an admin key,
and tells the server only the room id and the admin key: the server keeps
it as a channel (its rules, bans and admin key chain) without its name,
and lists it nowhere. Members invite others with a sealed inbox
invitation carrying the key and the channel's name, signed, or share a
link (`heimdall://channel/DOMAIN/NAME#KEY`, the key in the fragment).
Anyone holding the key can invite, as they could pass it on anyway. An
invitation never adds a channel by itself: it waits for the user to join
or decline it, unless they chose to join those from contacts they
verified at once. The rules say whether the channel is invite-only
(`Policy.private`), and the server refuses rules that change that.

### Moving a channel to a new key

A key handed around cannot be taken back, so a channel moves instead: to
shut out someone banned from an invite-only channel (who still holds its
key, perhaps as a link, and could come back on another account), or to
make a channel invite-only or public. An admin's device waits until the
group no longer holds anyone the rules shut out, then makes a new room
key (for going public, the one the name gives) and a `MoveNote`: the new
key and room, signed by the channel's admin key. It seals the note with
the old room's text key of the current epoch, so only the members of the
group at that moment can read it, and asks the server to move the
channel (`MoveChannel`), with rules signed for the new room.

The server moves the channel's admin key, rules and bans to the new room
and starts its admin key chain over from the current key (members have
pinned it already). It keeps the old room for 90 days only to hand out
the note and the commits leading to it, and refuses anything else there.
Members check the note's signature against the admin key they pinned,
follow it, and carry their own history over. Anyone else who opens the
old room, with an old invitation, an old link or the banned person's
key on a new account, gets a note they cannot open. Stored history on the
server stays behind and goes.

### Welcome messages

A channel's welcome message is sealed for its members, not put in its
rules. An admin writes it as a `WelcomeNote` (the text and a random
nonce), puts the SHA-256 of that in the signed rules, and seals it with
the room's text key of the current epoch, under its own binding, so it
cannot pass for a message. The server keeps one sealed copy per room and
sends it after `Opened` and whenever it changes. When the group moves to
a new epoch (someone joins or leaves), any member whose copy is older seals
it again for the new one: the server takes a copy for a newer epoch from
any member, and a different message in the same epoch only with an admin
signature. A newcomer reads it once a member who has it has been online
since they joined. Members take only a copy whose hash the signed rules
pin, so the server cannot hand back an older or different one, and keep
it on the device, sealed like stored history.

The server cannot read a welcome message, but in a public channel it can
join and read it like anyone else; in an invite-only one it cannot.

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
  connection out** of the room: signed together with the connection's
  challenge, so they cannot be replayed on another connection.
- **Removing an admin** makes a new admin key, signed over by the old one;
  the other admins get the new one. Each handover names its place in the
  channel's chain (1 for the first) and the hash of the handover before
  (for the first, of the channel's first admin key), and the old key signs
  that together with the new key. So the chain the server keeps is one
  line: a handover cannot be moved to another place, and a removed admin
  cannot splice a branch of their own into it. Members pin the admin key,
  so a server cannot slip in a key of its own: the first admin key a
  member sees is trusted, and later ones only if the chain leads to them
  from the pinned one.

The server enforces the longest turn, taking the floor and putting
connections out by checking signatures. It knows whose each connection is
(see `privacy.md`), so it also enforces bans and server rules: it refuses to open the channel for an
account the rules rule out, and puts it out as soon as new rules do. It
reads the rules signed by a key of the chain it kept, each handover of
which it checked as it came in. A member reads only the rules signed by
the key it pinned or one the chain hands on to from it, never by a key
before, and nothing the server hands over is taken as the starting point. The members enforce them too: each takes anyone they rule out out of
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
- The server sees which accounts are in which room while connected, and
  when and for how long someone talks there (see `privacy.md`).
- A member who leaves a channel deletes its keys but stays listed in the
  group until another member takes it out, which they only do once its
  account no longer checks out.
- A device that is taken out of a group stops getting the audio from the
  server at once, but can still decrypt until a remaining device commits its
  removal, which happens as soon as one is online.
- A device that joins while someone is mid-turn may miss the start of that
  turn.
- Within an epoch every frame is sealed with keys from the same group
  secret, and devices do not yet update their own keys on a schedule. A
  group whose members do not change, such as two contacts, can keep one
  epoch for weeks, so someone who takes a device's keys (from its
  database) can open all audio of the current epoch they recorded, and
  everything after until the group next changes. Forward secrecy and
  recovery come only with the next commit.
- For five minutes after a turn starts, the server could play that whole
  turn, note and audio as they were, to a device of the room that did not
  hear it the first time (it was offline, or the device was just linked).
  It cannot change or reorder what was said, mix it into another turn, or
  play it later than that.
- The server can always claim a room has no group, so that the next device
  makes a new one, as starting a channel over does. Devices then take out
  anyone who should not be there, as for any group.
- A member who has not seen a channel since an admin was removed has
  pinned the admin key that admin also held. The removed admin, together
  with the server, could show that member a chain of their own from it
  instead of the real one. Members who saw any later key refuse it.
- A public channel is open to anyone who knows its name, the server's
  operator included: its room key comes from the name. Bans keep people
  out, but not the server itself.

## Possible next steps

- Announcing a contact's new devices, not only new keys.
- Periodic key updates from each device, for post-compromise security
  without membership changes.
- MIMI, for conversations across servers: it builds on these same MLS
  groups, with the server of the conversation's domain ordering commits.
