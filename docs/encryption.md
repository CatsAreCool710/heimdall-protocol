# How Heimdall encrypts talk

All audio and text is end-to-end encrypted: sealed on the sender's device
and opened only on the other members' devices. The server passes it on
without being able to open it, and keeps the groups of devices in order
without holding any key.

The client side is in `crates/heimdall-e2ee`, the server side in
`crates/heimdall-server/src/rooms.rs` in the heimdall-server repository,
and the messages in
`crates/heimdall-proto` (protocol version 1, QUIC ALPN `heimdall/1`). `docs/privacy.md` covers the
rest: accounts, devices, rooms and what the server can see.

Heimdall is not released yet, and nothing here is kept compatible with
earlier builds: key stores, history files and saved lists made by an
older build are not read. A key store of an older layout is refused with
a message saying so; delete it and link the device again.

## Pieces

- **MLS** (Messaging Layer Security, RFC 9420), through OpenMLS, keeps a
  shared secret among a changing group of devices. Every change (a device
  joins, a device is taken out, a device renews its own keys) is a
  *commit* that moves the group to a new *epoch* with fresh keys. Devices
  that left cannot follow, and new ones cannot read what came before.
- **Text** is sent as MLS application messages (`PrivateMessage`, RFC 9420
  section 6.3): each has a key of its own, used once, is signed by the
  sending device, is padded, and has its sender encrypted too.
- **SFrame** (RFC 9605) seals each 20 ms Opus frame with AES-128-GCM, as
  RFC 9605 section 5.2 describes for MLS: a base key is exported from the
  group's current epoch, and each frame's key is derived from it and the
  frame's key id (section 4.4.2). The key id names the epoch, the sender's
  place in the group and a context the sender picks, so every sender has
  keys of its own. Audio and notes have keys and frame counters of their
  own, and each frame is bound to its turn (see Turns), so neither passes
  for the other.
- **AES-SIV** (RFC 5297) wraps every SFrame frame once more, so that the
  SFrame header, which names the sender's place in the group, cannot be
  read by the server, live or from what it stores (see Turns).
- Suite: `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
- Opus runs at a constant bitrate, so every sealed frame is the same size
  and the sizes do not give away what is said (with variable bitrate they
  can, even encrypted).
- **Signatures** outside MLS (device certificates, device lists, channel
  rosters and rules, admin actions, invitations, room proofs) are Ed25519
  over a structure built like MLS's `SignWithLabel` (RFC 9420 section
  5.1.2), encoded with `tls_codec`: a label, `"Heimdall 1.0 "` and what is
  being signed, then the fields, each with its length in front. So a
  signature for one purpose never passes for another, and no two lists of
  fields give the same signed bytes.
- **Names** are compared, and room ids made from them, in one normalised
  form: PRECIS (RFC 8264 and 8265, through `precis-profiles`).
  Usernames use `UsernameCaseMapped`, channel names `Nickname` (case
  folded, spaces trimmed and collapsed). Names the profile refuses are
  not accepted, so two names that look the same are the same account or
  channel.

## Groups

There is one group per conversation, in the conversation's room (see
`privacy.md`): a channel, or two contacts who added each other. The room
key, which only members have, also seals every commit and GroupInfo the
server keeps or passes on. For a contact room, whose key is random, the
server therefore cannot read the group's member list (it does know which
accounts have the room open; see `privacy.md`). A public channel's room key
comes from its name, so the server can work it out, open the sealed commits
and GroupInfo, and read the member list from them: which devices of which
accounts are in it. Audio and text stay sealed either way, since their keys
come from the group's secrets, which no commit or GroupInfo gives away.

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
directory of identity keys, device certificates and signed device lists. It
cannot read audio or text, and the MLS messages it keeps give it nothing
that opens them either.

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

### Who belongs

Once current, a device checks every member and takes out any that do not
belong, including an old place of its own from before it last joined. A
member belongs if:

- its certificate was signed by the identity key its account publishes;
- its device is on the account's newest **signed device list** (see
  Devices and recovery);
- in a channel, the signed rules do not ban its account or its server;
- in a room for two contacts, it is one of the two.

All of that is data every member can get and check for itself, so honest
members come to the same answer. Whichever device notices first makes the
commit; the others' identical commits are turned away and they catch up.

What only one account knows does not take anyone out. If a contact's
identity key is not the one you trust for them (it changed, and you have
not accepted the new one), their devices stay in the group, but your
device sends nothing to the room and plays nothing of theirs until you
accept the new key: see `privacy.md`.

Before applying any commit, a device checks it: the credential of the
member who made it must carry a device certificate signed by the identity
key it shows, a member's commit may only take members out or do nothing
but renew its maker's own keys, and a joining device's commit may only add
that device itself. Nobody adds anyone else. A commit that fails is not
applied; the device joins the group afresh and then takes out whoever
does not belong. So a member cannot quietly put in a device under someone
else's name, and the server cannot put in one of its own: it does not
have an identity key the members would accept.

### Who may take whom out

MLS lets any member propose and commit a removal. Heimdall limits what
that achieves, without letting groups split:

- Every device applies every commit the server ordered that passes the
  check above. It never refuses a removal on its own judgement. If it
  did, members who judged differently (one has seen a new device list,
  another has not yet) would be left in different groups that can never
  be brought together again, since each epoch's keys come from the one
  before.
- After applying a removal made by another account's device, each member
  looks into it with the same shared data as above, fetched fresh from
  the directory: it was called for if the one taken out no longer belongs,
  or if the device that made it belongs to one of the channel's admins
  (an admin's kick or ban; the admin's identity key is on the channel's
  signed roster). A device taking out another device of its own account
  is always fine.
- A removal that was not called for is reported to the user, naming who
  made it, once per person and conversation. The device that was taken
  out joins again by itself (an external commit, as any join), up to 30
  times a session. A channel's admins can ban someone who keeps doing it;
  in a room for two contacts, the other person is the only one who could.

So an ordinary member cannot keep anyone out: all they can do is make them
join again, and everyone is told who did it.

### Renewing keys

Every device renews its own keys in each group now and then: a commit
that changes nothing but the device's own place in the group (an MLS
update path with no proposals). It does so a week after it last made a
commit in the group or joined it (plus up to a day, chosen at random by
each device, so a room's devices do not all do it at once), and after
sending 100 messages or turns there, never in the middle of its own
turn. Someone who copied a device's keys once can read on only until that
device's next commit. The server orders these commits like any other; if
another commit came first, the device tries again ten minutes later.

Audio and text go out, and incoming audio and text are taken, only when the
conversation's group is ready on this device and every member checks out
against what the account directory lists. The same holds for everything
else sealed for the group: the note that says you are there and your
status, a channel's welcome message, and the note that carries a
channel's new key when it moves. A member with keys or a device the
directory did not list makes the device look the account up again before
deciding; until then the room stays quiet. Otherwise the app says
encryption is still being set up.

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

Each sealed SFrame frame (audio and notes) is then wrapped by the sender
with AES-SIV under a key exported from the epoch (`"heimdall frame wrap
v1"`, 32 bytes). What goes to the server, and what it stores of a turn, is
one byte, the lowest byte of the epoch number, followed by the wrapped
frame, which is 16 bytes longer than the SFrame frame. The byte tells a
receiver
which epoch's wrap key to try; the SFrame header inside, with the
sender's place in the group and the frame counter, is readable only to
members. AES-SIV needs no nonce and gives the same output only for the
same frame, and no two SFrame frames are the same, since each has its own
key id and counter.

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
- Text: MLS gives every message a key of its own and deletes it once
  used, so a message opens once on each device. A copy that comes again
  does not open.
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

An SFrame key must never seal two frames with the same counter. A
sender's key ids therefore carry a 40-bit context (RFC 9605 section 9.1):
16 bits count how many times this device's key store has been opened (the
count is kept in the key store and raised before any frame is sealed), 23
bits are fresh random bits from the operating system at each start, and
the last bit tells audio from notes. So a restart never reuses a counter
under the same key: the run count differs. If the key store was put back
from a backup, or lost its last writes in a power cut, the count could
repeat, and the random bits cover that (two starts pick the same with
odds of 2^-23). Keys also change with every epoch.

## The key store

Keys are kept per account in a SQLite database in the app's data folder,
through `openmls_sqlx_storage`: the account secret, the device key and
the group secrets. Only one app opens a database at a time (SQLite's
exclusive locking); a second is told the account is open in another
Heimdall app. Deleted secrets (the account secret, groups that are left,
old epochs' secrets) are overwritten with zeros in the database
(`secure_delete`), and the write-ahead log, which still holds earlier
copies, is written back and emptied right after, so forward secrecy is
not undone by what lingers in the files. Copies the file system or the
disk keeps elsewhere are out of reach. Logging out for good deletes the
database, the history next to it and their key.

The database, and the device's history file next to it, are encrypted as
whole files with **SQLCipher**, under one random 256-bit key made the
first time:

- Normally the key is kept in the operating system's credential store
  (Windows Credential Manager, the macOS keychain, the Secret Service on
  Linux), through the `keyring` crate. The files alone, from a backup, a
  synced folder or a disk taken out of the computer, cannot be read.
  Anyone who can run programs as you while you are logged in can ask the
  credential store for the key, as with any app's saved logins.
- Where there is no credential store (a computer without a desktop, such
  as a server or a small board computer reached over the network), for a portable copy, and for a
  key store kept somewhere other than the app's data folder, the key is in
  a file beside the key store (`NAME.db.key`) that only your user can read
  (mode 0600, in a folder of mode 0700, on Unix). That keeps other users
  of the computer out, and a copy of the database without the key file is
  unreadable. It does not protect against someone who can read all of
  your files, or a backup that holds both: they have the key too. Full
  disk encryption is what protects those.
- SQLCipher is always built in on Linux and macOS. On Windows it is built
  only with the `sqlcipher` feature of `heimdall-core`, because it needs
  OpenSSL built from source there (Perl and NASM at build time). A Windows
  build without it keeps both files unencrypted, protected only by the
  user profile's file permissions, and says so in its log at start.
  Releases for Windows should be built with the feature.

A key store or history made without encryption does not open once the
build has SQLCipher, and the other way round: delete them and link the
device again.

## Messages, nudges and stored history

A text message is an MLS application message. Inside is a small JSON
note with the text, a random id (a UUID, version 7, so a copy that comes
twice is kept once) and the time. MLS signs it with the sending device's
key, pads it to a multiple of 256 bytes, so the server learns only a rough
length, and encrypts it under a key used for that one message. The
sender is encrypted as well (MLS sender data). What the server can read
of a message is the MLS framing: the group's id, the epoch and that it is
an application message. Deleting a message for everyone is such a message
too. A reply is a message whose note also holds the id of the message or
voice turn it answers: the link is inside the seal and the padding, so
the server cannot tell a reply from another message, or what answers
what. It is signed with the rest of the message, as all text is, and
adds no proof of who wrote the original: anyone in the conversation can
name any id. A nudge is a note sealed like presence (SFrame, wrapped), and never
stored.

The server may store messages and the turns it relays, still sealed, for
members who were away (see the privacy page for how long). To open them
later:

- **Text**: a device can open messages of the current epoch and of the
  last 64 epochs it was in. Each opens once; what a device has opened it
  keeps in its own history and never asks MLS for again. A device cannot
  open its own messages (MLS never does): it keeps what it sent, and when
  the server hands a message back with its number, the device knows its
  own by the SHA-256 of the sealed bytes. Messages from before a device
  joined, or from more than 64 epochs back, do not open.
- **Voice**: each device keeps every epoch's audio keys (the SFrame base
  key and the wrap key), with who was in the group then, in its key store
  after the group has moved on, as long as the server keeps voice: what
  the server said at login, and never more than 7 days, whatever it says
  (a server that says nothing gets none kept). The windows are saved, so
  keys that ran out while the app was closed go when it opens; leaving a
  conversation ends its last epoch too. Past that they are deleted (and
  overwritten, as other old secrets are), so forward secrecy returns once
  the history is gone.
- **Welcome messages and move notes** are sealed (XChaCha20-Poly1305)
  with a notes key exported from the epoch (`"heimdall notes v1"`), bound
  to the room, the epoch and what they are. They are not MLS messages,
  because they must open more than once and on devices that join later
  in the epoch; they name no sender (a welcome message is pinned by its
  hash in the signed rules, a move by an admin's signature). The notes
  key of past epochs is kept as long as text may be: at most 90 days.

A stored message or turn must be signed before its epoch ended (as this
device saw it, give or take five minutes) and recently enough that the
server could still keep it. So someone who kept an epoch's keys after
being removed cannot pass new messages off as sent back then, and the
server cannot send an old one again as news: a copy that comes again does
not open (text) or is shown once (turns), and an item deleted here is
remembered (by its id) so it is not kept again. Stored frames are opened
without the replay check, since playing a turn twice is the point, but a
stored turn's audio still opens only with the turn id from its signed
note, and only frames sealed by the member that note names are played. The
server notes the epoch when a turn starts; the byte in front of each
frame, and the key id inside, say which epoch it was actually sealed in,
if the talker was an epoch behind.

The server does not store who sent a stored message or turn, and nothing
in what it stores says so either: a message's sender is encrypted by MLS,
and a turn's note and frames are wrapped. The sending device gives the
server the SHA-256 of a deletion token instead: an HMAC of the room and
the message's or turn's id, under a key only that device holds. Handing
over the token deletes the server's copy; a channel's admins can delete
any with a signature from an admin's identity key. Devices delete their
own copies only on a message in the conversation saying so: from the
item's sender, or from a device of one of the channel's admins (MLS says
which member sent it, and the roster says whether that account is an
admin). The server saying an item is gone deletes nothing a device kept.

Each device also keeps its own history of what it heard, sent or caught
up on, in an SQLite file next to its key store. Who sent each item and
what it says are sealed (XChaCha20-Poly1305) with a key of the device's
own, kept in the key store, never with a room's keys; the file as a whole
is encrypted with SQLCipher like the key store (see above), which also
covers when, how long and whether it was heard. A room's keys can then go
on time while the device's history stays readable, on that device only.
Logging out for good deletes it with the keys.

## Devices and recovery

An account's devices are those on its **signed device list**: every
device's id and signing key, with a version that goes up by one with each
change, signed by the account's identity key. The server keeps the list
and hands it out with the account's directory entry, as it came; it
checks only that the identity key signed it, for that account, and that
it is newer than the one it has.

- A device adds itself to the list when it is linked (it holds the
  account secret then), and only itself. A device that is logged out for
  good comes off: it takes itself off as it goes, or the account's next
  device online does, when it sees that the server no longer has the
  device's certificate.
- Everyone else counts a device as the account's only if it is on the
  newest list they have seen for that account. Their apps remember the
  highest version seen and refuse an older list: for contacts and for the
  account's own list in the saved lists, so on every device and after a
  restart; for other members of a channel, for as long as the app runs. A device that is
  not on the list, or an account with no list, has no place in any group:
  members take it out.
- So the server cannot keep a removed device in a conversation, or bring
  one back, by handing out its old certificate: the certificate alone
  counts for nothing. At worst it can hold back a new list, which keeps
  out a newly linked device, not let anyone in.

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

## Safety words

Two contacts can check that nobody sits between them by comparing safety
words. Each account has a fingerprint: SHA-512 over its identity key and
its address (as a labelled, length-prefixed structure), then 5200 more
rounds of SHA-512 over the result and the key, as Signal's safety numbers
are made. The first 128 bits are written as twelve words the way BIP39
writes a recovery key (2048 English words, 11 bits each, the last word
carrying four check bits). The two accounts' rows of twelve words are
shown one after the other, ordered by address, so both people see the
same two rows in the same order and can read them to each other. A match
that is not real would take a second key with the same 128 bits for one
of the two rows, about 2^128 tries of 5200 hashes each. Safety words
are not a recovery key and open nothing.

## Channels

A channel's room key comes from its name (normalised, see Pieces) and the
server's domain, so anyone who knows the name can join. The server can
work out a channel's room id too: it refuses to let a channel's room be
made deletable, and an admin can start a broken or taken-over channel over
(`heimdall-server channel reset NAME`). Members make a new group the next
time they connect.

An **invite-only channel** has a random room key instead, so only those
given it can join. Its creator's device makes the key, and tells the
server only the room id and the channel's first roster of admins: the
server keeps it as a channel (its rosters, rules and bans) without its
name, and lists it nowhere. Members invite others with a sealed inbox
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
make a channel invite-only or public. An admin's device first looks up
whoever is in the group and waits until everyone in it checks out, as for
audio and text: nobody the rules shut out, nobody whose keys or devices
the directory does not list, no contact whose changed keys wait to be
accepted. Then it makes a new room key (for going public, the one the
name gives) and a `MoveNote` with the new key, seals the note with the
old room's notes key of the current epoch, so only the members of the
group at that moment can read it, and asks the server to move the channel
(`MoveChannel`), with rules signed for the new room and the admin's
signature over the old room, the new room and the rules' version.

The server moves the channel's rosters, rules and bans to the new room.
It keeps the old room for 90 days only to hand out the note and the
commits leading to it, and refuses anything else there. Members check the
move's signature against the identity keys of the admins they trust for
the channel (kept in their saved lists), follow it, and carry their own
history over. Anyone else who opens the old room, with an old invitation,
an old link or the banned person's key on a new account, gets a note they
cannot open. Stored history on the server stays behind and goes.

### Welcome messages

A channel's welcome message is sealed for its members, not put in its
rules. An admin writes it as a `WelcomeNote` (the text and a random
nonce), puts the SHA-256 of that in the signed rules, and seals it with
the room's notes key of the current epoch, under its own binding, so it
cannot pass for anything else. The server keeps a few sealed copies per
room and sends them after `Opened` and whenever one changes. When the
group moves to a new epoch (someone joins or leaves), a member whose copy
is older seals it again for the new one, once everyone in the group
checks out: the server takes a copy for a newer epoch from any member, and
a different message in the same epoch only with an admin's signature. A
newcomer reads it once a member who has it has been online since they
joined. Members take only a copy whose hash the signed rules pin, so the
server cannot hand back an older or different one, and keep it on the
device, sealed like stored history.

The server cannot read a welcome message, but in a public channel it can
join and read it like anyone else; in an invite-only one it cannot.

## Channel moderation

A channel's admins are accounts, and each signs what they do as an admin
with their own account's **identity key**. There is no key that admins
share.

- **Rosters** say who the admins are: each admin's address and identity
  key. The channel's creator signs the first roster, naming themselves,
  when the channel is made. Every later roster is signed by an admin of
  the one before, and carries its number in the chain and the hash of the
  roster before it (the first carries a value made from the id of the
  room the channel was made in). So the rosters form one chain from the
  creator on: a roster cannot be moved to another place or another
  channel, and nobody who is not an admin can add to it. Making someone
  an admin, or taking an admin off, is one more roster. An admin who was
  taken off holds nothing that still works, and nothing has to be handed
  to the admins who stay. A channel has at most 64 admins; the server
  keeps the newest 128 rosters.
- **Rules**: the longest turn, banned addresses, how long history is kept,
  the welcome message's hash, the least and most voice quality members
  send at (kept to by their apps, as the server cannot see the audio),
  and whether the channel is invite-only. The
  rules are a signed document with the channel's room id, a version that
  only goes up, and the number of the roster they were signed under. Only
  rules signed by an admin of the newest roster, under that roster, count,
  so they cannot be moved to another channel or rolled back, and an admin
  who was taken off cannot sign new ones. A new roster always comes with
  the rules signed again under it.
- **Taking the floor** from whoever is talking, **putting a connection
  out** of the room, nudging the channel, setting the welcome message,
  deleting a stored item and moving the channel: signed together with the
  connection's challenge, so they cannot be replayed on another
  connection.

Every signature names its signer's key, or is checked against each
admin's key in turn, so what an admin did can be traced to that admin.

Members pin the roster, so a server cannot slip in admins of its own:
the first roster chain a member sees for a channel is trusted (as a
contact's key is the first time), and after that only rosters that follow
from the pinned one in an unbroken chain. The pin and the admins' keys
are kept in the account's saved lists, so all its devices follow the same
chain and know the admins before the server says anything. A chain that
does not follow is ignored, with its rules, and the user is told. The
creator pins the first roster at the moment of making the channel.

The server enforces the longest turn, taking the floor and putting
connections out by checking signatures against the keys of the newest
roster it kept, each roster of which it checked as it came in. It knows
whose each connection is (see `privacy.md`), so it also enforces bans and
server rules: it refuses to open the channel for an account the rules
rule out, and puts it out as soon as new rules do. The members enforce
them too: each takes anyone they rule out out of the encrypted group and
holds audio and text while such a member is in it, so a server that
ignored the rules still could not let a banned person listen.

All of this is built to work across servers: rosters and rules name
people by `name@domain` and identity key, and any server or member checks
them by signature, not by trusting the server that holds them.

**Solo** is on the device only: while it is on, turns in other
conversations are not played or announced.

## Profiles

An account's display name and status message are its **profile**
(`heimdall_e2ee::profile`). The account keeps a random 32-byte **profile
key** and a version number in its vault. To publish, a device signs the
address, the version and the profile (JSON) with the account's identity key
(`"Heimdall 1.0 profile"`), pads the signed profile with spaces to a
multiple of 512 bytes, so its size says little, and seals it with
XChaCha20-Poly1305 under a key derived from the profile key (HKDF-SHA256,
`"heimdall profile v1"`), bound to the address as associated data
(`"Heimdall 1.0 profile seal"`). The server stores the sealed bytes, at
most 2 KiB, and hands them out with the account's directory entry; the
server forgets them when the account's keys change.

The profile key and its version reach:

- **contacts**, in the contact invitation, whose identity-key signature
  covers them, so nobody can swap in a key of their own;
- **members of each conversation**, in the presence notes sealed for its
  group (`profile` beside the availability).

A device opens a profile only with a key it was given for that address,
checks the identity-key signature and the address, and keeps the newest
version it opened: a version lower than one seen is refused, and one
higher than the profile it has makes it fetch the profile again. A new
display name or status message is a new version under the same key. When
a contact is removed, the account moves to a new key, re-seals the profile
and passes the key on in a new invitation to each remaining contact and in
its rooms' presence notes, so the removed contact cannot open what it says
from then on.

An invisible account posts no presence notes, so the members of its
channels who are not its contacts get the key only once it shows itself
again; until then they see its address.

## Who can hear

Each device counts a conversation's listeners from its own copy of the MLS
group (`heimdall_e2ee::audience`): the distinct accounts, other than its
own, that have a device in the group whose credential passes the checks of
Who belongs. That is everyone who gets the keys to what is said, online or
not and invisible or not; the server's word plays no part. The online
count is a hint from the presence notes. Comparing the accounts in the
group before and after each commit tells who joined and who left. A device
remembers who was in each invite-only conversation when its account last
spoke there, and warns before the next turn if an account it has not
verified joined since. In a contact's conversation any account besides the
two of you is named in a warning; such a device is also one that fails Who
belongs, so it is taken out.

## Echo

The Echo test contact uses a random key made at login that never leaves the
device: the server plays the sealed frames back, and only the app opens
them.

## Limits

- The first time you add someone, you trust the identity key the server
  gives for them. A hostile server could give a false one then; comparing
  safety words shows it. After that, a change of key is announced.
- Members of a conversation share its audio keys, so one member could make
  audio that looks like another's. Who is talking comes from a signed note
  with the request to talk. Text is signed message by message by the
  sending device, so it cannot be passed off as someone else's.
- Text messages and notes (talk, presence, status, nudges) are not
  deniable, as in other MLS apps: anyone they were sent to can show a
  third party, with the signatures, that your account's device sent them.
  Voice is deniable: any member holds the keys that made it. Heimdall adds
  nothing that proves authorship, and abuse reports carry no signatures
  (see `proposals/reporting.md`). This is revisited if a deniability
  extension for MLS is standardised.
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
- Someone who copies a device's keys (from its key store) can open
  everything in the current epoch, and everything after until that device
  next makes a commit: at most about a week and a day, or 100 messages or
  turns sent, while the device is running. A device that is switched off
  renews nothing until it is on again.
- Text of the last 64 epochs can still be opened by a device that has not
  yet opened it: the message keys for those epochs stay in its key store
  until 64 newer epochs have passed, however long that takes. Someone who
  copies the key store can open stored messages of those epochs that the
  device never opened. Messages it did open have no key left.
- Every linked device holds the account secret, so a device that was
  taken off the device list could still sign a list with itself on it if
  whoever holds it also controls the server (or can log in as the
  account). The device list stops the server alone from keeping a removed
  device; for a device that may be in the wrong hands, change the
  account's keys.
- For a channel member who is not a contact, the newest device list
  version seen is remembered only while the app runs. After a restart
  the server could hand out an older list of theirs once, with a device
  they had removed, until a newer one is seen.
- A member who was away while a channel's admins changed, and comes back
  after the channel also moved to a new key, cannot check the move: the
  old room no longer has the rosters that lead from the admins they knew
  to the admin who signed it. The app says so and does not follow; they
  need a new invitation.
- A removal nobody called for cannot be refused (see Who may take whom
  out): it is reported, and the device joins again. Someone who keeps at
  it can keep a group busy rejoining until an admin bans them.
- For five minutes after a turn starts, the server could play that whole
  turn, note and audio as they were, to a device of the room that did not
  hear it the first time (it was offline, or the device was just linked).
  It cannot change or reorder what was said, mix it into another turn, or
  play it later than that.
- The server can always claim a room has no group, so that the next device
  makes a new one, as starting a channel over does. Devices then take out
  anyone who should not be there, as for any group.
- A member who sees a channel for the first time takes the roster chain
  the server gives. A hostile server could give a new member a chain of
  its own then; members who saw the real one refuse it.
- A public channel is open to anyone who knows its name, the server's
  operator included: its room key comes from the name. Bans keep people
  out, but not the server itself.
- Someone who had your profile key keeps it until it changes, which
  happens when you remove a contact. A member who leaves a channel can
  still open your profile until then, and so can anyone who left your
  conversations, though they get no new versions from presence notes.
- "Can hear" counts a device that left a public channel until someone takes
  it out of the group (see above), as it is still in the group.
- Being invisible hides presence from the others in your rooms, not from
  the server, and not your membership: your devices stay in the groups.

## Possible next steps

- Announcing a contact's new devices, not only new keys.
- Dropping the text keys of past epochs by age as well as by count.
- MIMI, for conversations across servers: it builds on these same MLS
  groups, with the server of the conversation's domain ordering commits.
