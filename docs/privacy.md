# Privacy design

Heimdall is built so that the people running a server cannot hear what
is said or read what is kept for you. Audio, text, invitations, your
lists and your keys are end-to-end encrypted. Like most chat servers,
the server does know who has an account, which conversations they are
in and when they talk. This page says what the server keeps and sees,
and why. [How Heimdall encrypts talk](encryption.md) covers the
encryption itself.

## What the server keeps

| Kept | Why |
|---|---|
| Accounts: the name, an OPAQUE record of the password, the server role (Owner, Admin or Moderator), whether it is disabled, and whether it is marked as a bot | To log in, and to know what each account may do. The record is not a hash the server could test guesses against on its own: see [Passwords](#passwords). |
| A sign-up request's note, and a bot request's description of what the bot does | For the admins who approve them. |
| Two-step verification, if turned on: the authenticator app's secret, passkeys' public keys and names, and hashes of unused backup codes | To ask for them at login. Off unless the person turns them on. |
| Logins waiting to be approved with a short code: a hash of the waiting side's secret, the code and the app asking, for up to 15 minutes | So an app or a browser can be let in from another device. |
| Each device that stays logged in: a hash of its token, the name it gave, when it logged in and when it was last used | So you can see your devices and log one out. |
| Each account's public identity key, its devices' certificates and its signed device list | So others can find a person's devices and check them. The list is kept as the account signed it; the server cannot change it. |
| Each account's vault: one encrypted blob | Contacts, channels, verification, status, display name, profile key, and each conversation's Mute notifications, Mute voice, volume, pin and read-aloud settings. Only the account's own devices can read it. |
| Each account's profile: one sealed blob | The display name and status message, sealed with the account's profile key, which only its contacts and the members of its conversations get. The server hands it out with the account's keys but cannot open it. It sees when it changes, and its size, rounded up to 512 bytes. |
| Each account's recovery copy: the account secret sealed with the recovery key | To get back in without another device. The server cannot open it. |
| Each account's inbox: sealed notes, for up to 30 days | Contact requests and channel invitations. The server sees who sent them, not what they say. |
| Channels: public channels' names, who made each channel, and each channel's signed staff lists (addresses, identity keys and levels) and signed rules | The public channel directory, the owners' limit on channels per account, and channel moderation. The rules list banned addresses. The staff lists say who has which level, and which staff member signed each change. |
| Accounts that opened each channel in the last 30 days, with the last time only | For the owners' limit on members per channel, and for the staff's list of channels. Older ones are forgotten. |
| Accounts the server's moderators keep out of a channel, and blocked channel names | Server moderation. |
| Reports to the server's moderators: who sent each, whom it is about, the room, the channel's name if public, the reason and any copy of what was said, at most the newest 1,000, until a moderator dismisses them | So the server's staff can act. The copy is plain text, not the signed message, so it proves nothing. |
| In memory only, while connected: which accounts have which rooms open | To pass conversations on, and to keep banned accounts out of channels. Never stored or logged, and gone when they disconnect. |
| Rooms: an id, an encrypted MLS group, its encrypted commits (for 30 days), and whether it can be closed | A conversation. Stored without its members' names. |
| Room watches: a random name and a push endpoint | To wake a phone when someone talks. Stored without the account. |
| Stored history: each room's sealed text and voice messages, with when, how long, how big, the epoch, and the hash of a deletion token | So devices that were away can catch up. The server cannot open them, does not store who sent them, and cannot work it out from what it stores (see [Stored history](#stored-history)). Kept only as long as the server's, the conversation's and, for contacts, both people's settings allow, then deleted. |
| How long each person wants contact conversations kept, if they chose: the account, the room and the setting | The shorter of the two people's choices counts. Stored only for someone who changed it, and it links them to that room. |
| Each account's own history setting, and the last announcement it was shown | What it is given of stored history, and which announcements it has not been shown yet. |
| Announcements and the message of the day | From the server's admins to everyone. Announcements are kept 7 days by default. |
| Server invitations: a hash of each code, who made it, uses left and when it expires | To let someone sign up when sign-ups are closed. The code itself is not stored, and nothing records who signed up with which invitation. |

The server does not store contact lists, which channels an account
follows beyond the last 30 days of opening them, or who said what. Your
lists live in your sealed vault, and stored history does not name its
senders. While you are connected, the server knows which rooms you have
open, and so who you talk with.

Logs hold logins and errors, never conversations. By default
(`[logging] addresses = "failures"`) a client's IP address is logged only
for failed logins, for tools that block repeated failures. `"none"` drops
even that, and `"all"` logs every login's address. Rooms are never
logged, and the server's sample reverse proxy configuration turns off
its access log for the WebSocket.

Each app keeps its own diagnostic log on the device only, never with
keys, passwords or audio. In the desktop app it is set in File, Settings,
Diagnostics: Off, Normal, Detailed, or Everything until Heimdall next
starts.

## Passwords

Passwords are checked with OPAQUE (RFC 9807). The same code runs in the
apps and, compiled to WebAssembly, in the three web pages that take a
password. The password never leaves the device: not at sign-up, login or
a change, nor to the server's own `user add` and `user passwd` commands,
which run the person's side themselves.

The server keeps an OPAQUE record made with its own secret key. With the
database alone, someone cannot test guesses at a password. With the
database and the server's key, each guess still costs Argon2id (19 MiB,
2 passes), as with a password hash. A login for an account that does not
exist gets an answer that looks like a real one, so the server's answers
do not say which names exist. [Logging in](login.md) covers the steps.

## One connection

Each device keeps one connection to the server, logged in: QUIC first,
or a WebSocket when UDP does not get through. Either way the server sees
the device's IP address while it is connected, as any server does. The
connection carries the vault, the inbox, linking devices, device
certificates, staff requests, the Echo test contact, and conversations:
group changes, presence, talking and audio. Rooms open on it by proving
the room's key (see [Rooms](#rooms)), and the server knows whose
connection it is.

Earlier versions kept conversations on a second, anonymous connection,
let in with blind one-time passes, so the server could not tell who
talks to whom. That was dropped. It made bans and abuse handling nearly
impossible. It protected little for public channels, which anyone can
join, the operator included. And it still leaked through IP addresses
and timing without an anonymizing relay. What is said stays end-to-end
encrypted either way.

## Identity and devices

- Each account has an **account secret** (32 random bytes) made by its
  first device. From it come the account's **identity key** (Ed25519,
  signs device certificates), its **inbox key** (X25519, opens
  invitations) and its **vault key**. Only the account's devices hold
  it. The server holds the public halves.
- Each device has its own **device key** (Ed25519). A device
  certificate, signed by the identity key, says "device D with key K
  belongs to name@domain". Everyone checks it.
- The account's **device list** names all its devices and their keys,
  with a version that only goes up, signed by the identity key. A device
  counts as the account's only while it is on the newest list. Each
  device adds itself when it is linked, and a device that is logged out
  for good comes off. The server stores the list and hands it out, but
  cannot make or change one. So it cannot keep a removed device in your
  conversations or bring one back. Apps remember the newest version they
  saw for each contact and refuse an older list.
- **Adding a device**: log in on the new device. It shows an 8-digit
  code. On a device you already use, choose File, Link a device, and type
  the code. The two run SPAKE2 over the server with that code, and the
  old device sends the account secret encrypted with the key they agree
  on. The server only passes the messages on. Without the code it gets
  one guess at most, and a wrong guess shows as a failed link.
- **Recovery key**: twelve words, shown once when the account is made,
  and again whenever you create a new one (File, Account, Keys and
  devices, Create a new recovery key). Typed on a new device, they
  restore the account secret from a sealed copy the server keeps but
  cannot open. Keep them private: they do the same for anyone.
- **Lost or stolen device**: on a device you still have, choose File,
  Account, Keys and devices, Change keys and unlink other devices. A new
  account secret is made, and your lists are kept, sealed with it. Every
  other device and browser is logged out and must be linked again. A new
  recovery key is made, since the old one may be with the lost device.
  Contacts are told your keys changed.
- **No other device and no recovery key**: choose Start over with new
  keys, on the same page. A new account secret is made. Contacts and
  channels in the old vault are gone, and your contacts are told your
  keys changed, so your safety words change.
- **Logging out** for good deletes the device's keys, its history and
  its certificate, and takes it off the device list. Others take it out
  of every conversation the next time they look.
- **On the device**, the keys and the device's own history are kept in
  two database files encrypted with SQLCipher. Their key is in the
  operating system's credential store where there is one. Otherwise (a
  computer without a desktop, or a portable copy) it is in a file next to
  them that only your user can read. [The key
  store](encryption.md#the-key-store) says what each protects against.

## Contacts and verification

- Adding a contact starts with typing their address. The app looks them
  up in the directory, remembers their identity key the first time
  ("trust on first use"), makes a room for the two of you, and leaves a
  sealed invitation in their inbox.
- The invitation is sealed to their inbox key (a `crypto_box` sealed box)
  and signed with your identity key. The server sees who left a note for
  whom, not what it says.
- When they add you back, they join the room. Once both have, you can
  talk. If both of you add each other at the same moment, the room with
  the smaller id wins on both sides.
- **Verifying is optional.** Each pair of contacts has safety words: two
  rows of twelve words, one row worked out from each person's identity
  key and address, shown in the same order to both. Read them to each
  other on a call or in person. If both rows match, mark the contact
  verified.
- If a contact's identity key changes, the app tells you. For an
  unverified contact it is a plain notice. For a verified one it is a
  warning: nothing of theirs is played or shown, and nothing of yours is
  sent to that conversation, until you accept the new key. They stay in
  the encrypted group meanwhile. Only what everyone can check (the
  directory, device lists and a channel's rules) takes a device out of a
  group.
- Removing a contact closes your room with them, and the account moves
  to a new profile key (see [Profiles](#profiles)), so they cannot read
  what your profile says from then on.

## Profiles

- Each account may have a **display name** and a one-line **status
  message**. Both go in its **profile**, sealed (XChaCha20-Poly1305) with
  the account's **profile key**. The key is in the vault, so every device
  of the account has it. The profile is signed with the identity key, so
  a key holder cannot forge someone else's. It carries a version that
  only goes up, so an older one handed back is refused.
- The server keeps the sealed profile and gives it out with the
  account's keys. The **profile key** goes, with its version, to each
  contact in the signed invitation that starts the conversation, and to
  the members of each conversation inside the presence notes sealed for
  its group. So the server knows only the address, and contacts and
  fellow members see the name and message. A device keeps the profiles
  it opened, so a name still shows while its owner is offline.
- Names and messages are shown as plain text on one line, cut to 64 and
  100 characters, with control characters taken out, as with other text
  that others send.
- When a contact is removed, the account makes a new profile key and
  gives it to everyone else, in a new invitation or in presence notes.
  Members of a public channel get it like anyone in a group. Someone who
  leaves a channel keeps the key they had until the next time the key
  changes.

## Availability and being invisible

- Available, away and busy go in the sealed presence notes. The server
  never sees them.
- **Invisible** shows you as offline. Your devices post no presence
  notes, so apps show no status or status message for you. They ask the
  server not to tell the others in your rooms that your connection
  opened or left them (`visibility`), so the online counts leave you
  out. Your profile is left as it was, so neither the server nor anyone
  with your profile key sees it change when you go invisible or come
  back. Talking or writing still shows you for that moment.
- What invisible does not hide: the server still knows you are connected
  and which rooms you have open, as for anyone. The members of your
  conversations still see you in their groups, and count you among those
  who can hear.

## Rooms

A room is one conversation: a channel, or two contacts.

- A **room key** (32 bytes) belongs to each room. For two contacts it is
  random, made by whoever adds first, and passed in the invitation. For
  a public channel it comes from the channel's name and the server's
  domain, so anyone with an account can join. Names are normalized first
  (PRECIS, RFC 8264: case, spacing, and the different ways of writing the
  same letter), for accounts too, so a name that looks the same is the
  same.
- From the room key come a **room auth key** (Ed25519) that proves
  knowledge of the key; the **room id** the server knows it by; and the
  **wrapping key** (XChaCha20-Poly1305) that seals every MLS message and
  GroupInfo the server keeps or passes on. The room id is a hash of the
  auth key, so the server checks that whoever opens a room first holds
  its key, and nobody can take a room's id ahead of its members. The
  members' credentials are inside what is sealed, but the server knows
  which accounts have the room open.
- Opening a room: the connection signs the server's challenge with the
  room auth key. For a channel, the server also checks the channel's
  signed rules against the account. A banned account, or one from a
  server the rules leave out, is refused, and is put out as soon as new
  rules say so. So is an account the server's moderators keep out of the
  channel.
- A room for two contacts can be **closed** by either of them, which
  deletes it on the server. The other's app then drops the contact. A
  channel's room is deleted by Delete channel, by one of its owners, or
  by the server's staff. Leaving a channel stops following its room
  and deletes this device's keys for it. The device stays listed in the
  group until someone takes it out, but can no longer read anything.
- Inside, each room holds an MLS group (see
  [Groups](encryption.md#groups)). Devices join by external commit, the
  server takes the first commit in each epoch, and every member checks
  every member of the group: the certificate against the identity key
  the account publishes, that the device is on the account's signed
  device list, a channel's bans, and for two contacts, that it belongs to
  one of them. Members that fail are taken out by whoever notices first.
  Taking out a member that passes these checks achieves nothing: it
  joins again, and everyone is told who did it. Devices also renew their
  own keys in each group about once a week, and after every 100 messages
  or voice messages they send.
- **Presence and status** travel inside rooms, sealed with the group's
  keys like audio, and only once every member of the group checks out.
  The server only says that a connection opened or left a room, and not
  even that for an invisible one.
- **Who can hear** a conversation is counted on each device from its own
  copy of the group: every account with a device in it that passes the
  checks above, online or not, visible or not. The app shows it ("4 can
  hear, 2 online", the online part from the presence notes). It lists
  them with their devices and whether you verified them, says who joined
  or left as the group changes, and can say it as you start talking.
  Before you talk in an invite-only conversation that someone unverified
  joined since you last spoke there, it warns you first. In a contact's
  conversation, it warns plainly of anyone in the group besides the two
  of you.
- **Talking**: the server lets one person talk at a time in each room,
  and passes on a sealed note saying who it is. It knows whose connection
  is talking.

## Stored history

What the server stores for those who were away says as little as the
server can do its job with:

- **A text message** is an MLS message whose sender is encrypted with the
  rest. The server can read from it the group's id, the epoch, and its
  size, rounded up to a multiple of 256 bytes. It stores those with a
  number, the time it came, and the hash of a deletion token. Only the
  sending device can make the token, and it differs for every message,
  so two messages cannot be tied to one sender by it. A reply names the
  message it answers only inside the sealed message, so the server does
  not learn which messages are replies, or to what.
- **A voice message** is the talker's sealed note and the sealed audio
  packets. The sender wraps each packet once more, so the part that names
  the sender's place in the group is hidden. What can be read is one
  byte of the epoch number in front of each packet, the packets' sizes
  (all the same), how many there are and when they came.
- So stored history shows when things were said in a room, how long a
  voice message was and roughly how long a text message was, and in
  which epoch. It does not show who said what, nor whether two items
  came from the same person.

That is about what is **stored**. While a text or voice message is being
sent, the server knows which connection it comes from, as it must to pass
it on (see [What the server sees](#what-the-server-sees)). A server that
set out to write that down could. Heimdall's server does not, and what
it stores cannot be used to work it out later.

## Push notifications

A phone that is not connected can ask to be woken when someone talks in
a room. It opens the room with a **watch**: a random name, tied to a push
endpoint it registered under that name. The server stores the name and
endpoint with the room, not the account. When someone talks, the server
pushes to the room's watches whose devices are not listening already.
The push is encrypted for the device (RFC 8291) and says only which room.
Inbox pushes go to the account's devices, since the inbox is the
account's own.

## Reports

A report is a participant choosing to tell the server's moderators about
someone. It carries the address of the person reported, the room it
happened in if any, the reporter's reason, and, if they chose, a copy of
what was said, typed or copied out as plain text. It is never the signed
message, so it proves nothing about who said what, to the server or to
anyone else. The server shows reports to its staff (moderators, admins
and owners) and keeps them until one dismisses them, at most the newest
1,000. The person reported is not told. Reports are not end-to-end
encrypted: the reporter is showing them to the server's staff.

## What the server sees

- Who has an account, when they log in and from where (IP addresses are
  logged only for failed logins by default), and how many devices they
  have. Whether they turned on an authenticator app or passkeys, and
  when a passkey was last used. Not their password.
- Who is in which conversation while connected, so who talks with whom,
  and when and for how long someone talks. Who leaves an invitation or
  contact request for whom.
- Public channels' names, rules and staff (their addresses, identity keys
  and levels, and which staff member signed each change of rules or
  staff), and who is in them.
- That an invite-only channel exists, its staff and rules, and who is in
  it while connected, but not its name. Invitations to it are sealed.
  When a channel moves to a new key, the server knows which room it came
  from and went to, so it can tell the two are the same channel.
- Who made each channel, and which accounts opened each channel in the
  last 30 days.
- When a conversation's stored text and voice messages were sent and how
  big they are, for as long as they are kept (see
  [Stored history](#stored-history)). Live, as with talking, it sees who
  sends a message or a nudge to which room.
- When a device changes a group: joins, takes a device out, or renews its
  own keys. In a public channel, whose room key it can work out, also
  which devices of which accounts are in the group.
- Reports, and announcements and the message of the day, which are not
  end-to-end encrypted.
- Not what anyone says, their lists, their status, display name or
  status message, or their keys: those are sealed on the devices. A
  server that wanted to read the vault or the audio would need the
  account's own devices to give their keys away.
- Channels' welcome messages are sealed for members, and only their hash
  is in the rules. In a public channel the server could still join and
  read one like anyone. In an invite-only channel it cannot join.
- Members of a conversation share its keys, so one could pass off audio
  as another's.
- Without verifying, a server could give you a false identity key for
  someone the first time you add them. Verifying later shows it.
