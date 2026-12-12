# Proposal: text messages, missed voice, nudges and announcements

Status: built, in a first version (see [As built](#as-built) at the end).
Heimdall is unreleased, so this stays protocol version 1.

This is the proposal as written, with its decisions. Names of messages in
it are those first proposed; the [As built](#as-built) section and
[the wire protocol](../protocol.md) give the names in the code. In this
page, a voice message is what someone says between pressing and letting
go of the push-to-talk key. The code calls it a turn.

## What it adds

- **Text messages** in every conversation: to a contact (a private
  message) and in channels. They are end-to-end encrypted like audio.
  The server stores them, sealed, for a limited time, so a device that
  was offline catches up.
- **Missed voice**: voice messages kept for a short time (by default 24
  hours, at most the last 50 per conversation), so a device that was
  offline can play what it missed. The server keeps them sealed and
  cannot listen.
- **Nudges**: a short "Kim nudged you" alert to get a contact's attention
  before talking, with its own sound. Live only, never stored. A
  channel's staff can nudge their whole channel.
- **Announcements**: a message from the server's admins to every user, a
  message of the day shown at login, and a welcome message that a
  channel's staff pin to their channel.

In short, text is small and kept for weeks, and voice is large and kept
for a day. How much is kept is set at every level, down to nothing at
all, as on IRC (see [Storage and retention](#storage-and-retention)).

Both fit the model the apps already use. Each conversation already has
an MLS group and a room, and the apps already post sealed, signed notes
there: presence, and the talk note. A message or a nudge is one more kind
of note. The server sees what it already sees for audio: who posts in
which room, and when. It never sees the text.

## Nudges

A nudge is a note, `Note::Nudge`, posted live to the room (`Post`, as for
presence). It is signed and time-stamped like every note, so it cannot be
forged or replayed later. It is not stored: if nobody is online, nothing
happens.

On receiving one, the app:

- plays the `nudge` sound and says "Kim nudged you";
- on Windows, flashes the taskbar button if the window is not in front.
  On Linux it does the same through the desktop's urgency hint.

Limits:

- **Contacts, and channels for their staff.** Anyone can nudge a
  contact. In a channel, only its staff can nudge, and the nudge goes to
  everyone in it ("Sam nudged General"). It is signed with a staff
  member's key, as kick and ban are, so the server can check it without
  reading anything. At most one goes to a channel a minute.
- **Status:** with your status set to Busy, a nudge is said but makes no
  sound.
- **Rate:** the receiving app ignores a second nudge from the same person
  within 15 seconds, and the server refuses more than one every 5
  seconds. A contact can also be muted (see [Mute](#mute)).

Keys: Ctrl+G nudges the selected contact, or the selected channel for its
staff (G for get attention). The terminal client gets a `nudge [NAME]`
command.

## Text messages

### On the wire

A message is a note, `Note::Text`, sealed and signed like the others. It
carries:

- `id`: a UUID (version 7, inside the sealed note), so a copy delivered
  twice shows once;
- `body`: the text, at most 2,000 characters;
- `reply_to` (optional): the id of the message or voice message it
  answers. Ids are at most 64 bytes of printable ASCII (`MAX_ITEM_ID`,
  `is_item_id`). A `reply_to` that is not one, or that names the message
  itself, is dropped, and the message is kept as one that answers
  nothing.

Before sealing, the note is padded to a multiple of 256 bytes, so the
server learns only a rough length.

Three new room messages carry it:

- `RoomRequest::Message { room, data }`: post a sealed message. The
  server stores it with the room, a sequence number and the time, and
  sends it to the room's connections.
- `RoomEvent::Message { room, seq, at, data }`: a message, live or from
  history.
- `RoomRequest::History { room, after: seq, limit }`: what came after the
  last message this device has. The server sends the stored messages, at
  most 200 at a time, oldest first.

Each device remembers the highest `seq` it has read per room, and asks
for what came after it when the room opens. That is how an offline
device catches up.

### Storage and forward secrecy

How long and how many messages are kept, including none, is set as
described under [Storage and retention](#storage-and-retention).
Deleting a room deletes its messages.

Catching up after a long time offline needs the old encryption keys, and
devices keep keys for only the current epoch and the two before it. There
were two choices:

1. **Keep a text key per epoch for the storage window**: an MLS exporter
   secret, labeled for text only, kept in the key store and deleted when
   the window ends. Offline devices can read everything still stored.
   Someone who steals a device's key database can read the window's
   stored messages: the same window as the server's storage. With
   storage set to none, no such keys are kept.
2. **No extra keys.** Messages from epochs a device no longer has show as
   "A message that could not be decrypted (it was sent before your keys
   changed)". This is simpler and has stronger forward secrecy, but it
   loses messages after membership changes, which in a busy channel
   happen often.

Option 1 is decided, and documented in
[How Heimdall encrypts talk](../encryption.md#limits) as a limit.

A device that joins a conversation reads only messages sent after it
joined. That is the MLS rule, and it keeps new members out of old
history.

### What the server learns, and does not

- It learns who posts in which room, when, and about how long a message
  is, in 256-byte steps.
- It learns how many messages each room has.
- It does **not** learn the text, what it replies to, or whether it was
  read.

There are no typing indicators and no read receipts, since both leak
more activity. They could come later as options that are off by default.

### Moderation

Channel bans already keep banned accounts out of the room, so they
cannot post. In addition, a channel's staff can remove a message:
`RoomRequest::RemoveMessage { room, seq, admin }`, signed with a staff
member's key over the connection's challenge, as kick and ban are. The
server deletes its copy and tells the room's connections, and apps
remove it from what they show. A member can remove their own messages
the same way, signed with their device key.

Server operators can delete a room's messages from the command line
(`heimdall-server room purge`) but cannot read them.

Limits per account: 30 messages a minute, and the 1 MiB message size
cap.

### In the desktop app (screen reader first)

- Each conversation gets a **history list** of text and voice together
  (see [History on the device](#history-on-the-device)), such as "Kim,
  14:02: on my way".
- **Ctrl+M** writes a message to the selected conversation: one text
  field, where Enter sends and Escape cancels.
- **Incoming messages** play the `message` sound and are read aloud with
  who sent them and where: "Kim in General: on my way". Every message is
  read by default. **Solo** is how to narrow it: while it is on, only the
  solo conversation's messages are read, and the others are counted as
  unread. Ctrl+Shift+R reads the newest unread message.
- **Unread counts** appear in the conversations list ("General, 2
  online, 3 unread").
- **Read aloud** can be turned off for one conversation (its context
  menu) or for all (Settings). Muting a conversation (see [Mute](#mute))
  also stops it being read.
- **Text and talking:** sending a message never interrupts talking, and
  an incoming message's sound is mixed over voice like the other sounds.

The terminal client gets `msg TEXT` for the chosen conversation, `msg
NAME TEXT`, and `history [NAME]`, and prints incoming messages as lines.

### New sounds

These are added to the sound packs: `message` (received),
`message_sent`, `nudge`, `missed` (missed voice waiting, on reconnect)
and `announcement`.

## Missed voice

### Recording

Voice messages are already sealed on the talker's device, bound to the
voice message (see [Voice messages](../encryption.md#voice-messages)).
While relaying one, the server also appends each sealed packet to a
recording. When the talker lets go, it stores:

- the room, a sequence number and the time;
- the sealed talk note that announced the voice message: who is
  talking, signed by their device;
- the sealed packets, with their numbers.

That is about 45 KB for 10 seconds (24 kbit/s Opus plus the encryption
overhead). Packets lost on the way up are missing from the recording
too. Over QUIC that is rare, and the decoder covers small gaps as it does
live.

A voice message is not stored when the settings say not to (see
[Storage and retention](#storage-and-retention)), or when it is shorter
than half a second, a stray key press.

### Keeping and deleting

- A sweep every minute deletes voice messages past the limits set under
  [Storage and retention](#storage-and-retention): by default older than
  24 hours, or beyond the newest 50 of a conversation.
- A server-wide disk cap drops the oldest voice messages first.
- With the defaults, that is at most about 2.5 MB per conversation.
- Deleting a room deletes its voice messages. Staff removing a voice
  message works as for text messages (`RemoveMessage`).

### Catching up

Each device remembers the last voice message it heard in each room.
Voice messages heard live count, so they are never fetched again.

- `RoomRequest::Missed { room, after }`: the server answers with
  `RoomEvent::Missed { room, turns }`, a list of `{ seq, at, millis, size
  }` for the voice messages after `after`.
- `RoomRequest::FetchTurn { room, seq }`: the server sends the voice
  message's note and packets on the reliable stream, never as datagrams,
  as `RoomEvent::Turn { room, seq, note, frames }`.

A voice message is downloaded only when it is played, which saves phone
data. Fetching all of them on Wi-Fi can come later as an option.

### Keys

Today a device keeps the keys of its room's current epoch and the two
before it. A busy channel can pass more epochs than that in a day, so
audio keys are kept by time instead: every epoch younger than the window,
deleted after it. Someone who steals a device can then hear at most what
was sent within the server's window, 24 hours by default. A device that
joined after a voice message cannot play it: that is the MLS rule.

The same applies to text with its own, longer window (option 1 above).
With voice storage set to none, keys go back to the current epoch and
the two before it, as today.

### Opening a stored voice message

Two checks made for live audio do not fit a voice message that is old on
purpose:

- **Replay:** live audio refuses packets already seen. Stored voice
  messages open through a separate history path that still
  authenticates every packet and its binding to the voice message, but
  neither checks nor raises the live replay counters.
- **Freshness:** a live talk note must be recent. A stored voice
  message's note is checked against its own signed time instead, which
  must fall within the window. The app says that time ("Kim, 3 hours
  ago"), never the server's, so the server cannot pass an old voice
  message off as a new one.

### Played by hand

Missed voice messages never play on their own. They wait in the
conversation's history list, marked missed, until played. On reconnect,
the app plays the `missed` sound and says "4 missed: 2 in General, 2 from
Kim", and the conversations list says "General, 2 missed". Playing them
is described under [History on the device](#history-on-the-device).

Voice messages not heard because of Solo, Busy or a held contact are
marked missed too, so nothing is lost for good. Played ones are marked on
the account's devices through the vault, not told to anyone: there are
no read receipts.

### What the server learns

Nothing about the audio itself. Beyond what it sees today (who talks
where, when and for how long), it learns which device fetched which
voice message. That is close to a read receipt, seen by the server only.

### Cost

About 45 KB per 10 seconds of voice. For a community of 50 people with
500 voice messages a day, that is about 22 MB for 24 hours. For a busy
server with 20,000 voice messages a day, it is about 900 MB. Thirty days
of voice would be 30 times that, which is why voice gets the short
window.

## History on the device

Each device keeps its own history of every conversation: voice and text
messages, heard live or caught up, sent and received. It is what the
history list shows, and it outlasts the server's window. A voice message
kept 24 hours on the server stays in the device's history until the
device's own limit pushes it out.

### What is kept

- **Voice:** each voice message's Opus packets, about 30 KB for 10
  seconds, with who, when, how long, and whether it was heard. Your own
  are kept as recorded.
- **Text:** each message as received or sent.
- **Where:** in the device's key store, sealed with the device's own
  local key (as Echo recordings are today), never with the room's keys.
  Room keys can then be deleted on schedule, while the device's history
  stays readable on that device only.

### Limits

How much a device keeps is the last level of
[Storage and retention](#storage-and-retention): a number of messages
and of voice messages per conversation, a size, an age, or nothing.
Besides that:

- **Clear history**, for one conversation or all, is in the history
  list's context menu and in Settings. Logging out for good deletes the
  history with the keys.
- With device history set to none, the list shows only this session's
  items and what the server still holds.

A stolen, unlocked device gives up its history. That is the price of
keeping one, and why the limits and the off switch exist. History is not
synced between devices: each keeps what it heard or caught up on.

### The history list (screen reader first)

- It is below the conversations list, and Tab reaches it. It has one
  line per item, oldest at the top, newest at the bottom, where the list
  opens:
  - "Kim, 14:02, voice, 8 seconds, missed"
  - "You, 14:03, voice, 3 seconds"
  - "Kim, 14:05: on my way"
- A text item's line is the message, so the screen reader has already
  read it. **Enter** on it starts a reply, which names that message.
  **Enter** on a voice item plays it, and **Escape** stops.
- A reply's line says what it answers, before its own text: "Kim, 14:06,
  replying to Sam, "where are you": on my way". **Ctrl+O** on a reply
  goes to the message it answers.
- **Ctrl+P** plays the next missed voice message in the selected
  conversation, from anywhere in the window. **Ctrl+Shift+P** plays the
  last played one again.
- Playing a voice message marks it heard. Playback goes on to the next
  missed one in the same conversation after a short pause, and stops at
  the end.
- Live talking always comes first: playback pauses for it and carries on
  after.
- The context menu (Applications key or Shift+F10) has: play, reply in
  text, reply by talking, copy text, mark unheard, delete from this
  device, and clear the conversation's history.
- Items from the server not fetched yet show as "not downloaded". Enter
  downloads and plays them.

The terminal client gets `history [NAME]`, `missed`, and `play [NAME]`.

## Storage and retention

### Who stores

Each person's own server stores history for its own users. A server
keeps one copy of a conversation's items for all of its users in it, and
gives each of them only what their own settings allow. Today there is one
server, so that is one copy per room. Once servers talk to each other, a
server with users in a conversation hosted elsewhere records what it
relays to them, and no server holds history for people who are not its
users. Each person's history is then kept, and deleted, by an operator
they chose.

Message keys are not backed up to the server: history reads only on
devices that were in the conversation at the time. That keeps forward
secrecy, at the cost of history on a brand new device.

### How much

Text and voice are set apart, each as a number of items per conversation
and an age, whichever is reached first. Every level can only lower what
the one above allows, and every level can choose **none**: nothing kept,
only what arrives live, as on IRC.

1. **The server** (`[history]` in the configuration). The most it keeps:
   `text_days = 30`, `text_per_conversation = 10000`, `voice_hours = 24`,
   `voice_per_conversation = 50`, and `voice_total_mb`, a disk cap.
   Zero is none: a server with both at zero stores nothing and is live
   only.
2. **The conversation.** A channel's admins and owners set it in the
   signed channel rules. In a private conversation either person can
   lower it, and the lower setting holds for both.
3. **The person.** "Keep for me", in the account's settings (the vault)
   and told to the person's own server: how much of the conversations'
   history their server keeps for them. A server keeps an item as long
   as any of its users in the conversation still wants it, and never
   gives anyone more than they chose.
4. **The device.** How much each device keeps in its own history: by
   default up to 10,000 messages and 1,000 voice messages per
   conversation, and 200 MB in all, oldest voice first. Like the others,
   it can be none.

The apps show the setting that applies ("General keeps text 7 days,
voice none"), so nobody has to work out the levels. Server and
conversation settings are announced when they change.

## Announcements

### From the server's admins, to everyone

A server admin can send a message to every user: maintenance tonight, a
new policy, a lost-and-found. It comes from the server, not from a person
in a conversation, so it is not end-to-end encrypted: the server is its
sender and knows it. The apps say so ("Announcement from example.org:
...").

- **Sending:** from the command line (`heimdall-server announce "TEXT"`),
  from the server's web admin page, or from the desktop app by an admin
  (Admin, Announce).
- **Wire:** `ServerMessage::Announcement { id, at, text }`, sent live to
  every connection, and kept for users who are offline until they next
  log in or the announcement expires: 7 days by default
  (`[announcements] keep_days`). At most 2,000 characters.
- **In the apps:** the `announcement` sound, then the text read aloud,
  even with Solo on: announcements are rare and meant for everyone. They
  appear in a Server item at the top of the conversations list, with
  their own history.

### The message of the day

The server's operator sets a message of the day: rules, contact details,
what the server is for. It is in the configuration (`[server] motd`, or
`motd_file` for a longer one) or set from the web admin page, and sent in
`Welcome` at login.

The apps read it at login only when it has changed since the last time,
so it does not repeat every day. Help, Message of the day reads it
again. The terminal clients print it at login when changed, and `server
motd` shows it. Each device remembers the last one it showed (a hash of
it, in its own encrypted history file), so a device that keeps nothing
between sessions shows it at every login.

### A channel's welcome message

A channel's staff can pin a welcome message to their channel: what it is
for, and its rules. Unlike the two above, it is end-to-end encrypted, as
any channel message is, and signed by a staff member, so members know
the staff wrote it. It is kept whatever the channel's retention, until
the staff change or remove it.

Members hear it when they join the channel, and when it changes. The
channel's context menu has "Welcome message" to read it again.

### Only for those who may

Every staff command in this proposal (announcing, the message of the
day, channel nudges, pinning a welcome message and removing messages) is
offered only to people who may use it: the Admin menu only to server
staff, channel commands only on channels where the account is staff, and
the terminal client's help likewise. Rights given or taken while logged
in show at once (`ServerMessage::AdminChanged`, and the channel list's
staff level).

## Mute

Both features need a way to quiet someone: a per-conversation **Mute**
for messages and nudges. A muted conversation's messages are still
received and kept, but play no sound and are not spoken. Mute is kept in
the encrypted vault, so it applies to every device of the account.

## Libraries

Built from libraries already in use wherever possible, plus a few new
ones. In the protocol:

- **openmls** (in use): the per-epoch text and audio keys are its
  exporter secrets.
- **sframe** (in use): sealing notes and audio.
- **uuid** (new, version 7): message ids, random and in time order.

The apps and the server use the libraries they already have for the
history list, speech, the device's history database, playing stored
voice messages, rate limits and the web admin page. New ones are a time
library for local times and friendly ages ("14:02", "3 hours ago"), and
later an Ogg library for saving a voice message as a standard .opus file.

Written by hand only where a library would be larger than the code: the
padding of text to 256-byte steps, and the sweeps (a timer and a
delete).

## Order of work

1. **Nudges and announcements.** Small: the nudge note and its limits,
   channel nudges for staff, server announcements, the message of the
   day, and their sounds.
2. **Device history and live text messages.** The history list, the
   device's own history of voice and text (with its limits), and the text
   note kind, sending and receiving. Useful on its own: voice messages
   heard live can be played again.
3. **Stored history and catch-up.** The new room messages, server
   storage, the `[history]` settings and the retention levels, sequence
   numbers, and per-epoch text keys.
4. **Missed voice.** Recording, `Missed` and `FetchTurn`, keys kept by
   time, the history path, and missed voice messages in the history list.
   Much of it is shared with phase 3.
5. **Moderation, mute and welcome messages.** Removing messages and
   voice messages, muting conversations, and channels' pinned welcome
   messages.

## Decisions

- Text and voice: text kept on the server for 30 days and voice for 24
  hours (at most 50 voice messages per conversation) by default. Every
  level (server, conversation, person and device) can keep less, down to
  none, as on IRC.
- Each person's own server stores for its users. Message keys are not
  backed up to the server.
- Devices keep a text key per epoch for the storage window (option 1),
  so stored text stays readable after time offline.
- Missed voice is played by hand, from the history list.
- Each device keeps its own history of voice and text.
- Every incoming message is read aloud by default. Solo narrows it, and
  it can be turned off per conversation or for all.
- Nudges: contacts, and whole channels by their staff.
- Announcements from server admins to everyone, a message of the day,
  and channel welcome messages.

No questions are open.

## As built

What changed from the proposal above. The [wire protocol](../protocol.md)
lists every message as built.

- **Nudges** are their own room request (`RoomRequest::Nudge`, answered
  to the room as `RoomEvent::Nudged`), not a posted note, so the server
  can check a channel nudge's staff signature and its one-a-minute limit
  without reading it. Any staff level may nudge a channel. The server's
  limit of one nudge every 5 seconds is per account, across all its
  connections, not per connection.
- **Deleting a stored item** is one request, `RoomRequest::Remove { room,
  seq, admin, token }`, for text and voice alike. Deleting your own
  message is proved with a token only the sending device can make: the
  server keeps its hash (`owner`, sent with the message or with
  `TalkStart`), not who sent the message (see
  [Deleting stored items](../encryption.md#deleting-stored-items)). So
  another device of the same account cannot delete it for everyone; it
  can still delete it from itself.
- **The text note** holds `id`, `body`, `reply_to` and the sender's time,
  `at`.
- **Missed voice** lists carry each voice message's epoch and sealed
  note too (`TurnInfo { seq, at, millis, size, epoch, note }`), and
  `RoomEvent::Turn` carries the epoch. A stored voice message keeps at
  most 640 KiB of packets (`MAX_STORED_TURN`). Answers carry `more` when
  there are others after the last. A server's `[history]` also has
  `voice_total_mb` and `text_total_mb`, each 1,024 by default.
- **A channel's welcome message** is sealed with the channel's keys. The
  signed rules hold only its hash (`Policy.welcome`), and members seal it
  again as the group changes. Admins and owners set it. Someone joining
  hears it once it reaches them, and Channel info reads it again. See
  [Welcome messages](../encryption.md#welcome-messages). Invite-only
  channels came with it.
- **Each person's "keep" setting** only limits what that person is given
  of stored history. The conversation's own setting decides what is
  stored.
- **Contact conversations' settings**: each person's choice is stored
  with their account and the room, so it links them to it (see the
  [privacy design](../privacy.md)). The shorter of the two counts.
- **Mute and read aloud, per conversation**: both are kept in the vault,
  so every device of the account follows them. Mute notifications makes
  a conversation's messages and nudges silent: no sound, nothing spoken
  and no nudge shown. They are still kept. A separate Mute voice stops
  its voices being played. "Read aloud" is on, off, or follows the app's
  own setting (Settings, Speech, "Read messages aloud as they arrive", on
  by default). In the desktop app they are in the Conversations menu:
  Mute notifications (Ctrl+Shift+U) and Mute voice. In the terminal
  clients they are `channel mute`, `channel unmute` and `channel read
  on|off|default`, and the same under `contact`. The terminal clients do
  not print a muted or not-read conversation's messages as they come in
  either; its history shows them.
- **The device's own history limits** are settings on each computer:
  Settings, History in the desktop app, and `settings set
  history-messages`, `history-turns` and `history-megabytes` in the
  terminal clients. The defaults stay 10,000 messages and 1,000 voice
  messages per conversation, and 200 MB in all. The Options menu became
  File, Settings (this computer) and File, Account (every device).
- **Replies** (`reply_to`): a message can answer another message or a
  voice message, and says which, by that item's id, inside the sealed
  message. Nothing new is sent or stored beside it, and the padding hides
  the few bytes more, so the server cannot tell a reply from any other
  message, or what it answers. Each device looks the id up in its own
  history of the same conversation, and the reply reads with a short
  lead-in: "Kim in Lobby, replying to Sam, "where are you": on my way",
  quoting at most the first 60 characters of the original. For a voice
  message it says "voice, 8 seconds".
  - If the original was deleted, the reply reads "replying to a deleted
    message", and replies already shown change to say so when the
    deletion arrives.
  - If this device never had the original (it joined later, or its
    history limits dropped it), the reply reads "replying to a message
    this computer does not have".
  - Replies caught up on from stored history read the same.
  - A reply to an item that is gone from the sender's device by the time
    it is sent goes as a message of its own, and the sender is told.
  - In the desktop app, Enter on an item in the history list (or Reply
    in its menu) writes a reply to it, and Ctrl+O on a reply goes to the
    original (Go to the original). In the terminal clients, `history`
    numbers the items, `history reply N TEXT` answers item N (`history
    reply last TEXT` the newest from someone else), and `history original
    N` shows what item N answers. The full-screen terminal app has the
    same keys as the desktop app: Enter and Ctrl+O in the history.
    Scripts send a reply with `SendMessage`'s `reply_to`, the item's
    number on that computer.
