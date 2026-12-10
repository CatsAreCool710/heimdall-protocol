# Proposal: text messages, missed voice and nudges

Status: proposal, not built. The mixed option is the one proposed: text
kept for 30 days, voice for 24 hours. Heimdall is unreleased, so this stays
protocol version 1.

## What it adds

- **Text messages** in every conversation: to a contact (a private
  message) and in channels. End-to-end encrypted like audio. The server
  stores them, sealed, for a limited time, so a device that was offline
  catches up.
- **Missed voice**: talk turns kept for a short time (24 hours, at most
  the last 50 per conversation, by default), so a device that was offline
  can play what it missed. The server keeps them sealed and cannot listen.
- **Nudges**: a short "Kim nudged you" alert to get a contact's attention
  before talking, with its own sound. Live only, never stored.

In short: text is cheap and kept for weeks, voice is large and kept for a
day, and each server's operator sets the most for both.

Both fit the model the apps already use. Each conversation already has an
MLS group and a room, and the apps already post sealed, signed notes there
(presence, the talk note). A message or a nudge is one more kind of note.
The server sees what it already sees for audio: who posts in which room,
and when. It never sees the text.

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

- **Contacts only.** A nudge to a whole channel is too easily abused. In a
  channel, an admin could nudge everyone, but I'd leave that out at first.
- **Status:** with your status set to Busy, a nudge is said but makes no
  sound.
- **Rate:** the receiving app ignores a second nudge from the same person
  within 15 seconds, and the server refuses more than one per 5 seconds per
  connection. A contact can also be muted (see Mute below).

Keys: Ctrl+G nudges the selected contact (G for get attention). The
terminal client gets a `nudge [NAME]` command.

## Text messages

### On the wire

A message is a note, `Note::Text`, sealed and signed like the others. It
carries:

- `id`: 16 random bytes, so a copy delivered twice shows once;
- `body`: the text, at most 2,000 characters;
- `reply_to` (optional): the id of the message it answers.

Before sealing, the note is padded to a multiple of 256 bytes, so the
server learns only a rough length.

Three new room messages carry it:

- `RoomRequest::Message { room, data }`: post a sealed message. The server
  stores it with the room, a sequence number and the time, and sends it
  to the room's connections.
- `RoomEvent::Message { room, seq, at, data }`: a message, live or from
  history.
- `RoomRequest::History { room, after: seq, limit }`: what came after the
  last message this device has. The server sends the stored messages, at
  most 200 at a time, oldest first.

Each device remembers the highest `seq` it has read per room, and asks for
what came after it when the room opens. That is how an offline device
catches up.

### Storage and forward secrecy

The server keeps a room's messages for 30 days (`[messages] keep_days`,
which an operator can lower or set to 0 for live-only), and at most 10,000
per room. Deleting a room deletes its messages.

Catching up after a long time offline needs the old encryption keys, and
devices keep keys for only the current epoch and the two before it. Two
choices:

1. **Keep a text key per epoch for 30 days** (an MLS exporter secret,
   labelled for text only, kept in the key store and deleted after 30
   days). Offline devices can read everything still stored. Someone who
   steals a device's key database can read 30 days of stored messages: the
   same window as the server's storage, and only for text, never audio.
2. **No extra keys.** Messages from epochs a device no longer has show as
   "A message that could not be decrypted (it was sent before your keys
   changed)". This is simpler and has stronger forward secrecy, but it
   loses messages after membership changes, which in a busy channel
   happen often.

I recommend option 1, documented in `encryption.md` as a limit.

A device that joins a conversation reads only messages sent after it
joined. That's the MLS rule, and it keeps new members out of old history.

### What the server learns, and does not

- It learns who posts in which room, when, and about how long a message
  is (in 256-byte steps).
- It learns how many messages each room has.
- It does **not** learn the text, who it replies to, or whether it was
  read.

There are no typing indicators and no read receipts, since both leak more
activity. They could come later as options that are off by default.

### Moderation

Channel bans already keep banned accounts out of the room, so they cannot
post. In addition, a channel admin can remove a message: `RoomRequest::
RemoveMessage { room, seq, admin }`, signed with the channel admin key over
the connection's challenge, as kick and ban are. The server deletes its
copy and tells the room's connections, and apps remove it from what they
show. A member can remove their own messages the same way, signed with
their device key.

Server operators can delete a room's messages from the command line
(`heimdall-server room purge`) but cannot read them.

Limits per account: 30 messages a minute, and the existing 1 MiB message
size cap.

### In the desktop app (screen reader first)

- Each conversation gets a **history list** of text and voice together
  (see "History on the device" below), such as "Kim, 14:02: on my way".
- **Ctrl+M** writes a message to the selected conversation: one text field,
  where Enter sends and Escape cancels.
- **Incoming messages** play the `message` sound. They are spoken ("Kim in
  General: on my way") when the conversation is selected, and otherwise
  only announced as "New message from Kim in General". Ctrl+Shift+R reads
  the newest unread message.
- **Unread counts** appear in the conversations list ("General, 2 online,
  3 unread").
- **Options** gets "Read incoming messages aloud" with three choices:
  always, only for the selected conversation, or never.
- **Text and talk:** sending a message never interrupts a talk turn, and an
  incoming message's sound is mixed over voice like the other sounds.

The terminal client gets `msg TEXT` for the chosen conversation, `msg NAME
TEXT`, and `history [NAME]`, and prints incoming messages as lines.

### New sounds

These are added to the sound packs: `message` (received), `message_sent`,
`nudge` and `missed` (missed voice waiting, on reconnect).

## Missed voice

### Recording

Talk turns are already sealed on the talker's device, bound to the turn
(see "Turns" in `encryption.md`). While relaying a turn, the server also
appends each sealed frame to a recording. When the turn ends it stores:

- the room, a sequence number and the time;
- the sealed talk note that announced the turn (who is talking, signed by
  their device);
- the sealed frames, with their numbers.

That is about 45 KB for a 10-second turn (24 kbit/s Opus plus the
encryption overhead). Frames lost on the way up are missing from the
recording too; over QUIC that is rare, and the decoder covers small gaps
as it does live.

A turn is not stored when the room's rules or the talker say not to (see
Settings), or when it is shorter than half a second (a stray key press).

### Keeping and deleting

- A sweep every minute deletes turns older than the window (24 hours by
  default) and beyond the newest 50 of each conversation.
- A server-wide disk cap drops the oldest turns first.
- At most that is about 2.5 MB per conversation.
- Deleting a room deletes its turns; an admin removing a turn works as for
  text messages (`RemoveMessage`).

### Catching up

Each device remembers the last turn it heard in each room. Turns heard
live count, so they are never fetched again.

- `RoomRequest::Missed { room, after }`: the server answers with
  `RoomEvent::Missed { room, turns }`, a list of `{ seq, at, millis, size }`
  for the turns after `after`.
- `RoomRequest::FetchTurn { room, seq }`: the server sends the turn's note
  and frames on the reliable stream (never as datagrams), as
  `RoomEvent::Turn { room, seq, note, frames }`.

A turn is downloaded only when it is played, which saves phone data.
Fetching all of them on Wi-Fi can come later as an option.

### Keys

Today a device keeps the keys of its room's current epoch and the two
before it. A busy channel can pass more epochs than that in a day, so
audio keys are kept by time instead: every epoch younger than the window,
deleted after it. Someone who steals a device can then hear at most the
last 24 hours, the same window the server keeps. A device that joined
after a turn cannot play it: that is the MLS rule.

The same applies to text with its own, longer window (option 1 above).

### Opening a stored turn

Two checks made for live audio do not fit a turn that is old on purpose:

- **Replay:** live audio refuses frames already seen. Stored turns open
  through a separate history path that still authenticates every frame
  and its turn binding, but neither checks nor raises the live replay
  counters.
- **Freshness:** a live talk note must be recent. A stored turn's note
  is checked against its own signed time instead, which must fall within
  the window. The app says that time ("Kim, 3 hours ago"), never the
  server's, so the server cannot pass an old turn off as a new one.

### Played by hand

Missed turns never play on their own: they wait in the conversation's
history list, marked missed, until played. On reconnect the
app plays the `missed` sound and says "4 missed: 2 in General, 2 from
Kim"; the conversations list says "General, 2 missed". Playing them is
described under "History on the device".

Turns not heard because of Solo, Busy or a held contact are marked missed
too, so nothing is lost for good. Played turns are marked on the
account's devices through the vault, not told to anyone: there are no
read receipts.

### Settings

- **Server**, a `[history]` section: `voice_hours` (24 by default; 0
  turns missed voice off), `voice_turns_per_conversation` (50) and
  `voice_total_mb` (a disk cap). The text settings go there too:
  `text_days` and `text_per_conversation`.
- **Channel admins:** a shorter window, or none, in the signed channel
  rules; never longer than the server allows.
- **Private conversations:** the shorter of the two people's settings.
- **Per person:** "Don't keep my voice", sent with each turn's start. An
  honest server obeys it. A dishonest one could keep the sealed copy, but
  could still never play it, and the keys are gone after the window.

### What the server learns

Nothing about the audio itself. Beyond what it sees today (who talks
where, when and for how long), it learns which device fetched which turn,
which is close to a read receipt, seen by the server only.

### Cost

About 45 KB per 10-second turn. For a community of 50 people with 500
turns a day, about 22 MB for 24 hours; for a busy server with 20,000
turns a day, about 900 MB. Thirty days of voice would be 30 times that,
which is why voice gets the short window.

## History on the device

Each device keeps its own history of every conversation:
voice turns and text messages, heard live or caught up, sent and
received. It is what the history list shows, and it outlasts the
server's window: a turn kept 24 hours on the server stays in the device's
history until the device's own limit pushes it out.

### What is kept

- **Voice:** each turn's Opus frames, about 30 KB for a 10-second turn,
  with who, when, how long, and whether it was heard. Your own turns are
  kept as recorded.
- **Text:** each message as received or sent.
- **Where:** in the device's key store, sealed with the device's own local
  key (as Echo recordings are today), never with the room's keys. Room
  keys can then be deleted on schedule, while the device's history stays
  readable on that device only.

### Limits

- A size limit, 200 MB by default (about 6,000 ten-second turns), set in
  Options. When it is reached the oldest voice goes first; text, being
  tiny, is kept unless the age limit removes it.
- An age limit, off by default, for people who want history gone after
  a week or a month.
- **Clear history**, for one conversation or all, in the history list's
  context menu and in Options. Logging out for good deletes it with the
  keys.
- "Keep history on this device" can be turned off altogether: then only
  what the server still holds can be played.

A stolen, unlocked device gives up its history: that is the price of
keeping one, and why the limits and the off switch exist. History is
not synced between devices: each keeps what it heard or caught up on.

### The history list (screen reader first)

- Below the conversations list; Tab reaches it. One line per item, oldest
  at the top, newest at the bottom, where the list opens:
  - "Kim, 14:02, voice, 8 seconds, missed"
  - "You, 14:03, voice, 3 seconds"
  - "Kim, 14:05: on my way"
- **Enter** plays a voice item or reads a text item. **Escape** stops.
- **Ctrl+P** plays the next missed turn in the selected conversation,
  from anywhere in the window; **Ctrl+Shift+P** plays the last played one
  again.
- Playing a turn marks it heard. Playback goes on to the next missed turn
  in the same conversation after a short pause, and stops at the end.
- Live talk always comes first: playback pauses for it and carries on
  after.
- The context menu (Applications key or Shift+F10): play, reply by
  talking, copy text, mark unheard, delete from this device, clear the
  conversation's history.
- Items from the server not fetched yet show as "not downloaded"; Enter
  downloads and plays them.

The terminal client gets `history [NAME]`, `missed`, and `play [NAME]`.

## Federation

Following XMPP rather than Matrix: once servers talk to each other, each
person's own server stores text and missed voice for its own users. A
server never holds history for people who are not its users, each
person's retention is set by an operator they chose, and deleting happens
on servers they trust. Each server records the turns its users missed as
it relays them.

Message keys are not backed up to the server (Matrix's key backup):
history reads only on devices that were in the conversation at the time,
for the window. That keeps forward secrecy, at the cost of history on a
brand new device.

## Mute

Both features need a way to quiet someone: a per-conversation **Mute** for
messages and nudges. A muted conversation's messages are still received
and kept, but play no sound and are not spoken. Mute is kept in the
encrypted vault, so it applies to every device of the account.

## Order of work

1. **Nudges.** Small: a note kind, a sound, a key, and the server rate
   limit.
2. **Device history and live text messages.** The history list, the
   device's own history of voice and text (with its limits), and the text
   note kind, sending and receiving. Useful on its own: turns heard live
   can be played again.
3. **Stored history and catch-up.** The new room messages, server storage
   and retention, sequence numbers, and per-epoch text keys.
4. **Missed voice.** Recording, the `[history]` voice settings, `Missed`
   and `FetchTurn`, keys kept by time, the history path, and missed turns
   in the history list. Much of it is shared with phase 3.
5. **Moderation and mute.** Removing messages and turns, and muting
   conversations.

## Questions to decide

1. Server-stored history (recommended, 30 days by default) or live-only
   messages?
2. If stored: keep per-epoch text keys so offline devices can read
   everything (option 1), or accept undecryptable gaps (option 2)?
3. Nudges in channels: never, admins only, or anyone, rate limited?
4. Should incoming messages be read aloud by default only for the selected
   conversation (recommended), or always?

Decided:

- Text and voice: the mixed option, text kept on the server for 30 days
  and voice for 24 hours (at most 50 turns per conversation), the most
  set by each server's operator.
- Missed voice is played by hand, from the history list.
- Each device keeps its own history of voice and text.
