# Proposal: text messages and nudges

Status: proposal, not built. Heimdall is unreleased, so this stays
protocol version 1.

## What it adds

- **Text messages** in every conversation: to a contact (a private
  message) and in channels. End-to-end encrypted like audio. The server
  stores them, sealed, for a limited time, so a device that was offline
  catches up.
- **Nudges**: a short "Kim nudged you" alert to get a contact's attention
  before talking, with its own sound. Live only, never stored.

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

- Each conversation gets a **message history**: a list below the
  conversations list, one line per message, such as "Kim, 14:02: on my
  way". The newest goes at the bottom, and Home and End move through it.
  Tab reaches it from the list.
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

These are added to the sound packs: `message` (received), `message_sent`
and `nudge`.

## Mute

Both features need a way to quiet someone: a per-conversation **Mute** for
messages and nudges. A muted conversation's messages are still received
and kept, but play no sound and are not spoken. Mute is kept in the
encrypted vault, so it applies to every device of the account.

## Order of work

1. **Nudges.** Small: a note kind, a sound, a key, and the server rate
   limit.
2. **Live text messages, without server storage.** The note kind, the
   history list, sending and receiving, and history kept on each device
   only.
3. **Stored history and catch-up.** The new room messages, server storage
   and retention, sequence numbers, and per-epoch text keys.
4. **Moderation and mute.** Removing messages, and muting conversations.

## Questions to decide

1. Server-stored history (recommended, 30 days by default) or live-only
   messages?
2. If stored: keep per-epoch text keys so offline devices can read
   everything (option 1), or accept undecryptable gaps (option 2)?
3. Nudges in channels: never, admins only, or anyone, rate limited?
4. Should incoming messages be read aloud by default only for the selected
   conversation (recommended), or always?
