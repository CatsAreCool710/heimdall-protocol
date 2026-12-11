# Proposal: abuse reports, blocking and admin actions

Status: proposed, questions decided (see "Decided by the owner").
Nothing here is built. Heimdall is unreleased and very experimental, so
this stays protocol version 1, with no compatibility shims, and none of
it has been independently reviewed or audited.

## What it adds

Today someone who is harassed on Heimdall can mute a conversation, remove
a contact, or ask a channel admin to ban the person. They cannot tell
their server's admins, and the admins have nothing to go on: the server
cannot read conversations, by design. This proposal adds:

- **Reports**: a participant chooses to show their server's admins what
they received, from the history list or from a person or channel. The
app shows exactly what will be sent; they can trim it and add a note.
- **Admin tools**: a report queue in `heimdall-server`, a few new actions
on accounts (a warning, a suspension for a time, keeping someone out of
public channels), and a log of what admins did.
- **Block and mute a person**, beside the existing per-conversation mute.
- **Reports to a channel's admins** about their channel, if the reporter
chooses.
- **Plain words about deniability**: voice is deniable; text and notes
are signed, as in other MLS apps, and the docs say so (see "The
deniability gap").

Across servers, reports follow `proposals/federation.md`, "Reports across
servers", and this proposal fills in the parts that one leaves to it.

## Goals and non-goals

Goals:

- Someone who receives abuse can show it to people who can act, in a few
keystrokes, with a screen reader, and knowing exactly what they show.
- Admins can act on accounts and servers quickly, and can tell a pattern
from a one-off and a real report from a false one.
- Nothing in reporting gives admins, servers or anyone else a way into
conversations that a participant did not choose to open.
- Nothing lets a recipient prove to a third party who sent something.
- The person reported never learns who reported them from Heimdall.

Non-goals:

- **No proof.** A report is a claim. Admins weigh it; they cannot verify
it, and Heimdall does not pretend they can.
- **No scanning** of content, on the server or on devices, and no
automatic action from counts of reports.
- **No admin or escrow keys, no silent copies.** Admins see only what a
participant sends them.
- **No acting on content.** Admins act on accounts and servers; channel
admins keep their bans and message removal; users keep block and mute.
- **No central service.** Reports go to the reporter's own server, never
to the Heimdall project or any third party.

### Where the line sits, compared

| | What a report carries | Who sees it | What admins act on |
|---|---|---|---|
| **Mastodon** | Chosen posts and a comment. | The reporter's server; forwarded to the remote server only if the reporter asks, showing the reporting server, not the person. | Accounts (warn, limit, freeze, suspend) and domains (limit, suspend, blocklists). Admins can read posts anyway: they are not end-to-end encrypted. |
| **Matrix** | An event, room or user id and a reason (`/report` endpoints, room reports in v1.13, user reports in v1.14). For an encrypted room the server holds only ciphertext. | The reporter's homeserver admins. | Accounts (suspension since v1.18), rooms, and servers through server ACLs (`m.room.server_acl`) and shared policy lists (`m.policy.rule.*`), often run by moderation bots that join rooms as members. |
| **Signal** | "Report spam" on a message request sends the sender's number and a message id, not the content. | Signal. | Accounts (spam). |
| **WhatsApp** | Up to the five latest messages from the reported person or group, decrypted on the reporter's phone, and call details. | WhatsApp. | Accounts. |
| **Heimdall** | What the reporter picks and sees: text as their device read it, voice turns if they include them, a note. Plaintext only, never signatures or keys. | The reporter's own server's admins; optionally the channel's admins; forwarded to another server without the reporter's name unless they choose. | Accounts and servers. Channel admins act in their channel; users block and mute. |

Heimdall sits closest to WhatsApp in what a report carries (the reporter
decrypts and shares) and to Mastodon in where it goes (the reporter's own
server, forwarded without their name). It differs from both in letting
the reporter choose every item and see the exact report first, and from
WhatsApp and Matrix in having no central operator or moderation bot.
Admins may still join a public channel as anyone can; they show up in it
like any member and hear only what members hear.

## Decisions

Already made by the owner:

- **Keep deniability where Heimdall has it, and add no proof**: no
message franking, no per-turn voice signatures, nothing added that lets
a recipient prove to a third party who sent something. Text and notes
stay signed as in other MLS apps (decided 2026-12-10; see "The
deniability gap").
- **A report is a participant voluntarily sharing what they received.**
The app shows exactly what will be sent; they can trim it and add an
optional note. It goes to their own server's admins. The person
reported is never told who reported them. Across servers it is
forwarded to the reported person's server without the reporter's name
unless the reporter chooses to include it.
- **Reports are claims that admins weigh, not proofs.** Admins weigh
several reporters, the reporter's own standing, and patterns over
time. Reports are rate-limited, and filing false reports is itself
actionable.
- **Admins act on accounts and servers, never on content**: disable or
suspend, keep out of public channels, block domains or servers. Channel
admins keep bans. Users keep block and mute.
- **Never**: scanning, admin keys or escrow, silent copies.
- **Unreleased**: protocol version stays 1, no compatibility shims. Use
libraries rather than hand-rolling anything.

## What exists today

From the code as it stands:

- **Server admins** (`AdminRequest` in `heimdall-proto`, `admin.rs` in the
server): sign-ups, approving and rejecting requests, disabling and
enabling accounts (a disabled account's sessions end at once, with "An
admin disabled your account."), announcements to everyone, the message
of the day. `heimdall-server user disable`, `enable`, `delete`,
`make-admin`, `remove-admin`; `channel delete`, `reset`, `purge`;
`room purge`. The web page `/admin` covers sign-ups and accounts; the
desktop app has an Admin menu for the same.
- **Admin actions are logged** only as `tracing` lines at info level
("admin = sam: Disabled kim."). There is no audit table.
- **Channel moderation** (`moderation.rs`): rosters of admins and signed
rules with bans by full address and domain rules, enforced by the
server (it refuses to open the channel, and sends `Banned`) and by
members (they take banned devices out of the MLS group and hold audio
and text while one is there). Channel admins kick, take the floor,
delete stored items, nudge the channel and move it to a new key.
- **Mute** is per conversation (`ConversationPrefs.muted`, kept in the
vault): its messages and nudges make no sound and are not spoken. Voice
still plays.
- **Removing a contact** closes the room; the other person's app drops
the contact. The vault remembers removed contacts' keys (up to 500), so
adding them back warns if their keys changed.
- **No block** of a person exists, and no per-person mute in channels.
- **No reports.** The discovery document's `contact` field (from
`federation.md`) is the only pointer to an operator.

## Reporting, in the apps

A report can start from four places. The flow is the same; only what is
listed differs.

| Start from | What is listed to send | Who it is about |
|---|---|---|
| A text message in the history list | That message, and up to 10 items before it in the conversation | Its sender |
| A voice turn in the history list | That turn, with its recording if it is on the device, and up to 10 items before it | Its talker |
| A person (a contact, or a member in a channel's Who list) | Their latest 10 items in conversations you share, none ticked | That person |
| A channel in the conversations list | Its name, its welcome message if you have it, and its latest 10 items, none ticked | The channel |

What is ticked at first, for a message or a turn: the chosen item, and up
to 4 earlier items from the same person in the same conversation within
24 hours, as WhatsApp sends five. Items from anyone else, the reporter
included, are listed but not ticked: other people did not ask to be in a
report. The reporter can tick or untick anything listed, and nothing not
listed can be sent.

You cannot report yourself, and Echo is not offered.

### Desktop app (screen reader first)

Reporting a message, step by step, with what the screen reader says:

1. In the history list, on "Kim, 14:05: get lost", press the Applications
 key (or Shift+F10). The context menu now ends with **Report Kim...**
 after "Clear this conversation's history". Its help text: "Show this to
 example.org's admins".
2. The dialog opens. Its title, read first: "Report Kim to example.org's
 admins". Then a line of text, read with the title: "Only what you tick
 below is sent, with your note. Kim is not told who reported."
3. In a contact conversation, one more line is read: "Kim may be able to
 tell it was you, since only you two are in this conversation." It is
 true, and the reporter should know before sending.
4. Focus starts on **What happened**, a choice: "What happened, combo
 box, Harassment or threats". Choices: Spam; Harassment or threats;
 Hate; Sexual content; Pretending to be someone else; Illegal; Something
 else. The first choice is the one most likely for where the report
 started: Spam for a person who is not a contact, Harassment otherwise.
5. Tab: **What will be sent**, a list of check boxes, one item per line,
 each read in full with its state: "Kim, 14:05: get lost, checked",
 "You, 14:04: stop it, not checked". Space ticks and unticks.
6. Tab: **Note for the admins (optional)**, a text field of up to 1,000
 characters. Enter adds a line; Tab leaves it.
7. Tab: check boxes, each only where it applies:
 - "Also send to General's admins": for an item or person in a channel
   (see "Reports to a channel's admins"). Not ticked.
 - "Let example.org pass this on to example.net's admins": when the
   person or channel is on another server. Ticked.
 - "Include my name if it is passed on": under the one above. Not
   ticked.
 - "Block Kim too": not ticked.
8. Tab: **Review...** and **Cancel**. Escape cancels anywhere.
9. **Review** shows the exact report in a read-only text field, focused,
 so the screen reader reads it line by line:

 ```
 To: the admins of example.org
 From: you, sam@example.org
 About: kim@example.org
 What happened: Harassment or threats
 In: your conversation with Kim
 2 items:
 Kim, 10 December 14:03: you'll regret it
 Kim, 10 December 14:05: get lost
 Your note: This has gone on for a week.
 Not passed on to other servers.
 ```

 Then **Send** and **Back**. Send is the default button. Back returns to
 the dialog with everything as it was.
10. After sending: the dialog closes, focus returns to the item, and the
  app says "Report sent to example.org's admins." If it fails: "The
  report was not sent: STATE THE REASON. It is kept as a draft; Report
  again to send it." Drafts are kept on the device, never on the server.

A voice turn adds one line to the list: "Kim, 14:02, voice, 8 seconds,
recording included, checked". Unticking it sends the line without the
audio. A turn whose audio is not on the device reads "recording not on
this computer" and offers **Download** beside it. Pressing Enter on a voice
line plays exactly the audio that would be sent; Escape stops.

A person: the Conversations menu and the context menus of the
conversations list and of a channel's Who list get **Report Kim...**. The
list of items starts with nothing ticked; a report with no items is
allowed (a person can be reported for who they are, such as a name that
pretends to be someone else).

A channel: the conversations list's context menu gets **Report
channel...** on a channel. The dialog's title is "Report the channel
General to example.org's admins". "Also send to General's admins" is not
offered: they are who is being reported.

**Reports you sent**: File, "Reports you sent..." lists them on this
device ("To example.org, about Kim, 10 December 14:06, received"), with
**Withdraw** for one the admins have not acted on yet. This is the only
place a report shows afterwards.

No new keyboard shortcut: reporting is rare, and a stray shortcut should
not start one. It is always the second-to-last item of its context menu,
so it is quick to find.

### Command line and terminal apps

The commands go in the existing groups (`heimdall-core` `commands.rs`),
in the CLI and the TUI's command line alike:

- `history report N [N ...]` reports items by the numbers `history`
shows, about their sender.
- `contact report [NAME]` reports a person, by name or address, also one
who is only a member of a channel.
- `channel report [in CHANNEL]` reports a channel.
- `contact block NAME`, `contact unblock NAME`, `contact blocked` (the
list).
- `channel mute person NAME [in CHANNEL]` and `channel unmute person
NAME`. The existing `channel mute` and `contact mute` stay as they are.
- `account reports` lists reports sent from this device;
`account reports withdraw N` withdraws one.

Each report command then asks, one question at a time, and `cancel` at
any prompt stops:

```
> history report 12
Reporting kim@example.org to example.org's admins. Kim is not told who reported.
Kim may be able to tell it was you, since only you two are in this conversation.
What happened? 1 spam, 2 harassment or threats, 3 hate, 4 sexual content,
5 pretending to be someone else, 6 illegal, 7 something else. [2]
> 2
What will be sent (type numbers to tick or untick, Enter when done):
1 [x] Kim, 14:03: you'll regret it
2 [ ] You, 14:04: stop it
3 [x] Kim, 14:05: get lost
>
Note for the admins (Enter for none):
> This has gone on for a week.
This will be sent:
To: the admins of example.org
... (the same text as the desktop app's Review)
Send it? yes or no
> yes
Report sent to example.org's admins.
```

For scripts, every answer can be given on the line instead, and only the
confirmation is asked: `history report 12 as harassment note This has
gone on for a week`. `--yes` is not offered: a report is always confirmed
by a person.

**TUI**: in the history pane, Ctrl+R on an item puts `history report N`
on the command line and runs it, so the questions appear in the activity
log and the command line, as they do for any command. Ctrl+R is free in
the TUI; in the desktop app Ctrl+Shift+R already reads the newest unread
message, so the desktop app does not take it.

## What a report contains, and how it is sent

### On the wire

One new account-connection message, on the device's existing QUIC or
WebSocket connection (TLS to the server). It is not end-to-end encrypted:
the reporter is deliberately showing it to the server's admins.

```rust
ClientMessage::Report { report: Report }       // answered with ReportSent or Error
ClientMessage::ReportWithdraw { id: String }   // answered with ReportWithdrawn or Error

pub struct Report {
  /// Made by the app (UUID v7), so sending twice files it once.
  pub id: String,
  pub about: ReportAbout,
  pub category: ReportCategory,
  /// Up to 1,000 characters.
  pub note: String,
  pub items: Vec<ReportedItem>,
  /// The reporter's choices about forwarding.
  pub forward: bool,
  pub forward_with_name: bool,
}

pub enum ReportAbout {
  Person { address: String },
  Channel { address: String },       // "General@example.org"
  PrivateChannel { room: String },   // an invite-only channel: room id only
}

pub enum ReportCategory {
  Spam, Harassment, Hate, Sexual, Impersonation, Illegal, Other,
}

pub struct ReportedItem {
  /// The room the item was in, if any: the server knows its accounts
  /// are in it already.
  pub room: Option<String>,
  /// The server's number for it, if it was stored: see below.
  pub seq: Option<u64>,
  /// Who sent it, as the reporter's device read it.
  pub from: String,
  /// When, by the sender's clock as the device read it.
  pub at: i64,
  pub kind: ReportedKind,
}

pub enum ReportedKind {
  Text { text: String },
  /// A voice turn: its length, and its audio as an Ogg Opus file if
  /// the reporter included it.
  Voice { millis: u32, audio: Option<Vec<u8>> },
  /// The channel's welcome message, for a channel report.
  Welcome { text: String },
}
```

- **Plaintext only.** No MLS messages, signatures, keys, SFrame frames,
turn ids or message ids. Nothing in it can be checked against the
sender's keys, so it proves nothing about who wrote what. Voice is
re-wrapped from the decoded Opus packets into a plain Ogg Opus file
(RFC 7845), which anyone could make.
- **`seq`** lets admins check one thing: whether the server did store a
sealed item in that room at that time, of about that size. Stored
history does not name senders, so this shows a report is consistent
with what happened, not who said it.
- **Size**: the whole message stays under the existing 1 MiB cap. That
holds several minutes of voice; the app says how much fits and leaves
the rest out, saying so ("Only the first 4 minutes of the recording fit
in a report.").
- `ServerMessage::ReportSent { id }` confirms it was stored; nothing more
ever comes back about it, except `ReportWithdrawn` and, if the open
question about it is agreed, a plain "reviewed".

### On the server

A new table, `reports`: the id, the reporter's account, what it is about,
the category, note, items (audio as blobs), the forwarding choices, when
it came, its state (open, resolved, withdrawn), the outcome (acted, no
action, false), which admin resolved it and when. A separate
`report_summaries` table keeps what patterns need after the contents are
gone (see Retention).

Reports are stored in plain form, readable by whoever can read the
database: the server's admins and operator are who the reporter chose to
show. `privacy.md` will say so.

## Reports to a channel's admins

A channel's admins are not the server's admins: they are members who run
the channel, and may be on another server. They can act in the channel
(ban, kick, delete a stored item), so a report about a member's behaviour
in a channel is often best sent to them.

- The dialog's "Also send to General's admins" sends the same report, as
the reporter saw it in Review, to each of the channel's admins (from the
roster the reporter's device pinned), as a **sealed inbox note**: sealed
to each admin's inbox key like a contact invitation, so only they can
open it.
- It is not signed, and carries the reporter's address only if they tick
"Include my name for General's admins" (not ticked). The server still
sees who left a note for whom, as for any inbox note.
- In the admins' apps it appears in the channel's context menu, "Reports
about General", and is announced once: "A report about Kim in General.
Channel, Reports to read it." Notes from strangers are rate-limited per
sender like invitations. A channel's rules may say the channel takes no
reports (`Policy.reports = false`); the app then does not offer it.
- Channel admins act with what they have: ban, kick, delete a stored item.
They have no server powers, and the reporter's server is not told what
they did.

## The admin's side

### The report queue

A new `report` group in `heimdall-server`, beside `user`, `channel`,
`room`, and the rest. Like those, it works whether or not the server is
running.

```
heimdall-server report list [--all] [--about NAME]
heimdall-server report show ID
heimdall-server report resolve ID acted|no-action|false [--note TEXT]
heimdall-server report forward ID
heimdall-server report delete ID
```

`report list` groups open reports by whom they are about, newest first,
with what the admin needs to weigh them, in plain sentences:

```
kim@example.org: 3 open reports from 3 people since 8 December.
Harassment (2), Spam (1). One reporter's account is a day old.
Earlier: warned on 2 November (audit 41).
General@example.net: 1 open report, Hate, from 1 person on 10 December.
example.net is another server; the reporter allows passing it on, without their name.
```

`report show ID` prints the report as the reporter's Review showed it,
plus what the server knows: the reporter's standing ("sam has sent 6
reports: 4 led to action, 2 to none, none false"), whether the `seq`
items match stored items (time and size), how old both accounts are, and
the earlier actions on the reported account. A voice item is written to
a file the admin names (`--save-audio DIR`); the server never plays
anything itself.

**Weighing** stays with the admin. The queue shows how many different
people reported, how new their accounts are, whether reports came close
together, and each reporter's standing. It never acts by itself, and it
does not compute a score: a score would invite acting on numbers.

**Optional web page**: `/admin/reports` on the existing admin web page
(maud and axum), the same list and the same actions, with forms that
work without JavaScript. **Optional in the app**: Admin, "Reports...",
the same again through new `AdminRequest` variants. Both come after the
command line (see Order of work).

### Actions

What exists, and what is new. Every action names the account, takes an
optional reason, and may name the reports it answers.

| Action | Command | Exists? | What it does |
|---|---|---|---|
| Disable | `user disable NAME` | yes | Stops logins and ends sessions until enabled. |
| Delete | `user delete NAME` | yes | Deletes the account, keys, vault and inbox. |
| Warn | `user warn NAME TEXT` | new | Sends the person a message from the server's admins, kept until they next log in, like an announcement but to one account (`ServerMessage::Warning { id, at, text }`). Read aloud: "Warning from example.org's admins: TEXT". |
| Suspend | `user suspend NAME --for 7d` | new | Disables the account until a time, then lifts by itself. At login: "Your account on example.org is suspended until 17 December, 14:00. The admins said: REASON." |
| Lift | `user unsuspend NAME` | new | Ends a suspension early. |
| Keep out of public channels | `user restrict NAME`, `user unrestrict NAME` | new | The server refuses to open any public channel on it for the account, puts it out of those it has open, and refuses to create a public channel for it. Contacts and invite-only channels are untouched. The app says "An admin of example.org keeps your account out of public channels." (`RoomEvent::Restricted { room }`). |
| Stop taking reports from | `user no-reports NAME`, `user reports-ok NAME` | new | For someone filing false reports: their reports are refused with "Your server does not take reports from your account." |
| Mark a report false | `report resolve ID false` | new | Counts against the reporter's standing; the admin can then warn or suspend them like anyone. |
| Block a server or remote account | `federation block DOMAIN`, `federation block-account ADDRESS` | in `federation.md` | Cuts a server, or one remote account, off from this server's users and rooms. |
| Take a channel out of the directory | `channel delete NAME` | yes | Nobody new finds it by name. |

**Keeping out of public channels** is enforced by this server only: the
account's devices stay listed in the channel's MLS group until a member
takes them out, but the server passes them nothing. That fits how
servers already enforce bans and how `federation.md` blocks servers; a
channel's admins who want them out of the group as well ban them in the
rules.

**What admins cannot do**, and the tools do not offer: read or hear any
conversation, see more of one than a report holds, add anything to one,
or take anyone's keys. `room purge` and `channel purge` stay storage
tools for the operator, not moderation actions, and are not in the report
commands.

### The audit trail

A new table, `admin_actions`, written by the server for every admin
action from any route (command line, web page, app): when, which admin
(or "operator" for the command line, which runs as the server's own
user), the action, the account or domain, the reason, the expiry for a
suspension, and the reports it answers. Reading or exporting a report is
logged too, so admins can see who looked at what.

```
heimdall-server audit list [--about NAME] [--admin NAME] [--since DATE]
```

Entries cannot be changed or deleted from Heimdall's own tools; they go
after `[reports] audit_days`. Whoever holds the database can of course
change anything, so this is a record for honest admins to keep each other
straight, not a guarantee. The existing `tracing` lines stay.

### Retention and deletion

New settings, in a `[reports]` section:

| Setting | Default | What |
|---|---|---|
| `keep_days` | 90 | Contents (items, audio, note) of a resolved or withdrawn report are deleted this long after. |
| `open_days` | 180 | An open report nobody resolved is resolved as "no action" and its contents deleted after this. |
| `summary_days` | 365 | The summary (reporter, about whom, category, outcome, dates) kept for weighing patterns and standing. |
| `audit_days` | 730 | Audit entries. |
| `per_hour`, `per_day` | 5, 20 | Each account's report limits. |

- A withdrawn report's contents go at once; its summary records only
that it was withdrawn, and does not count against standing.
- `report delete ID` deletes a report and its summary at once, and is
itself audited.
- Deleting the reporter's account deletes their open reports and takes
their name out of summaries ("a deleted account"). Deleting the reported
account deletes reports about it after `keep_days`, so an admin can
still answer questions about the deletion.
- The existing sweeper deletes on time, as it does stored history.
Deleted rows are overwritten (`secure_delete`, as the apps do).

## Abuse of reporting

- **Rate limits** (`governor`, as for messages): 5 an hour and 20 a day per
account by default; 1 a day for accounts younger than a day. The same
reporter reporting the same person again within a day adds to the open
report instead of making a new one. Inbox notes to channel admins share
the invitation limits.
- **False reports** are actionable: an admin marks them false, which shows
in the reporter's standing, and can warn, suspend, or stop taking
reports from them like any other abuse.
- **Brigading** (many people reporting someone at once to get them
removed): nothing acts on counts, so numbers alone do nothing. The queue
shows the signs plainly: how many reporters are new accounts, how
close together the reports came, whether the reporters share channels
with each other more than with the person reported, and, for forwarded
reports, that they came from one server. Forwarded reports count as one
per sending server, per person, per day.
- **Reporting to intimidate**: the reported person is never told about a
report, only about an action, so filing one gets the reporter nothing
but an admin's attention.
- **Huge reports** stay under the 1 MiB message cap, and a server can
lower it for reports (`[reports] max_bytes`).

## Block and mute

| | Exists? | Kept where | What it hides from you | What the other person can tell |
|---|---|---|---|---|
| **Mute a conversation** | yes | vault | Its messages and nudges make no sound and are not spoken. Voice still plays. | Nothing. |
| **Mute a person** in channels | new | vault | Their messages and nudges make no sound and are not spoken, and their turns are not played live: the app says "Kim is talking, muted" once per turn, or nothing if announcements are off. Kept in history, marked muted, and playable by hand. | Nothing. |
| **Block a person** | new | vault | Everything a mute hides, and their turns and messages are not kept. Their contact invitations, channel invitations and nudges are dropped without a sound. If they are a contact, the contact is removed. | See below. |

What a blocked person can tell, which is only what cannot be helped:

- **A contact**: the conversation closes, exactly as when a contact is
removed today. Their app cannot tell a block from a removal. Their
later invitations are acknowledged and dropped, as if left unanswered;
they are not told.
- **In a shared channel**: nothing. You still hear the channel, they
still hear you, and they see you in it: everyone in a channel shares
its keys, so blocking cannot hide what you say there from them. The app
says so when you block someone you share a channel with: "Kim is still
in General and can hear what you say there. To keep Kim out, ask
General's admins." In the Who list they read as "Kim, blocked".
- **Presence**: in a closed contact conversation there is none to see.

Blocking is kept in the vault only, so all your devices follow it and the
server never learns whom you block. That is why the server does not
refuse a blocked person's inbox notes itself: it would have to know.
`federation.md`'s invitation dialog adds "Block everyone at example.net",
kept the same way.

Desktop app: **Block Kim...** and **Mute Kim** in the same menus as
Report; Options, "Blocked people..." lists them with Unblock. Blocking
asks first: "Block Kim? Kim's conversation with you will close, and
nothing more from Kim will reach you. Kim is not told." Unblocking does
not reopen anything; add them as a contact again for that.

## Across servers

Consistent with `federation.md`, "Reports across servers" and "Privacy",
and filling in what it leaves here:

- The reporter always sends to **their own** server. They never send to
another server directly.
- The dialog's "Let example.org pass this on to example.net's admins" is
the reporter's permission to forward; the admin decides whether to
(`report forward ID`). Without that tick, a report about a remote
account stays on the reporter's server, and admins act with what they
have here: `federation block-account` or `federation block`.
- **Forwarded** with `POST /s2s/1/report`, signed by the forwarding
server, or by mail to the other server's `contact`. Without "include my
name":
- the reporter's address is left out, and the reporter's own lines in
  the items become "The reporter, 14:04: stop it";
- other people in the items who are neither the reporter nor the person
  reported become "Another member", so bystanders are not passed on;
- the note goes only if the reporter ticked "Pass my note on too",
  since a note often names its writer. The app says that in Review.
- The receiving server files it in its queue as "Forwarded by example.org",
weighs it by that server's past reports, and can act only on its own
accounts: warn, suspend, restrict, disable. It may block the sending
server if its reports are false.
- Reports about a channel hosted elsewhere go to the reporter's admins,
who can forward them to the channel's server, block the channel's
server, or do nothing.

## The deniability gap

### The problem

Heimdall's voice is deniable: SFrame keys are shared by the group, so
any member could have made any frame. Text is not, today:

- A text message is an MLS `PrivateMessage`, signed by the sender's leaf
signing key. Heimdall's leaf key is already one per group membership
(`new_signer` in `heimdall-e2ee`), but it is bound to the account by a
`Membership` credential: the device key signs the room and the leaf
key, and the device's certificate is signed by the account's identity
key.
- So a recipient holding a message, its signature, the group context and
the credential can show a third party a chain from the identity key to
the words. That is a proof of authorship anyone can check, which the
owner's decision rules out.
- **Notes** (talk notes, presence, status, nudges) are signed with the
long-term **device key** itself (`Device::sign`, `seal` in the engine).
A talk note does not prove what was said, but it does prove that a
device took the floor in a room at a time, and a status note proves its
text.

RFC 9750 (the MLS architecture) says MLS makes no claims about
deniability, and that content can be deniable only if signature keys are
exchanged over a deniable channel.

### Decided: as other MLS apps

The owner decided (2026-12-10) that Heimdall matches other MLS apps:
voice stays deniable, and text and notes stay signed, as MLS signs every
message by design (RFC 9750 makes no deniability claims). Nothing new is
built to make them deniable. The option considered, rotating each
membership's signing key and revealing retired private keys to the group
(from the expired draft-celi-mls-deniability), has no standard and no
security analysis, and would make text deniable only after about two
days.

What follows from it:

- `encryption.md` says plainly that text messages and notes are not
  deniable: anyone they were sent to can show a third party, with the
  signatures, that the account's device sent them. Voice is deniable.
- Reports still never carry signatures, keys or anything that proves
  authorship (see "What a report contains"): a report is the reporter's
  claim, which admins weigh. The app does not help anyone turn a
  message into proof.
- This is revisited if the IETF adopts a deniability extension for MLS
  that OpenMLS supports.

## Privacy

What each party learns from reporting:

| Who | Learns |
|---|---|
| **The reporter** | That their report was received, and, if agreed (Open questions), that it was reviewed. Not what was done, not who else reported. |
| **The person reported** | Nothing from a report itself. Only an action, if one is taken: a warning's text, a suspension's reason, a restriction. Never the reporter's name or the report's contents from Heimdall; admins write warnings themselves and should not quote a report. In a contact conversation they may guess, since only two people were in it; the reporter is told so before sending. |
| **The reporter's server's admins** | Who reported, about whom, the category, the note and the items as the reporter chose them. That the `seq` items match stored items in time and size. Nothing more of any conversation. |
| **A channel's admins** (if chosen) | The report as sent, without the reporter's name unless included. Their server and the reporter's server see that an inbox note went from the reporter to them, not what it says. |
| **The reported person's server** (if forwarded) | The report with the reporter's name, their other lines and bystanders' names taken out unless the reporter chose otherwise; which server forwarded it. |
| **Other members** | Nothing. They are not told of a report, and appear in one only as "Another member" when forwarded, and only if the reporter ticked their lines. |
| **The server, beyond reports** | Nothing from block or mute: both live in the vault. |

Points for `privacy.md`, once built: the reports table and its retention;
that reports are stored in plain form and readable by the operator; the
audit table; that warnings, like announcements, are not end-to-end
encrypted; and that blocking is never sent to the server.

## Accessibility

- Every sentence the apps speak or print is written out in this proposal,
as above, and is the same in the desktop app, CLI and TUI.
- The Review step is a read-only text field, so a screen reader reads it
line by line, and every line is a full sentence that makes sense alone.
- Items read as they do in the history list ("Kim, 14:05: get lost"),
with their tick state, so the reporter recognises them.
- Each voice item can be played from the dialog, exactly as it will be
sent.
- Nothing in the flow is only colour, position or a sound. Report sent
and failed are both spoken, and failure says why and keeps a draft.
- Words: "report", "block", "mute", "warning", "suspended", "kept out of
public channels". Not "flag", "strike" or "ban" for server actions:
"ban" already means a channel ban.
- Warnings from admins use the announcement sound and are read even in
Solo, as announcements are: they are rare and meant for that person.
- Admin output in `heimdall-server` is plain sentences, one report or
action per paragraph, with no tables wider than a line, so it reads well
in a terminal with a screen reader.

## Libraries

Already in use, and enough for nearly all of it:

- **serde and serde_json**: the new messages, as every message.
- **sqlx with SQLite** (server): the `reports`, `report_summaries` and
`admin_actions` tables, with migrations; (apps) drafts and sent
reports, in the device's history database.
- **governor**: report limits per account, per new account, per
forwarding server.
- **uuid** (v7): report ids.
- **jiff**: suspension times, retention, "until 17 December, 14:00".
- **crypto_box** (in use for inbox notes): sealing reports to channel
admins.
- **httpsig-hyper** (from `federation.md`): signing forwarded reports.
- **maud and axum**: the optional `/admin/reports` page.
- **clap**: the `report`, `audit` and new `user` commands.
- **wxdragon**: the dialog (a choice, a check list box, a text field,
buttons) from its standard controls.

New:

- **ogg** (0.9.2): writing a voice turn's Opus packets as an Ogg Opus file
(RFC 7845) for a report. Already named in `messages-and-nudges.md` for
saving turns. The Ogg Opus identification header is a few fixed fields,
written by hand with the crate doing the container.

Nothing is hand-rolled beyond that header.

## Order of work

Each phase is useful by itself.

1. **Honesty and block.** The sentence that text is not deniable in
 `encryption.md`; block and mute a person in all three apps, kept in the vault. Useful
 at once, needs no server change.
2. **Reports to the server.** `ClientMessage::Report` and its answers;
 the `reports` table, limits and sweeper; `heimdall-server report`
 commands; the report flow in the desktop app, CLI and TUI, with drafts
 and "Reports you sent".
3. **Admin actions and audit.** Warn, suspend, restrict, no-reports,
 standing in `report show`, the `admin_actions` table and `audit list`.
 Existing actions (disable, enable, delete, announcements) start being
 audited too.
4. **Reports to channel admins.** The sealed inbox note, the channel's
 "Reports" in the apps, `Policy.reports`.
5. **Web and app admin views.** `/admin/reports`, Admin, "Reports..." in
 the desktop app, through `AdminRequest`.
6. **Across servers.** With `federation.md` phase 6: `report forward`,
 `POST /s2s/1/report`, the stripping of names, and forwarded reports in
 the queue.

## Changes to existing documents

When built:

- `privacy.md`: the reports, summaries and audit tables in "What the
server keeps"; reports in "What the server sees"; block and mute kept in
the vault.
- `encryption.md`: "Pieces" and "Limits" say text and notes are signed
and not deniable, as in other MLS apps; voice is deniable.
- `protocol.md`: `report` and `report_withdraw` in the message families;
`warning` among "From the server"; `restricted` among room events.
- `messages-and-nudges.md`, "Mute": per-person mute.
- `federation.md`, "Reports across servers": point here, and drop its
closing paragraph about text signatures.

## Decided by the owner (2026-12-10)

The open questions of the first draft, all settled as recommended:

1. **Forwarding is on by default:** "Let example.org pass this on" is
   ticked and "Include my name" is not, so a forwarded report never names
   the reporter unless they choose.
2. **The reporter hears back once,** when an admin resolves the report,
   whatever the outcome: "example.org's admins have looked at your report
   about Kim." Never what was done.
3. **Ticked at first:** the chosen item and up to 4 earlier items from the
   same person within 24 hours.
4. **Admins can suspend a channel on their server** with `channel suspend
   NAME`, which refuses to open it until lifted.
5. **Reports to a channel's admins are anonymous by default;** the name
   goes only if ticked.
6. **Retention defaults:** 90 days for report contents, 180 for unresolved
   reports, 365 for summaries and 730 for the audit trail.

No questions are open.

## References

Checked on 2026-12-10.

Deniability and MLS:

- RFC 9750, The MLS Architecture (section 8.2.1 on deniable content,
8.2.3 "Non-Repudiation vs. Deniability": MLS makes no deniability
claims): https://www.rfc-editor.org/rfc/rfc9750.html
- RFC 9420, MLS: https://www.rfc-editor.org/rfc/rfc9420
- S. Celi, "Deniability in MLS", draft-celi-mls-deniability (individual,
February 2021, expired; signing-key reveal):
http://sofiaceli.com/draft-celi-mls-deniability/gh-pages/draft-celi-mls-deniability.html
and the IETF 110 slides:
https://datatracker.ietf.org/meeting/110/materials/slides-110-mls-deniability-in-mls-00
- A. Hülsing and F. Weber, "Epochal Signatures for Deniable Group Chats",
IEEE S&P 2021 (research-grade): https://eprint.iacr.org/2020/1138
- S. Chakraborty, D. Hofheinz, U. Maurer and G. Rito, deniable
authentication for group messaging when signing keys leak (2023,
research-grade): https://iacr.org/news/item/20131
- D. Collins, thesis on deniable key exchange and extensions of MLS's
group key agreement (EPFL, 2024):
https://infoscience.epfl.ch/record/310358/files/EPFL_TH10544.pdf
- OTR version 3, revealing MAC keys:
https://otr.cypherpunks.ca/Protocol-v3-4.1.1.html
- Signal, X3DH (deniability section):
https://signal.org/docs/specifications/x3dh/
- OpenMLS 0.9.2, `CommitBuilder::build_with_new_signer` and
`NewSignerBundle`:
https://docs.rs/openmls/0.9.2/openmls/group/struct.CommitBuilder.html
and https://docs.rs/openmls/0.9.2/openmls/credentials/struct.NewSignerBundle.html;
its features (`virtual-clients-draft` and others):
https://docs.rs/crate/openmls/0.9.2/features
- Message franking, which Heimdall does not do: Grubbs, Lu and
Ristenpart, "Message Franking via Committing Authenticated Encryption"
(Crypto 2017): https://eprint.iacr.org/2017/664

Other systems:

- Mastodon moderation actions and domain blocks:
https://docs.joinmastodon.org/admin/moderation/ ; reports, mute and
block for users: https://docs.joinmastodon.org/user/moderating/ ; the
reports API (`forward`): https://docs.joinmastodon.org/methods/reports/
- Hachyderm's guide to Mastodon reports (remote moderators see only the
reporting server; reported users are told of actions, not reports; the
audit log):
https://community.hachyderm.io/blog/2024/09/01/hachyderms-introduction-to-mastodon-moderation-the-report-feature-and-moderator-actions/
- Matrix client-server API v1.19, "Reporting content" and "Moderation
policy lists": https://spec.matrix.org/v1.19/client-server-api/ ; room
reports in v1.13: https://spec.matrix.org/v1.19/changelog/v1.13/ ; user
reports in v1.14: https://matrix.org/blog/2025/03/27/matrix-v1.14-release/ ;
account suspension in v1.18:
https://matrix.org/blog/2026/03/26/matrix-v1.18-release/ ; server ACLs:
https://spec.matrix.org/latest/server-server-api/
- Signal, "Report spam" on message requests (the sender's number and a
message id only): https://signal.org/blog/keeping-spam-off-signal/
- WhatsApp, blocking and reporting (up to five recent messages):
https://faq.whatsapp.com/1142481766359885
- XEP-0377, Spam Reporting: https://xmpp.org/extensions/xep-0377.html

Formats:

- RFC 7845, Ogg encapsulation for Opus: https://www.rfc-editor.org/rfc/rfc7845
- `ogg` crate: https://crates.io/crates/ogg
