//! End-to-end encryption for Heimdall.
//!
//! * [`account`]: the account secret its devices share, and what comes
//!   from it: the identity key that certifies devices, the inbox key that
//!   invitations are sealed to, the vault key, linking new devices, and
//!   safety words.
//! * [`audience`]: who can hear a conversation, counted from its group.
//! * [`profile`]: display names and status messages, sealed with a
//!   profile key the account shares with its contacts and fellow members.
//! * [`room`]: room keys, which name a conversation to the server, prove
//!   membership, and seal what the server keeps.
//! * [`Device`]: this install's keys and its MLS groups, one per room, with
//!   SFrame audio and MLS text.
//!
//! Every conversation is an MLS group (RFC 9420) and every app install is a
//! member of it. Text messages are MLS application messages
//! (`PrivateMessage`), which hide their sender and are padded. Talk audio
//! is encrypted frame by frame with SFrame (RFC 9605), with keys taken
//! from the group, and each frame is then wrapped once more (AES-SIV, RFC
//! 5297) so that the SFrame header, which names the sender's place in the
//! group, is not readable either. The server only orders group changes,
//! and sees them sealed with the room key.
//!
//! # How groups are kept
//!
//! * The first device to need a group creates it ([`Device::create`]).
//! * Any other device joins with an *external commit* ([`Device::join`]).
//! * Each commit goes to the server, which accepts the first one for an
//!   epoch and turns away the rest; the losers catch up and try again.
//!   Only once the server has accepted a commit is it applied
//!   ([`Device::accepted`]). Everyone applies every commit the server
//!   ordered ([`Device::apply`]), so nobody falls out of step.
//! * Every member's credential carries its device certificate and the
//!   identity key that signed it ([`Member`]). Members that do not check
//!   out, or that the app says should go, are taken out by whoever notices
//!   first ([`Device::tidy`]).
//! * Every device renews its own keys in each group now and then
//!   ([`Device::update`]), so that someone who once copied a device's keys
//!   is shut out again.
//!
//! # Storage and threads
//!
//! Group state lives in a SQLite file per account through
//! `openmls_sqlx_storage`. That runs its database calls by blocking in
//! place, so a [`Device`] must be used from a multi-threaded Tokio runtime.

pub mod account;
pub mod audience;
pub mod profile;
pub mod room;

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use account::random32;
pub use account::{
    AccountSecret, Invite, Link, SafetyWords, link_code, recovery_key, safety_words,
};
use aes_siv::KeyInit as _;
use aes_siv::siv::Aes128Siv;
use anyhow::{Context, anyhow, bail};
use ed25519_dalek::{Signer, SigningKey};
use heimdall_proto::DeviceCert;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlx_storage::{Codec, SqliteStorageProvider};
pub use profile::{Profile, ProfileShare, open_profile};
pub use room::RoomKey;
use serde::{Deserialize, Serialize};
use sframe::error::SframeError;
use sframe::frame::validation::{ReplayAttackProtection, Tolerance};
use sframe::frame::{EncryptedFrame, MediaFrame, MonotonicCounter};
use sframe::key::{DecryptionKey, EncryptionKey};
use sframe::mls::{MlsExporter, MlsKeyId, MlsKeyIdBitRange};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqliteJournalMode, SqliteLockingMode, SqliteSynchronous,
};
use sqlx::{ConnectOptions, Connection};
use zeroize::Zeroizing;

/// X25519, AES-128-GCM, SHA-256 and Ed25519: MLS's mandatory suite.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Audio frames are sealed with AES-128-GCM.
const SFRAME: sframe::CipherSuite = sframe::CipherSuite::AesGcm128Sha256;
const SFRAME_KEY_LEN: usize = 16;
const SFRAME_LABEL: &str = "SFrame 1.0 Base Key";

/// What sealing adds to an audio frame, in bytes: the epoch byte, the
/// wrap's SIV tag, SFrame's header and its GCM tag. 41 at first; SFrame's
/// counter takes a byte more past 256 frames and past 65,536, and only
/// passes 16 million after some 90 hours of talk. For working out what
/// each quality costs on the wire.
pub const AUDIO_SEAL_BYTES: usize = 44;

/// How long a turn's id is, in bytes.
pub const TURN_LEN: usize = 16;

/// A turn's id: random, chosen by the talker and named in the signed note
/// that starts the turn. Each audio frame is bound to it (as associated
/// data, never sent), so a frame opens only in the turn it was recorded
/// in: audio kept from an old turn cannot be passed off as part of a new
/// one, even to a device that never heard it.
pub type Turn = [u8; TURN_LEN];

/// A new turn's id.
pub fn new_turn() -> Turn {
    rand::random()
}

/// What a sealed note is bound to, so it cannot be taken for audio.
const NOTE_BINDING: &[u8] = b"heimdall note";

/// What a channel's sealed welcome message is bound to.
const WELCOME_BINDING: &str = "welcome";
/// What a channel's sealed move note is bound to.
const MOVE_BINDING: &str = "move";

/// The label the key for a channel's welcome and move notes is exported
/// from each epoch with. These notes are kept by the server for anyone who
/// was in the group then, so their key is kept as long as stored text is.
const NOTES_LABEL: &str = "heimdall notes v1";
const NOTES_KEY_LEN: usize = 32;

/// The label the key that wraps SFrame frames is exported from each epoch
/// with: AES-SIV with AES-128 takes a key of 32 bytes.
const WRAP_LABEL: &str = "heimdall frame wrap v1";
const WRAP_KEY_LEN: usize = 32;

/// Text messages are padded to a multiple of this many bytes (by MLS), so
/// their size says little about what they say.
const TEXT_PADDING: usize = 256;

/// Epochs back whose text can still be opened: as many as the server hands
/// a device that catches up, so a device that was away reads what it
/// missed. Within an epoch every message has a key of its own, deleted
/// once it is used.
const TEXT_EPOCHS: usize = 64;

/// Text messages of one sender that may come out of order, or be missing
/// (deleted, or no longer kept), before older ones no longer open; and how
/// far ahead of the last one opened a message may be.
const TEXT_OUT_OF_ORDER: u32 = 1024;
const TEXT_AHEAD: u32 = 100_000;

/// The layout of the key store. A store with another one is not opened:
/// nothing is carried over from older versions.
const STORE_FORMAT: &str = "2";

/// What an audio frame is bound to: its kind and its turn.
fn audio_binding(turn: &Turn) -> Vec<u8> {
    [b"heimdall audio ".as_slice(), turn].concat()
}

/// How an SFrame key id is split (RFC 9605 section 5.2): the low 8 bits
/// are the epoch, the next 16 the sender's place in the group, and the
/// other [`CONTEXT_BITS`] the context, which is new every time the app
/// starts (RFC 9605 section 9.1): a count of this key store's runs, kept
/// in the store and raised before it is used ([`RUN_BITS`] bits), random
/// bits drawn at start, and the kind of frame in the lowest bit. The key
/// comes from the key id, so a key is never used twice with the same frame
/// counter: the count makes sure of it from one run to the next, and the
/// random bits cover a key store put back from a backup.
fn key_id_bits() -> MlsKeyIdBitRange {
    MlsKeyIdBitRange::new(8, 16)
}

/// Bits of a key id left for its context.
const CONTEXT_BITS: u32 = 64 - 8 - 16;

/// Bits of the context that count the key store's runs. Keys change with
/// every epoch, so a repeat would take this many restarts within one.
const RUN_BITS: u32 = 16;

/// The context of this run's key ids, with the kind's bit clear.
fn run_context(runs: u64, random: u64) -> u64 {
    let random_bits = CONTEXT_BITS - RUN_BITS - 1;
    let runs = runs & ((1 << RUN_BITS) - 1);
    let random = random & ((1 << random_bits) - 1);
    (runs << (random_bits + 1)) | (random << 1)
}

/// What a frame holds. Each kind has its own frame counter, so audio
/// frames of a turn are numbered without gaps for notes in between, and
/// its own key ids (the lowest bit of the context).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Audio = 0,
    Note = 1,
}

impl Kind {
    /// The lowest bit of the key id's context.
    fn bit(self) -> u64 {
        match self {
            Kind::Audio => 0,
            Kind::Note => 1,
        }
    }
}

/// A frame counter that has gone this far back from the newest one heard
/// with its key is refused, even if it was never heard: datagrams can come
/// out of order, but not by more than this many frames (2.56 s of audio).
const REPLAY_WINDOW: usize = 128;

/// Audio keys of earlier epochs are kept this long, counted in epochs, for
/// frames still on the way when the group moves on.
const OLD_EPOCHS: usize = 2;

/// Most audio keys kept in memory per group: two per sender and app run,
/// so plenty. The highest frame counter heard with each key is kept in the
/// key store as well, so dropping one from memory lets nothing replay.
const MAX_RECEIVE_KEYS: usize = 256;

/// Most audio keys one place in the group is heard with in one epoch. A
/// device has one for audio and one for notes in each run of its app, so
/// this is many restarts; without a limit, any member could send frames
/// under made-up key ids, each one a new row in the key store.
const MAX_KEYS_PER_SENDER: usize = 64;

/// How long a member's place in a group is valid without being renewed.
/// Long, because devices join without anyone online to renew them, and
/// joins skip the check anyway.
const LEAF_LIFETIME_SECONDS: u64 = 10 * 365 * 24 * 3600;

/// What [`Device::join`], [`Device::tidy`] hand the server, sealed with
/// the room key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The epoch the commit was made in; the group moves to the next.
    pub epoch: u64,
    pub commit: Vec<u8>,
    /// The GroupInfo for the next epoch, for devices that join later.
    pub group_info: Vec<u8>,
}

/// A member taken out of a group by another account's device, for the app
/// to look into ([`Device::take_removals`]): both credentials checked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub room: String,
    /// Who was taken out.
    pub target: Member,
    /// Whose device made the commit.
    pub by: Member,
}

/// What became of a commit passed to [`Device::apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Applied; the group is in the next epoch.
    Merged,
    /// For an epoch already past, or a group we are still waiting on the
    /// server about: nothing to do.
    Stale,
    /// Commits were missed: fetch them from the server.
    Behind,
    /// We are not in this group (yet).
    NotInGroup,
    /// The commit took this device out of the group.
    Removed,
}

/// Where our own change to a group stands with the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    /// We made the group and asked the server to keep it.
    Create,
    /// We joined; until the server accepts, the group may not be real.
    Join,
    /// We committed a change that waits to be applied.
    Commit,
}

/// The audio keys of one epoch, and who was where in the group then.
struct EpochKeys {
    epoch: u64,
    /// The SFrame base key exported from the epoch.
    base: Zeroizing<Vec<u8>>,
    /// The key that wraps SFrame frames ([`WRAP_LABEL`]).
    wrap: Zeroizing<Vec<u8>>,
    /// The key for welcome and move notes ([`NOTES_LABEL`]).
    notes: Zeroizing<Vec<u8>>,
    /// The members whose credentials check out, by place in the group.
    members: HashMap<u32, Member>,
}

/// A sender's key, and which of its frame counters have been heard:
/// SFrame's own replay window (RFC 9605 section 9.3), and below it what
/// the key store says was heard before this run.
struct Received {
    key: DecryptionKey,
    replay: ReplayAttackProtection,
    /// The highest counter heard, kept in the key store.
    high: Option<u64>,
    /// Counters at or below this were heard before this run (which ones
    /// is not kept), so none of them plays.
    floor: Option<u64>,
}

impl Received {
    fn new(key: DecryptionKey, key_id: u64, floor: Option<u64>) -> Self {
        Received {
            key,
            replay: ReplayAttackProtection::new(key_id, Tolerance::new(REPLAY_WINDOW)),
            high: floor,
            floor,
        }
    }

    /// Opens a frame unless it was heard before. Returns it and whether
    /// its counter is the highest heard yet.
    fn open(&mut self, frame: &EncryptedFrame) -> Result<(MediaFrame, bool), OpenError> {
        let counter = frame.header().counter();
        if self.floor.is_some_and(|floor| counter <= floor) {
            return Err(OpenError::Replayed);
        }
        let media = frame
            .validated_decrypt(&self.key, &mut self.replay)
            .map_err(|e| match e {
                SframeError::FrameValidationFailed(_) => OpenError::Replayed,
                other => OpenError::Failed(anyhow!("{other}")),
            })?;
        let newest = self.high.is_none_or(|high| counter > high);
        if newest {
            self.high = Some(counter);
        }
        Ok((media, newest))
    }
}

/// One group, as this device holds it.
struct Group {
    mls: MlsGroup,
    pending: Option<Pending>,
    /// Audio keys of recent epochs, oldest first.
    epochs: VecDeque<EpochKeys>,
    /// This device's sending keys of the current epoch: audio and notes.
    send_keys: [Option<(u64, EncryptionKey)>; 2],
    /// Keys of senders heard from, with the frame counters heard, so a
    /// frame cannot be played twice. The highest counter of each is also
    /// kept in the key store (`heimdall_frames`), which is what counts
    /// after a restart or once a key is dropped from here.
    receive: HashMap<(u64, u64), Received>,
}

impl Group {
    fn new(room: &str, mls: MlsGroup, pending: Option<Pending>, crypto: &RustCrypto) -> Group {
        let mut group = Group {
            mls,
            pending,
            epochs: VecDeque::new(),
            send_keys: [None, None],
            receive: HashMap::new(),
        };
        group.refresh_keys(room, crypto);
        group
    }

    /// Takes the audio base key and the members of a new epoch, and
    /// forgets old ones.
    fn refresh_keys(&mut self, room: &str, crypto: &RustCrypto) {
        if !self.mls.is_active() {
            return;
        }
        let epoch = self.mls.epoch().as_u64();
        if self.epochs.back().is_some_and(|e| e.epoch == epoch) {
            return;
        }
        let exported = self
            .mls
            .export_secret(crypto, SFRAME_LABEL, b"", SFRAME_KEY_LEN)
            .and_then(|base| {
                let wrap = self
                    .mls
                    .export_secret(crypto, WRAP_LABEL, b"", WRAP_KEY_LEN)?;
                let notes = self
                    .mls
                    .export_secret(crypto, NOTES_LABEL, b"", NOTES_KEY_LEN)?;
                Ok((base, wrap, notes))
            });
        match exported {
            Ok((base, wrap, notes)) => {
                let members = self
                    .mls
                    .members()
                    .filter_map(|m| Member::check(room, &m))
                    .map(|m| (m.leaf, m))
                    .collect();
                self.epochs.push_back(EpochKeys {
                    epoch,
                    base: Zeroizing::new(base),
                    wrap: Zeroizing::new(wrap),
                    notes: Zeroizing::new(notes),
                    members,
                });
            }
            Err(e) => {
                // Only fails for groups that are no longer active.
                tracing::warn!("no audio key for epoch {epoch}: {e}");
                return;
            }
        }
        while self.epochs.len() > OLD_EPOCHS + 1 {
            self.epochs.pop_front();
        }
        self.send_keys = [None, None];
        let kept: Vec<u64> = self.epochs.iter().map(|e| e.epoch).collect();
        self.receive.retain(|(e, _), _| kept.contains(e));
    }

    /// Whether this is a group we made or joined that the server has not
    /// taken yet.
    fn unconfirmed(&self) -> bool {
        matches!(self.pending, Some(Pending::Create | Pending::Join))
    }

    /// Whether audio can go out: in the group, and the server agrees.
    fn ready(&self) -> bool {
        self.mls.is_active() && !self.unconfirmed()
    }
}

async fn set(conn: &mut SqliteConnection, key: &str, value: &str) -> anyhow::Result<()> {
    sqlx::query("INSERT INTO heimdall_device (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(conn)
        .await?;
    Ok(())
}

async fn get(conn: &mut SqliteConnection, key: &str) -> anyhow::Result<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT value FROM heimdall_device WHERE key = ?")
            .bind(key)
            .fetch_optional(conn)
            .await?,
    )
}

/// Runs a database call from code that is not async, by blocking in place
/// as `openmls_sqlx_storage` does.
fn block<F: std::future::Future>(task: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(task))
}

/// The id of the group a room uses now, as this device last joined or made
/// it, if any.
fn current_group_id(conn: &mut SqliteConnection, room: &str) -> Option<GroupId> {
    block(get(conn, &format!("group:{room}")))
        .ok()
        .flatten()
        .and_then(|text| unhex(&text))
        .map(|id| GroupId::from_slice(&id))
}

/// Notes that the room now uses group `id`, which the server took.
fn set_current_group(conn: &mut SqliteConnection, room: &str, id: &GroupId) -> anyhow::Result<()> {
    block(set(
        conn,
        &format!("group:{room}"),
        &base16ct::lower::encode_string(id.as_slice()),
    ))
}

/// Notes that the room's group `id` was left behind: the room was started
/// over, and the group is never joined again.
fn set_left(conn: &mut SqliteConnection, id: &GroupId) -> anyhow::Result<()> {
    block(set(
        conn,
        &format!("seen:{}", base16ct::lower::encode_string(id.as_slice())),
        LEFT,
    ))
}

/// Notes that group `id` was made or joined for the room and waits for the
/// server. If the app stops first, it is dropped when the room is next
/// loaded: the server never said it took it.
fn set_unconfirmed(conn: &mut SqliteConnection, room: &str, id: &GroupId) -> anyhow::Result<()> {
    block(set(
        conn,
        &format!("pending:{room}"),
        &base16ct::lower::encode_string(id.as_slice()),
    ))
}

fn clear_unconfirmed(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<()> {
    block(
        sqlx::query("DELETE FROM heimdall_device WHERE key = ?")
            .bind(format!("pending:{room}"))
            .execute(conn),
    )?;
    Ok(())
}

/// Drops a group made or joined in an earlier run that the server never
/// confirmed, so it is not taken for the room's group.
fn drop_unconfirmed(conn: &mut SqliteConnection, room: &str) {
    let Some(id) = block(get(conn, &format!("pending:{room}")))
        .ok()
        .flatten()
        .and_then(|text| unhex(&text))
    else {
        return;
    };
    let stored = MlsGroup::load(&Storage::new(conn), &GroupId::from_slice(&id))
        .ok()
        .flatten();
    if let Some(mut mls) = stored {
        delete_group(conn, &mut mls);
    }
    let _ = clear_unconfirmed(conn, room);
    scrub(conn);
}

/// Deletes a group from the key store: its state and secrets, this
/// device's signing key in it, and the frame counters heard in it.
fn delete_group(conn: &mut SqliteConnection, mls: &mut MlsGroup) {
    let _ = block(
        sqlx::query("DELETE FROM heimdall_frames WHERE grp = ?")
            .bind(base16ct::lower::encode_string(mls.group_id().as_slice()))
            .execute(&mut *conn),
    );
    let storage = Storage::new(conn);
    if let Some(leaf) = mls.own_leaf_node() {
        let _ = SignatureKeyPair::delete(
            &storage,
            leaf.signature_key().as_slice(),
            CIPHERSUITE.signature_algorithm(),
        );
    }
    let _ = mls.delete(&storage);
}

/// After secrets were deleted or replaced: `secure_delete` has zeroed
/// them in the database pages, and this writes the write-ahead log back
/// and empties it, as it still holds the pages as they were.
fn scrub(conn: &mut SqliteConnection) {
    if let Err(e) = block(sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(conn)) {
        tracing::warn!("could not empty the key store's log: {e}");
    }
}

/// Marks a group that was left behind, in place of the highest epoch seen.
const LEFT: &str = "left";

/// What this device knows of a group's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Never,
    /// The highest epoch it has been in, or been offered.
    Epoch(u64),
    /// The room was started over with another group since.
    Left,
}

fn seen(conn: &mut SqliteConnection, id: &GroupId) -> anyhow::Result<Seen> {
    Ok(
        match block(get(
            conn,
            &format!("seen:{}", base16ct::lower::encode_string(id.as_slice())),
        ))? {
            None => Seen::Never,
            Some(text) if text == LEFT => Seen::Left,
            Some(text) => Seen::Epoch(u64::from_str(&text).unwrap_or(0)),
        },
    )
}

/// Raises the highest epoch seen for a group to `epoch`.
fn raise_seen(conn: &mut SqliteConnection, id: &GroupId, epoch: u64) -> anyhow::Result<()> {
    match seen(conn, id)? {
        Seen::Left => Ok(()),
        Seen::Epoch(e) if e >= epoch => Ok(()),
        _ => block(set(
            conn,
            &format!("seen:{}", base16ct::lower::encode_string(id.as_slice())),
            &epoch.to_string(),
        )),
    }
}

/// The highest frame counter opened with an audio key, from the key store.
fn heard(
    conn: &mut SqliteConnection,
    group: &str,
    epoch: u64,
    key_id: u64,
) -> anyhow::Result<Option<u64>> {
    let counter: Option<i64> = block(
        sqlx::query_scalar(
            "SELECT counter FROM heimdall_frames WHERE grp = ? AND epoch = ? AND key_id = ?",
        )
        .bind(group)
        .bind(epoch as i64)
        .bind(key_id as i64)
        .fetch_optional(conn),
    )?;
    Ok(counter.map(|c| c as u64))
}

/// How many audio keys of place `leaf` in the group frames were opened
/// with in `epoch`, from the key store.
fn keys_heard_from(
    conn: &mut SqliteConnection,
    group: &str,
    epoch: u64,
    leaf: u64,
) -> anyhow::Result<usize> {
    let ids: Vec<i64> = block(
        sqlx::query_scalar("SELECT key_id FROM heimdall_frames WHERE grp = ? AND epoch = ?")
            .bind(group)
            .bind(epoch as i64)
            .fetch_all(conn),
    )?;
    Ok(ids
        .into_iter()
        .filter(|id| MlsKeyId::from_key_id(*id as u64, key_id_bits()).member_index() == leaf)
        .count())
}

/// Keeps the highest frame counter opened with an audio key; it never goes
/// down. SQLite has signed integers only, so the bits are kept as they
/// are, and counters are below 2^63.
fn keep_heard(
    conn: &mut SqliteConnection,
    group: &str,
    epoch: u64,
    key_id: u64,
    counter: u64,
) -> anyhow::Result<()> {
    block(
        sqlx::query(
            "INSERT INTO heimdall_frames (grp, epoch, key_id, counter) VALUES (?, ?, ?, ?) \
             ON CONFLICT (grp, epoch, key_id) DO UPDATE SET counter = MAX(counter, excluded.counter)",
        )
        .bind(group)
        .bind(epoch as i64)
        .bind(key_id as i64)
        .bind(counter as i64)
        .execute(conn),
    )?;
    Ok(())
}

/// Forgets frame counters of epochs whose audio keys are gone, so they can
/// no longer open anything anyway.
fn prune_heard(conn: &mut SqliteConnection, g: &Group) {
    let Some(oldest) = g.epochs.front().map(|e| e.epoch) else {
        return;
    };
    let _ = block(
        sqlx::query("DELETE FROM heimdall_frames WHERE grp = ? AND epoch < ?")
            .bind(base16ct::lower::encode_string(g.mls.group_id().as_slice()))
            .bind(oldest as i64)
            .execute(conn),
    );
}

/// How many epochs a stored turn may run past the one the server noted at
/// its start: people joining or leaving while someone talks.
const MAX_EPOCHS_IN_TURN: u64 = 16;

/// Wraps an SFrame frame of `epoch` for the wire and for storage: the
/// epoch's low 8 bits in the clear, to find the key, then the whole frame,
/// header and all, under AES-SIV (RFC 5297) with the epoch's wrap key. The
/// SFrame header would otherwise show the sender's place in the group and
/// their frame counter to the server. AES-SIV needs no nonce, so it adds
/// 16 bytes and nothing to keep count of; no two frames are the same, as
/// each has its own SFrame counter.
fn wrap_frame(key: &[u8], epoch: u64, frame: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut siv =
        Aes128Siv::new_from_slice(key).map_err(|_| anyhow!("a wrap key of the wrong size"))?;
    let sealed = siv
        .encrypt([[epoch as u8]], frame)
        .map_err(|_| anyhow!("could not wrap a frame"))?;
    Ok([&[epoch as u8][..], &sealed].concat())
}

/// The low 8 bits of the epoch a wrapped frame says it is from.
fn frame_epoch(data: &[u8]) -> Option<u8> {
    data.first().copied()
}

/// The SFrame frame inside a wrapped one, if `key` is its epoch's.
fn unwrap_frame(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (epoch, sealed) = data.split_first()?;
    Aes128Siv::new_from_slice(key)
        .ok()?
        .decrypt([[*epoch]], sealed)
        .ok()
}

/// What a welcome or move note of `room` sealed in `epoch` is bound to.
fn note_aad(binding: &str, room: &str, epoch: u64) -> Vec<u8> {
    heimdall_proto::keys::signed(binding, &[room.as_bytes(), &epoch.to_be_bytes()])
}

/// Seconds since 1970, by this device's clock.
pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Keeps the newest epoch's keys of a group for stored history, and notes
/// that every other epoch of the room has ended.
fn archive(conn: &mut SqliteConnection, room: &str, g: &Group) {
    let Some(keys) = g.epochs.back() else {
        return;
    };
    let grp = base16ct::lower::encode_string(g.mls.group_id().as_slice());
    let members: Vec<&Member> = keys.members.values().collect();
    let Ok(members) = serde_json::to_string(&members) else {
        return;
    };
    let kept = block(
        sqlx::query(
            "INSERT OR IGNORE INTO heimdall_epochs (room, grp, epoch, text, voice, members) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(room)
        .bind(&grp)
        .bind(keys.epoch as i64)
        .bind(keys.notes.as_slice())
        .bind(Zeroizing::new([keys.base.as_slice(), keys.wrap.as_slice()].concat()).as_slice())
        .bind(members)
        .execute(&mut *conn),
    )
    .and_then(|_| {
        block(
            sqlx::query(
                "UPDATE heimdall_epochs SET ended = ? WHERE room = ? AND ended IS NULL \
                 AND NOT (grp = ? AND epoch = ?)",
            )
            .bind(now_secs())
            .bind(room)
            .bind(&grp)
            .bind(keys.epoch as i64)
            .execute(&mut *conn),
        )
    });
    if let Err(e) = kept {
        tracing::warn!("could not keep an epoch's keys for history: {e}");
    }
}

/// Deletes keys of epochs that ended longer ago than their windows.
fn prune_archive(conn: &mut SqliteConnection, windows: (Duration, Duration)) {
    let now = now_secs();
    let text = now - windows.0.as_secs().min(i64::MAX as u64 / 2) as i64;
    let voice = now - windows.1.as_secs().min(i64::MAX as u64 / 2) as i64;
    let pruned = block(
        sqlx::query(
            "UPDATE heimdall_epochs SET text = NULL WHERE ended IS NOT NULL AND ended <= ?",
        )
        .bind(text)
        .execute(&mut *conn),
    )
    .and_then(|_| {
        block(
            sqlx::query(
                "UPDATE heimdall_epochs SET voice = NULL WHERE ended IS NOT NULL AND ended <= ?",
            )
            .bind(voice)
            .execute(&mut *conn),
        )
    })
    .and_then(|_| {
        // Who was in an epoch is kept a little longer than its keys, for
        // as many epochs back as text still opens: it says who sent what.
        block(
            sqlx::query(
                "DELETE FROM heimdall_epochs WHERE text IS NULL AND voice IS NULL AND epoch + ? < \
                 (SELECT MAX(e.epoch) FROM heimdall_epochs e \
                  WHERE e.room = heimdall_epochs.room AND e.grp = heimdall_epochs.grp)",
            )
            .bind(TEXT_EPOCHS as i64)
            .execute(&mut *conn),
        )
    });
    if let Err(e) = pruned {
        tracing::warn!("could not delete old epochs' keys: {e}");
    }
}

/// One past epoch's keys, from the key store.
struct Archived {
    /// The key for welcome and move notes.
    notes: Option<Zeroizing<Vec<u8>>>,
    /// The SFrame base key and the wrap key, one after the other.
    voice: Option<Zeroizing<Vec<u8>>>,
    members: Vec<Member>,
    ended: Option<i64>,
}

/// The kept keys of a room's epoch: usually one, more if the room was
/// started over with a new group that reached the same epoch.
fn archived(conn: &mut SqliteConnection, room: &str, epoch: u64) -> Vec<Archived> {
    type Row = (Option<Vec<u8>>, Option<Vec<u8>>, String, Option<i64>);
    let rows: Vec<Row> = block(
        sqlx::query_as(
            "SELECT text, voice, members, ended FROM heimdall_epochs WHERE room = ? AND epoch = ?",
        )
        .bind(room)
        .bind(epoch as i64)
        .fetch_all(conn),
    )
    .unwrap_or_default();
    rows.into_iter()
        .map(|(text, voice, members, ended)| Archived {
            notes: text.map(Zeroizing::new),
            voice: voice.map(Zeroizing::new),
            members: serde_json::from_str(&members).unwrap_or_default(),
            ended,
        })
        .collect()
}

/// Who was in the room's group `group` in `epoch`, and when this device
/// saw that epoch end, from the key store.
fn archived_members(
    conn: &mut SqliteConnection,
    room: &str,
    group: &str,
    epoch: u64,
) -> (Vec<Member>, Option<i64>) {
    let row: Option<(String, Option<i64>)> = block(
        sqlx::query_as(
            "SELECT members, ended FROM heimdall_epochs WHERE room = ? AND grp = ? AND epoch = ?",
        )
        .bind(room)
        .bind(group)
        .bind(epoch as i64)
        .fetch_optional(conn),
    )
    .ok()
    .flatten();
    match row {
        Some((members, ended)) => (serde_json::from_str(&members).unwrap_or_default(), ended),
        None => (Vec::new(), None),
    }
}

/// Opens a wrapped frame sealed with a key from `base` without the live
/// replay checks: for stored history, which is old on purpose. The caller
/// tells copies apart, by the turn's id, and checks the signed time
/// against the window the server keeps.
fn open_with(
    base: &[u8],
    wrap: &[u8],
    kind: Kind,
    epoch: u64,
    binding: &[u8],
    data: &[u8],
    members: &dyn Fn(u32) -> Option<Member>,
) -> Option<Opened> {
    if frame_epoch(data)? != epoch as u8 {
        return None;
    }
    let inner = unwrap_frame(wrap, data)?;
    let frame = EncryptedFrame::try_with_meta_data(&inner, binding).ok()?;
    let key_id = frame.header().key_id();
    let mls_id = MlsKeyId::from_key_id(key_id, key_id_bits());
    if mls_id.context_id() & 1 != kind.bit() || mls_id.epoch_lsb() != epoch & 0xff {
        return None;
    }
    let key = DecryptionKey::derive_from_mls(SFRAME, &BaseKey(base), mls_id).ok()?;
    let counter = frame.header().counter();
    let media = frame.decrypt(&key).ok()?;
    let sender = u32::try_from(mls_id.member_index()).ok().and_then(members);
    Some(Opened {
        payload: media.payload().to_vec(),
        sender,
        ended: None,
        counter,
    })
}

/// Hands SFrame a base key taken from the group earlier.
struct BaseKey<'a>(&'a [u8]);

impl MlsExporter for BaseKey<'_> {
    type BaseKey = Vec<u8>;
    type Error = Infallible;

    fn export_secret(
        &self,
        _label: &str,
        _context: &[u8],
        _len: usize,
    ) -> Result<Vec<u8>, Infallible> {
        Ok(self.0.to_vec())
    }
}

/// Joins a group from its GroupInfo with an external commit, kept in
/// `provider`'s storage. A group in which nobody else's credential checks
/// out is not worth joining, and is deleted again.
fn external_join<P: OpenMlsProvider>(
    room: &str,
    provider: &P,
    info: openmls::messages::group_info::VerifiableGroupInfo,
    credential: CredentialWithKey,
    signer: &SignatureKeyPair,
) -> anyhow::Result<(MlsGroup, CommitMessageBundle)> {
    // The storage's errors differ by provider: said with Debug.
    let (mut mls, bundle) = MlsGroup::external_commit_builder()
        .with_config(join_config())
        .skip_lifetime_validation()
        .build_group(provider, info, credential)
        .map_err(|e| anyhow!("the GroupInfo does not do: {e:?}"))?
        .load_psks(provider.storage())
        .map_err(|e| anyhow!("could not join: {e:?}"))?
        .build(provider.rand(), provider.crypto(), signer, |_| true)
        .map_err(|e| anyhow!("could not join: {e:?}"))?
        .finalize(provider)
        .map_err(|e| anyhow!("could not join: {e:?}"))?;
    let own = mls.own_leaf_index();
    if !mls
        .members()
        .any(|m| m.index != own && Member::check(room, &m).is_some())
    {
        let _ = mls.delete(provider.storage());
        bail!("the GroupInfo is for a group with no member whose certificate checks out");
    }
    Ok((mls, bundle))
}

/// Stored OpenMLS values are JSON.
#[derive(Default)]
struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

type Storage<'a> = SqliteStorageProvider<'a, JsonCodec>;

/// Crypto plus storage on our connection, for one operation.
struct Provider<'a> {
    crypto: &'a RustCrypto,
    storage: Storage<'a>,
}

impl<'a> Provider<'a> {
    fn new(conn: &'a mut SqliteConnection, crypto: &'a RustCrypto) -> Provider<'a> {
        Provider {
            crypto,
            storage: Storage::new(conn),
        }
    }
}

impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = Storage<'a>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        self.crypto
    }
}

/// Exactly 32 bytes of lower-case hex, decoded in constant time (these are
/// keys).
fn unhex32(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    match base16ct::lower::decode(text, &mut out) {
        Ok(decoded) if decoded.len() == 32 => Some(out),
        _ => None,
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    base16ct::lower::decode_vec(text).ok()
}

/// A new group's id: the room id, a zero byte and 16 random bytes. A room
/// that is started over gets a new group, and the new id tells the two
/// apart, so the server cannot pass an old group off as the current one.
fn new_group_id(room: &str, crypto: &RustCrypto) -> anyhow::Result<GroupId> {
    let nonce = crypto
        .random_vec(16)
        .map_err(|e| anyhow!("no randomness: {e:?}"))?;
    Ok(GroupId::from_slice(
        &[room.as_bytes(), b"\0", &nonce].concat(),
    ))
}

/// Whether `id` is one of the room's groups, made by [`new_group_id`].
fn is_room_group(room: &str, id: &GroupId) -> bool {
    let (id, room) = (id.as_slice(), room.as_bytes());
    id.len() == room.len() + 17 && id.starts_with(room) && id[room.len()] == 0
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        // Handshakes are sealed with the room key before the server sees
        // them (`RoomKey::wrap`); text goes as application messages, which
        // MLS always encrypts; audio is SFrame.
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(TEXT_PADDING)
        .max_past_epochs(TEXT_EPOCHS)
        .sender_ratchet_configuration(text_ratchet())
        .lifetime(Lifetime::new(LEAF_LIFETIME_SECONDS))
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(TEXT_PADDING)
        .max_past_epochs(TEXT_EPOCHS)
        .sender_ratchet_configuration(text_ratchet())
        .build()
}

fn text_ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(TEXT_OUT_OF_ORDER, TEXT_AHEAD)
}

/// What a group member's credential holds: the device's certificate, the
/// identity key that signed it, and the device's signature on this one
/// membership's signing key in this one room.
#[derive(Serialize, Deserialize)]
struct Membership {
    #[serde(with = "serde_with::As::<heimdall_proto::B64>")]
    identity_key: Vec<u8>,
    cert: DeviceCert,
    #[serde(with = "serde_with::As::<heimdall_proto::B64>")]
    signature: Vec<u8>,
}

impl Membership {
    fn signed_message(room: &str, leaf_key: &[u8]) -> Vec<u8> {
        heimdall_proto::keys::signed("group member", &[room.as_bytes(), leaf_key])
    }
}

/// A device in a group, its credential checked: the certificate is signed
/// by `identity_key`, and the device vouched for its place in this room.
/// Whether `identity_key` really is `address`'s is for the app to decide,
/// from what it remembers or what the directory says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// `name@domain`, lower case.
    pub address: String,
    pub device: String,
    #[serde(with = "serde_with::As::<heimdall_proto::B64>")]
    pub identity_key: Vec<u8>,
    /// The device's own signing key, from its certificate.
    #[serde(with = "serde_with::As::<heimdall_proto::B64>")]
    pub device_key: Vec<u8>,
    /// Its place in the group.
    pub leaf: u32,
}

impl Member {
    /// Whether `other` is a device of the same account: the same address,
    /// vouched for by the same identity key.
    pub fn same_account(&self, other: &Member) -> bool {
        self.address == other.address && self.identity_key == other.identity_key
    }

    /// Checks a note this member's device signed for `room` with
    /// [`Device::sign`].
    pub fn verify(&self, room: &str, message: &[u8], signature: &[u8]) -> bool {
        heimdall_proto::keys::verify(&self.device_key, &signed_note(room, message), signature)
    }

    /// Reads and checks a group member. `None` if anything does not check out.
    fn check(room: &str, member: &openmls::group::Member) -> Option<Member> {
        Self::check_credential(
            room,
            &member.credential,
            &member.signature_key,
            member.index.u32(),
        )
    }

    /// Reads and checks a credential with the signing key it goes with, at
    /// place `leaf` in the group.
    fn check_credential(
        room: &str,
        credential: &Credential,
        leaf_key: &[u8],
        leaf: u32,
    ) -> Option<Member> {
        let membership: Membership =
            serde_json::from_slice(credential.serialized_content()).ok()?;
        let cert = &membership.cert;
        if !cert.verify(&membership.identity_key)
            || !heimdall_proto::keys::verify(
                &cert.key,
                &Membership::signed_message(room, leaf_key),
                &membership.signature,
            )
        {
            return None;
        }
        Some(Member {
            address: account::address_form(&cert.address),
            device: cert.device.clone(),
            identity_key: membership.identity_key,
            device_key: cert.key.clone(),
            leaf,
        })
    }
}

/// Checks a commit before it is applied: see [`Device::apply`]. Returns
/// the members it takes out that another account's device removed, for
/// the app to look into.
fn check_commit(
    room: &str,
    mls: &MlsGroup,
    sender: &Sender,
    staged: &StagedCommit,
) -> anyhow::Result<Vec<Removal>> {
    // Devices join only by themselves, with an external commit; any other
    // commit only takes members out, or only renews its maker's own keys
    // (no proposals at all). Nobody is ever added by someone else.
    for proposal in staged.queued_proposals() {
        match (proposal.proposal(), sender) {
            (Proposal::Remove(_), Sender::Member(_))
            | (Proposal::ExternalInit(_), Sender::NewMemberCommit) => {}
            (other, _) => bail!(
                "a commit with a {:?} proposal, which Heimdall devices never make",
                other.proposal_type()
            ),
        }
    }
    let by = match sender {
        Sender::Member(leaf) => {
            let member = mls
                .member_at(*leaf)
                .ok_or_else(|| anyhow!("a commit from an empty place in the group"))?;
            Some(Member::check(room, &member).ok_or_else(|| {
                anyhow!("a commit from a member whose certificate does not check out")
            })?)
        }
        // A joining device's credential is its new place's.
        Sender::NewMemberCommit if staged.update_path_leaf_node().is_some() => None,
        _ => bail!("a commit from outside the group"),
    };
    // The committer's place as the commit leaves it, credential and all.
    if let Some(leaf) = staged.update_path_leaf_node()
        && Member::check_credential(room, leaf.credential(), leaf.signature_key().as_slice(), 0)
            .is_none()
    {
        bail!("a commit whose maker's certificate does not check out");
    }
    // Who it takes out. A member whose credential does not check out may
    // be removed by anyone, and an account may always remove its own
    // devices; every other removal is reported. The same account means the
    // same address and the same identity key: anyone can claim an address
    // with a certificate of their own, and must not pass for its owner.
    let mut removals = Vec::new();
    if let Some(by) = by {
        for remove in staged.remove_proposals() {
            let target = mls
                .member_at(remove.remove_proposal().removed())
                .and_then(|m| Member::check(room, &m));
            if let Some(target) = target
                && !target.same_account(&by)
            {
                removals.push(Removal {
                    room: room.to_string(),
                    target,
                    by: by.clone(),
                });
            }
        }
    }
    Ok(removals)
}

fn signed_note(room: &str, message: &[u8]) -> Vec<u8> {
    heimdall_proto::keys::signed("note", &[room.as_bytes(), message])
}

/// This app install's encryption state for one account.
pub struct Device {
    conn: SqliteConnection,
    path: Option<std::path::PathBuf>,
    crypto: RustCrypto,
    /// The account, once [`Device::bind`] has said which.
    address: String,
    id: String,
    /// The device's own signing key, which the account certifies.
    device_key: SigningKey,
    /// The account secret, once this device is the account's first or has
    /// been linked.
    secret: Option<AccountSecret>,
    /// The context of this run's SFrame key ids ([`key_id_bits`]), with
    /// its lowest bit clear for the kind.
    session: u64,
    /// Frame counters of this run: audio and notes. One of each for all
    /// groups and epochs, so it never repeats under one key, whatever
    /// happens to the groups.
    counters: [MonotonicCounter; 2],
    groups: HashMap<String, Group>,
    /// Removals by other accounts' devices, for the app to look into.
    removals: Vec<Removal>,
    /// How long keys of past epochs are kept for stored history: text,
    /// then voice ([`Device::keep_history_keys`]).
    windows: (Duration, Duration),
}

/// The key store is open in another app (or another copy of this one):
/// two at once would reuse each other's keys and counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyStoreInUse;

impl std::fmt::Display for KeyStoreInUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this account is open in another Heimdall app")
    }
}

impl std::error::Error for KeyStoreInUse {}

/// The key store was asked to be encrypted, but this build's SQLite cannot
/// encrypt (it is not SQLCipher).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoCipher;

impl std::fmt::Display for NoCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("this build cannot encrypt the key store (it was built without SQLCipher)")
    }
}

impl std::error::Error for NoCipher {}

/// Whether this build's SQLite is SQLCipher, so that key stores (and any
/// other database of the app) can be encrypted with a key.
pub async fn cipher_available() -> bool {
    let Ok(mut conn) = SqliteConnection::connect("sqlite::memory:").await else {
        return false;
    };
    has_cipher(&mut conn).await
}

async fn has_cipher(conn: &mut SqliteConnection) -> bool {
    sqlx::query_scalar::<_, String>("PRAGMA cipher_version")
        .fetch_optional(conn)
        .await
        .ok()
        .flatten()
        .is_some()
}

/// The value of SQLCipher's `key` pragma for a raw 32-byte key: for the
/// app's other databases, which are opened with the same key.
pub fn cipher_pragma(key: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(format!("\"x'{}'\"", base16ct::lower::encode_string(key)))
}

/// Whether a database error means another connection holds the lock.
fn locked(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::Database(e) => e
            .code()
            .and_then(|c| c.parse::<i32>().ok())
            // SQLITE_BUSY, SQLITE_LOCKED and their extended codes.
            .is_some_and(|c| matches!(c & 0xff, 5 | 6)),
        _ => false,
    }
}

/// A frame or note, opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub payload: Vec<u8>,
    /// Which member's place in the group sealed it, while this device
    /// still holds that epoch's keys. Any member could claim another's
    /// place, so this is a hint; signed notes say who is talking.
    pub sender: Option<Member>,
    /// For a frame or message of a past epoch, live or stored: when this
    /// device saw that epoch end (seconds since 1970). A message signed later than
    /// that, give or take clock drift, was not sent in that epoch: someone
    /// who kept its keys made it. `None` for the current epoch.
    pub ended: Option<i64>,
    /// The frame's counter, which is sealed with it, unlike the server's
    /// `seq`. A sender counts its audio frames and its notes apart, each
    /// up by one per frame, so a turn's audio frames have consecutive
    /// counters: use them to put frames in order and to notice lost ones.
    pub counter: u64,
}

/// Why a frame or note was not opened.
#[derive(Debug)]
pub enum OpenError {
    /// It was opened before, or it is too far behind the newest one from
    /// its sender to tell. Expected when datagrams come late or twice: drop
    /// it without a word.
    Replayed,
    /// A text message this device sent itself. MLS does not let a device
    /// open its own messages: it knows what it sent.
    Own,
    /// It does not open: not for this room, turn or kind, from an epoch
    /// whose keys are gone, or tampered with.
    Failed(anyhow::Error),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Replayed => f.write_str("a frame that was already played, or came too late"),
            OpenError::Own => f.write_str("a message this device sent itself"),
            OpenError::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            OpenError::Replayed | OpenError::Own => None,
            OpenError::Failed(e) => Some(e.as_ref()),
        }
    }
}

impl From<anyhow::Error> for OpenError {
    fn from(e: anyhow::Error) -> OpenError {
        OpenError::Failed(e)
    }
}

/// `OpenError::Failed` from anything that converts to `anyhow::Error`.
fn failed(e: impl Into<anyhow::Error>) -> OpenError {
    OpenError::Failed(e.into())
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("identity", &self.identity())
            .finish_non_exhaustive()
    }
}

/// Where the copy of a key store made before migration `first` goes:
/// beside it, `keys.db.before-NUMBER`.
fn store_copy_path(path: &Path, first: i64) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".before-{first}"));
    path.with_file_name(name)
}

/// The copies made before migrations beside the key store at `path`.
fn store_copies(path: &Path) -> Vec<std::path::PathBuf> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let prefix = format!("{name}.before-");
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let mut found: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix(&prefix))
                .is_some_and(|n| n.parse::<i64>().is_ok())
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

/// The migrations of the MLS storage that `conn` has run.
async fn applied_store_migrations(conn: &mut SqliteConnection) -> anyhow::Result<Vec<i64>> {
    let known: Option<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_openmls_sqlx_migrations'",
    )
    .fetch_optional(&mut *conn)
    .await?;
    if known.is_none() {
        return Ok(Vec::new());
    }
    Ok(
        sqlx::query_scalar("SELECT version FROM _openmls_sqlx_migrations WHERE success")
            .fetch_all(&mut *conn)
            .await?,
    )
}

/// Copies a key store whose layout is about to change, so that a failed
/// update loses no keys: with `VACUUM INTO`, which seals the copy with the
/// store's own key under SQLCipher, to `keys.db.before-NUMBER` beside it.
/// The copy holds secrets the store has since deleted, so it is deleted
/// as soon as the store has opened after the update
/// ([`Device::open_with_key`]); one that is still there is from an update
/// that did not finish, and is kept as it is rather than replaced by a
/// copy of the half-updated store. A new store has nothing to copy.
///
/// The layout changes when the MLS storage library has migrations the
/// store has not run. The library does not list them, so they are learned
/// by running them on a store in memory.
async fn copy_before_migrating(conn: &mut SqliteConnection, path: &Path) -> anyhow::Result<()> {
    let applied = applied_store_migrations(conn).await?;
    if applied.is_empty() {
        return Ok(());
    }
    let mut scratch = SqliteConnection::connect("sqlite::memory:").await?;
    Storage::new(&mut scratch)
        .run_migrations()
        .context("listing the key store's migrations")?;
    let known = applied_store_migrations(&mut scratch).await?;
    let _ = scratch.close().await;
    let Some(first) = known.into_iter().filter(|v| !applied.contains(v)).min() else {
        return Ok(());
    };
    if !store_copies(path).is_empty() {
        tracing::warn!("keeping the key store's copy from an update that did not finish");
        return Ok(());
    }
    let copy = store_copy_path(path, first);
    sqlx::query("VACUUM INTO ?")
        .bind(copy.to_string_lossy().into_owned())
        .execute(&mut *conn)
        .await
        .with_context(|| {
            format!(
                "copying the key store to {} before updating it",
                copy.display()
            )
        })?;
    tracing::info!("copied the key store before updating its layout");
    Ok(())
}

/// Deletes the copies made before an update, which hold secrets deleted
/// from the store since.
fn delete_store_copies(path: &Path) -> anyhow::Result<()> {
    for copy in store_copies(path) {
        std::fs::remove_file(&copy).with_context(|| format!("deleting {}", copy.display()))?;
    }
    Ok(())
}

impl Device {
    /// Opens the key store at `path`, making it on first use, or a
    /// throwaway one in memory with `None`. Its device id is ready at once,
    /// for logging in; [`Device::bind`] then says whose it is. The file is
    /// not encrypted: see [`Device::open_with_key`].
    pub async fn open(path: Option<&Path>) -> anyhow::Result<Device> {
        Self::open_with_key(path, None).await
    }

    /// As [`Device::open`], with the whole file encrypted under `key` by
    /// SQLCipher. Fails with [`NoCipher`] if this build has none
    /// ([`cipher_available`]). A store made without a key, or with another
    /// one, does not open.
    pub async fn open_with_key(
        path: Option<&Path>,
        key: Option<&[u8; 32]>,
    ) -> anyhow::Result<Device> {
        let mut conn = match path {
            Some(path) => {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)
                        .with_context(|| format!("making {}", dir.display()))?;
                    // Keys are for this user's eyes only.
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
                    }
                }
                let mut options = SqliteConnectOptions::new()
                    .filename(path)
                    .create_if_missing(true);
                if let Some(key) = key {
                    // Before anything else is read or written.
                    options = options.pragma("key", cipher_pragma(key).to_string());
                }
                let opened = options
                    // One app at a time: the lock is taken at the first
                    // write below and held until the store is closed.
                    .locking_mode(SqliteLockingMode::Exclusive)
                    .busy_timeout(Duration::from_secs(2))
                    // Deleted secrets are overwritten with zeros, not just
                    // marked free ([`scrub`] empties the log as well).
                    .pragma("secure_delete", "ON")
                    // Every audio frame heard writes its counter, so writes
                    // must be cheap: a write-ahead log, synced at checkpoints.
                    // A crash of the app loses nothing; a power cut may lose
                    // the last moments.
                    .journal_mode(SqliteJournalMode::Wal)
                    .synchronous(SqliteSynchronous::Normal)
                    .connect()
                    .await;
                let mut conn = match opened {
                    Err(e) if locked(&e) => return Err(KeyStoreInUse.into()),
                    other => other
                        .with_context(|| format!("opening the key store {}", path.display()))?,
                };
                if key.is_some() && !has_cipher(&mut conn).await {
                    return Err(NoCipher.into());
                }
                // Takes the lock now, so a second app is told at once.
                match sqlx::query("BEGIN EXCLUSIVE").execute(&mut conn).await {
                    Err(e) if locked(&e) => return Err(KeyStoreInUse.into()),
                    other => other.with_context(|| {
                        format!(
                            "the key store {} does not open with this device's key: it was made by an older Heimdall, or its key was lost",
                            path.display()
                        )
                    })?,
                };
                sqlx::query("COMMIT").execute(&mut conn).await?;
                conn
            }
            None => SqliteConnection::connect("sqlite::memory:").await?,
        };
        if let Some(path) = path {
            copy_before_migrating(&mut conn, path).await?;
        }
        Storage::new(&mut conn)
            .run_migrations()
            .context("preparing the key store")?;
        sqlx::query("CREATE TABLE IF NOT EXISTS heimdall_device (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .execute(&mut conn)
            .await?;
        match get(&mut conn, "format").await? {
            Some(format) if format == STORE_FORMAT => {}
            None if get(&mut conn, "id").await?.is_none() => {
                set(&mut conn, "format", STORE_FORMAT).await?;
            }
            _ => bail!(
                "this key store was made by an older Heimdall and cannot be used: delete it and link this device again"
            ),
        }
        // The highest frame counter opened with each audio key, by group,
        // epoch and SFrame key id, so a frame never plays twice, not even
        // after a restart.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS heimdall_frames (grp TEXT NOT NULL, epoch INTEGER NOT NULL, \
             key_id INTEGER NOT NULL, counter INTEGER NOT NULL, PRIMARY KEY (grp, epoch, key_id))",
        )
        .execute(&mut conn)
        .await?;
        // Keys of past epochs, kept for reading stored history after the
        // group has moved on: the key for welcome and move notes (`text`)
        // and the voice keys (`voice`: the SFrame base key and the wrap
        // key) apart, each deleted once its window has passed since the
        // epoch ended. With the members of the epoch, to say who sealed
        // what. See [`Device::keep_history_keys`].
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS heimdall_epochs (room TEXT NOT NULL, grp TEXT NOT NULL, \
             epoch INTEGER NOT NULL, text BLOB, voice BLOB, members TEXT NOT NULL, \
             ended INTEGER, PRIMARY KEY (room, grp, epoch))",
        )
        .execute(&mut conn)
        .await?;

        let crypto = RustCrypto::default();
        let address = get(&mut conn, "address").await?.unwrap_or_default();
        let id = match get(&mut conn, "id").await? {
            Some(id) => id,
            None => base16ct::lower::encode_string(
                &crypto
                    .random_vec(16)
                    .map_err(|e| anyhow!("no randomness: {e:?}"))?,
            ),
        };
        let device_key = Zeroizing::new(
            get(&mut conn, "device_key")
                .await?
                .map(Zeroizing::new)
                .and_then(|k| unhex32(&k))
                .unwrap_or_else(random32),
        );
        let secret = get(&mut conn, "secret")
            .await?
            .map(Zeroizing::new)
            .and_then(|k| unhex32(&k))
            .map(|k| AccountSecret::from_bytes(*Zeroizing::new(k)));
        // New for every run: the count of runs, raised and kept before it
        // is used, and fresh random bits from the operating system, in
        // case the key store was put back from a backup or a snapshot.
        let runs = get(&mut conn, "runs")
            .await?
            .and_then(|r| r.parse::<u64>().ok())
            .unwrap_or(0)
            .wrapping_add(1);
        set(&mut conn, "runs", &runs.to_string()).await?;
        let session = {
            use rand::RngCore;
            run_context(runs, rand::rngs::OsRng.next_u64())
        };
        set(&mut conn, "id", &id).await?;
        set(
            &mut conn,
            "device_key",
            &Zeroizing::new(base16ct::lower::encode_string(&*device_key)),
        )
        .await?;
        // How long past epochs' keys are kept, as last set; what ran out
        // while the app was closed goes now.
        let windows = get(&mut conn, "history_windows")
            .await?
            .and_then(|w| {
                let (text, voice) = w.split_once(' ')?;
                Some((
                    Duration::from_secs(text.parse().ok()?),
                    Duration::from_secs(voice.parse().ok()?),
                ))
            })
            .unwrap_or((Duration::ZERO, Duration::ZERO));
        prune_archive(&mut conn, windows);
        scrub(&mut conn);
        // The store opened after any update: a copy from before it is no
        // longer needed.
        if let Some(path) = path {
            delete_store_copies(path)?;
        }
        Ok(Device {
            conn,
            path: path.map(Path::to_path_buf),
            crypto,
            address,
            id,
            device_key: SigningKey::from_bytes(&device_key),
            secret,
            session,
            counters: [MonotonicCounter::default(), MonotonicCounter::default()],
            groups: HashMap::new(),
            removals: Vec::new(),
            windows,
        })
    }

    /// Says which account (`name@domain`) this device belongs to, as the
    /// server spelled it at login. A key store serves one account only.
    pub async fn bind(&mut self, address: &str) -> anyhow::Result<()> {
        let address = account::address_form(address);
        if !self.address.is_empty() && self.address != address {
            bail!(
                "this device's keys belong to {}, not {address}",
                self.address
            );
        }
        set(&mut self.conn, "address", &address).await?;
        self.address = address;
        Ok(())
    }

    /// Keeps the account secret: this is the account's first device, it was
    /// linked, or the account started over.
    pub async fn set_secret(&mut self, secret: AccountSecret) -> anyhow::Result<()> {
        set(
            &mut self.conn,
            "secret",
            &Zeroizing::new(base16ct::lower::encode_string(secret.as_bytes())),
        )
        .await?;
        self.secret = Some(secret);
        // Any secret before it is gone from the log too.
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut self.conn)
            .await?;
        Ok(())
    }

    /// Forgets the account secret: the account started over elsewhere, so
    /// this device has to be linked again.
    pub async fn clear_secret(&mut self) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM heimdall_device WHERE key = 'secret'")
            .execute(&mut self.conn)
            .await?;
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut self.conn)
            .await?;
        self.secret = None;
        Ok(())
    }

    /// The account secret, if this device has it.
    pub fn secret(&self) -> Option<&AccountSecret> {
        self.secret.as_ref()
    }

    /// Deletes this device's keys for good, for logging out. The server is
    /// told separately; afterwards this install is a new device.
    pub async fn destroy(self) -> anyhow::Result<()> {
        let Device { conn, path, .. } = self;
        conn.close().await?;
        if let Some(path) = path {
            delete_store_copies(&path)?;
            let name = path.to_string_lossy().into_owned();
            for file in [
                name.clone(),
                format!("{name}-wal"),
                format!("{name}-shm"),
                format!("{name}-journal"),
            ] {
                match std::fs::remove_file(&file) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e).with_context(|| format!("deleting {file}")),
                }
            }
        }
        Ok(())
    }

    /// Keeps a small value on this device, under `key`, such as a copy of
    /// what the server holds, to notice if it is handed back older.
    pub async fn remember(&mut self, key: &str, value: &str) -> anyhow::Result<()> {
        set(&mut self.conn, &format!("app:{key}"), value).await
    }

    /// A value kept with [`Device::remember`].
    pub async fn recall(&mut self, key: &str) -> anyhow::Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT value FROM heimdall_device WHERE key = ?")
                .bind(format!("app:{key}"))
                .fetch_optional(&mut self.conn)
                .await?,
        )
    }

    /// This install's id, registered with the server at login.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The account this device is bound to, `name@domain` in lower case.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// `name@domain#id`. Only meaningful once bound.
    pub fn identity(&self) -> String {
        format!("{}#{}", self.address, self.id)
    }

    /// Signs a note for `room` with this device's key, so members can tell
    /// it came from this device and no other ([`Member::verify`]).
    pub fn sign(&self, room: &str, message: &[u8]) -> Vec<u8> {
        self.device_key
            .sign(&signed_note(room, message))
            .to_bytes()
            .to_vec()
    }

    /// The device's public signing key.
    pub fn device_key(&self) -> Vec<u8> {
        self.device_key.verifying_key().to_bytes().to_vec()
    }

    /// This device's certificate, once bound and holding the account secret.
    pub fn cert(&self) -> Option<DeviceCert> {
        let secret = self.secret.as_ref()?;
        (!self.address.is_empty())
            .then(|| secret.certify(&self.address, &self.id, &self.device_key()))
    }

    fn ready_to_join(&self) -> anyhow::Result<(DeviceCert, Vec<u8>)> {
        let cert = self
            .cert()
            .ok_or_else(|| anyhow!("this device is not linked to its account yet"))?;
        Ok((
            cert,
            self.secret.as_ref().expect("cert needs it").identity_key(),
        ))
    }

    /// The group, loaded from storage if need be.
    fn load<'g>(
        groups: &'g mut HashMap<String, Group>,
        conn: &mut SqliteConnection,
        crypto: &RustCrypto,
        room: &str,
    ) -> Option<&'g mut Group> {
        if !groups.contains_key(room) {
            // A group made or joined in an earlier run that the server never
            // confirmed is not the room's: the room keeps the group it had.
            drop_unconfirmed(conn, room);
            let id = current_group_id(conn, room)?;
            let provider = Provider::new(conn, crypto);
            let mut mls = MlsGroup::load(&provider.storage, &id).ok().flatten()?;
            // A change of ours that was never answered (the app stopped):
            // the server will tell us what happened.
            if mls.pending_commit().is_some() {
                let _ = mls.clear_pending_commit(&provider.storage);
            }
            let group = Group::new(room, mls, None, crypto);
            archive(conn, room, &group);
            groups.insert(room.to_string(), group);
        }
        groups.get_mut(room)
    }

    fn group(&mut self, room: &str) -> Option<&mut Group> {
        Self::load(&mut self.groups, &mut self.conn, &self.crypto, room)
    }

    /// The epoch we are in, if we are in the room's group.
    pub fn epoch(&mut self, room: &str) -> Option<u64> {
        self.group(room)
            .filter(|g| g.mls.is_active())
            .map(|g| g.mls.epoch().as_u64())
    }

    /// Whether we are in the group and the server agrees, so audio can go
    /// out to it.
    pub fn is_ready(&mut self, room: &str) -> bool {
        self.group(room).is_some_and(|g| g.ready())
    }

    /// Whether a change of ours to the group waits for the server.
    pub fn is_waiting(&mut self, room: &str) -> bool {
        self.group(room).is_some_and(|g| g.pending.is_some())
    }

    /// The group's members whose credentials check out.
    pub fn members(&mut self, room: &str) -> Vec<Member> {
        match self.group(room) {
            Some(g) if g.mls.is_active() => g
                .mls
                .members()
                .filter_map(|m| Member::check(room, &m))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Forgets the room's group: we left it, or our copy is no good. A
    /// group made or joined that waits for the server goes too.
    pub fn forget(&mut self, room: &str) {
        // The unconfirmed group first, if any, then the one before it.
        for _ in 0..2 {
            if Self::load(&mut self.groups, &mut self.conn, &self.crypto, room).is_none() {
                break;
            }
            let mut g = self.groups.remove(room).expect("just loaded");
            if g.unconfirmed() {
                let _ = clear_unconfirmed(&mut self.conn, room);
            } else {
                // Remember how far the group got, so the server cannot have
                // this device join it again at an older epoch.
                let _ = raise_seen(&mut self.conn, g.mls.group_id(), g.mls.epoch().as_u64());
            }
            delete_group(&mut self.conn, &mut g.mls);
        }
        // The room's last epochs end now: their kept keys go once their
        // windows are over, like any other's.
        let _ = block(
            sqlx::query("UPDATE heimdall_epochs SET ended = ? WHERE room = ? AND ended IS NULL")
                .bind(now_secs())
                .bind(room)
                .execute(&mut self.conn),
        );
        prune_archive(&mut self.conn, self.windows);
        // Who was in its epochs is of no more use without the group.
        let _ = block(
            sqlx::query(
                "DELETE FROM heimdall_epochs WHERE room = ? AND text IS NULL AND voice IS NULL",
            )
            .bind(room)
            .execute(&mut self.conn),
        );
        scrub(&mut self.conn);
    }

    /// Drops a group made or joined that the server has not taken (yet),
    /// leaving the room with the group it had before, if any.
    fn discard_unconfirmed(&mut self, room: &str) {
        if !self.groups.get(room).is_some_and(Group::unconfirmed) {
            return;
        }
        let mut g = self.groups.remove(room).expect("just checked");
        delete_group(&mut self.conn, &mut g.mls);
        let _ = clear_unconfirmed(&mut self.conn, room);
        scrub(&mut self.conn);
    }

    /// A new signing key for one group membership, vouched for by this
    /// device. Each membership gets its own, so a device that joins again
    /// never clashes with its old place in the group, which is taken out
    /// afterwards.
    fn new_signer(&mut self, room: &str) -> anyhow::Result<(SignatureKeyPair, CredentialWithKey)> {
        let (signer, credential) = self.membership(room)?;
        signer.store(&Storage::new(&mut self.conn))?;
        Ok((signer, credential))
    }

    /// A signing key and credential for one group membership, as
    /// [`Device::new_signer`], not kept.
    fn membership(&self, room: &str) -> anyhow::Result<(SignatureKeyPair, CredentialWithKey)> {
        let (cert, identity_key) = self.ready_to_join()?;
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())?;
        let signature = self
            .device_key
            .sign(&Membership::signed_message(room, signer.public()))
            .to_bytes()
            .to_vec();
        let membership = Membership {
            identity_key,
            cert,
            signature,
        };
        let credential = BasicCredential::new(serde_json::to_vec(&membership)?);
        let with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };
        Ok((signer, with_key))
    }

    fn signer(conn: &mut SqliteConnection, mls: &MlsGroup) -> anyhow::Result<SignatureKeyPair> {
        let leaf = mls
            .own_leaf_node()
            .ok_or_else(|| anyhow!("not in the group"))?;
        SignatureKeyPair::read(
            &Storage::new(conn),
            leaf.signature_key().as_slice(),
            CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| anyhow!("the signing key for this group is missing"))
    }

    /// Makes a new group for the room with only this device in it. Returns
    /// its GroupInfo, sealed with the room key, for the server to keep.
    /// Until [`Device::accepted`], the group is not used, and the group the
    /// room had before is kept: if the server turns this one away, or the
    /// app stops before it answers, the room still has it.
    pub fn create(&mut self, room: &RoomKey) -> anyhow::Result<Vec<u8>> {
        let id = room.id();
        self.discard_unconfirmed(&id);
        let (signer, credential) = self.new_signer(&id)?;
        let group = new_group_id(&id, &self.crypto)?;
        set_unconfirmed(&mut self.conn, &id, &group)?;
        let provider = Provider::new(&mut self.conn, &self.crypto);
        let mls =
            MlsGroup::new_with_group_id(&provider, &signer, &create_config(), group, credential)?;
        let info = mls
            .export_group_info(provider.crypto(), &signer, true)?
            .tls_serialize_detached()?;
        let epoch = mls.epoch().as_u64();
        self.groups.insert(
            id.clone(),
            Group::new(&id, mls, Some(Pending::Create), &self.crypto),
        );
        Ok(room.wrap_info(epoch, &info))
    }

    /// Joins a room's group from the sealed GroupInfo the server keeps for
    /// `epoch`, the epoch the server says the room is at. The seal only
    /// shows that some member made the GroupInfo for that epoch; the server
    /// could still offer an older one along with its older epoch. So this
    /// device remembers the highest epoch it has been in of each group, as
    /// the server took it, and the groups a room left behind when it was
    /// started over, and refuses to join any of those again.
    ///
    /// Everything about the GroupInfo is checked before anything changes.
    /// Joining another group than the room's current one keeps the current
    /// one until [`Device::accepted`]; only then is it left behind.
    pub fn join(
        &mut self,
        room: &RoomKey,
        epoch: u64,
        group_info: &[u8],
    ) -> anyhow::Result<Commit> {
        let id = room.id();
        let info = room
            .unwrap_info(epoch, group_info)
            .context("the room's GroupInfo does not open with its key for this epoch")?;
        let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(&info)
            .context("unreadable GroupInfo")?
            .extract()
        else {
            bail!("not a GroupInfo");
        };
        if !is_room_group(&id, info.group_id()) {
            bail!("the GroupInfo is for another group");
        }
        if info.epoch().as_u64() != epoch {
            bail!("the GroupInfo is for another epoch than the server says");
        }
        let group = info.group_id().clone();
        match seen(&mut self.conn, &group)? {
            Seen::Left => {
                bail!("the server offered the group this room had before it was started over")
            }
            Seen::Epoch(highest) if epoch < highest => bail!(
                "the server offered the room's group at epoch {epoch}, older than epoch {highest} this device has seen"
            ),
            _ => {}
        }
        self.ready_to_join()?;
        self.discard_unconfirmed(&id);
        if current_group_id(&mut self.conn, &id).as_ref() == Some(&group) {
            // Our copy of this same group is no good and is replaced, as
            // the two share the group's place in the key store: but only
            // by one that works, so it is tried on a throwaway store first.
            let (signer, credential) = self.membership(&id)?;
            let scratch = openmls_rust_crypto::OpenMlsRustCrypto::default();
            external_join(&id, &scratch, info.clone(), credential, &signer)?;
            self.forget(&id);
        }
        let (signer, credential) = self.new_signer(&id)?;
        set_unconfirmed(&mut self.conn, &id, &group)?;
        let provider = Provider::new(&mut self.conn, &self.crypto);
        let (mls, bundle) = match external_join(&id, &provider, info, credential, &signer) {
            Ok(done) => done,
            Err(e) => {
                let _ = SignatureKeyPair::delete(
                    &Storage::new(&mut self.conn),
                    signer.public(),
                    CIPHERSUITE.signature_algorithm(),
                );
                let _ = clear_unconfirmed(&mut self.conn, &id);
                scrub(&mut self.conn);
                return Err(e);
            }
        };
        // The epoch is only counted as seen once the server takes the
        // join (`accepted`): anyone with the room key can seal a GroupInfo
        // of this group at a made-up epoch, and counting that would bar
        // the real group's.
        let provider = Provider::new(&mut self.conn, &self.crypto);
        let commit = room.wrap(&bundle.commit().tls_serialize_detached()?);
        let group_info = room.wrap_info(
            mls.epoch().as_u64(),
            &mls.export_group_info(provider.crypto(), &signer, true)?
                .tls_serialize_detached()?,
        );
        self.groups.insert(
            id.clone(),
            Group::new(&id, mls, Some(Pending::Join), &self.crypto),
        );
        Ok(Commit {
            epoch,
            commit,
            group_info,
        })
    }

    /// Takes out members that should not be in the group: those whose
    /// credentials do not check out, those `keep` turns down, and old
    /// places of this device. Returns the commit to send, or `None` when
    /// nothing needs doing (or a change of ours is already waiting).
    pub fn tidy(
        &mut self,
        room: &RoomKey,
        keep: &dyn Fn(&Member) -> bool,
    ) -> anyhow::Result<Option<Commit>> {
        let id = room.id();
        let (address, me) = (self.address.clone(), self.id.clone());
        let identity_key = self.secret.as_ref().map(AccountSecret::identity_key);
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id) else {
            return Ok(None);
        };
        if g.pending.is_some() || !g.mls.is_active() {
            return Ok(None);
        }
        let own = g.mls.own_leaf_index();
        let stale: Vec<LeafNodeIndex> = g
            .mls
            .members()
            .filter(|m| m.index != own)
            .filter(|m| match Member::check(&id, m) {
                // An old place of this device: its own address, identity
                // key and device id. One that only claims them is for
                // `keep` to judge.
                Some(member) => {
                    (member.address == address
                        && Some(&member.identity_key) == identity_key.as_ref()
                        && member.device == me)
                        || !keep(&member)
                }
                None => true,
            })
            .map(|m| m.index)
            .collect();
        if stale.is_empty() {
            return Ok(None);
        }
        let signer = Self::signer(conn, &g.mls)?;
        let epoch = g.mls.epoch().as_u64();
        let provider = Provider::new(conn, crypto);
        let bundle = g
            .mls
            .commit_builder()
            .propose_removals(stale)
            .load_psks(provider.storage())?
            .create_group_info(true)
            .build(provider.rand(), provider.crypto(), &signer, |_| true)?
            .stage_commit(&provider)?;
        let (commit, _, info) = bundle.into_messages();
        let info = info.ok_or_else(|| anyhow!("no GroupInfo for the next epoch"))?;
        g.pending = Some(Pending::Commit);
        Ok(Some(Commit {
            epoch,
            commit: room.wrap(&commit.tls_serialize_detached()?),
            group_info: room.wrap_info(epoch + 1, &info.tls_serialize_detached()?),
        }))
    }

    /// Renews this device's own keys in the room's group: a commit with
    /// nothing in it but a new path of keys from this device's place up.
    /// Whoever copied this device's group keys before cannot read on after
    /// it (post-compromise security), unless they also hold its signing
    /// keys. Returns the commit to send, or `None` when it cannot be made
    /// now (not in the group, or a change of ours is already waiting).
    pub fn update(&mut self, room: &RoomKey) -> anyhow::Result<Option<Commit>> {
        let id = room.id();
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id) else {
            return Ok(None);
        };
        if g.pending.is_some() || !g.mls.is_active() {
            return Ok(None);
        }
        let signer = Self::signer(conn, &g.mls)?;
        let epoch = g.mls.epoch().as_u64();
        let provider = Provider::new(conn, crypto);
        let bundle = g
            .mls
            .commit_builder()
            .force_self_update(true)
            .load_psks(provider.storage())?
            .create_group_info(true)
            .build(provider.rand(), provider.crypto(), &signer, |_| true)?
            .stage_commit(&provider)?;
        let (commit, _, info) = bundle.into_messages();
        let info = info.ok_or_else(|| anyhow!("no GroupInfo for the next epoch"))?;
        g.pending = Some(Pending::Commit);
        Ok(Some(Commit {
            epoch,
            commit: room.wrap(&commit.tls_serialize_detached()?),
            group_info: room.wrap_info(epoch + 1, &info.tls_serialize_detached()?),
        }))
    }

    /// Members that other accounts' devices took out of groups since this
    /// was last asked: both the member and whoever removed it held
    /// credentials that check out. Every member merges such a commit, as
    /// the server has ordered it and refusing would only split the group;
    /// whether the removal was right (a ban, a device its account took
    /// off) is for the app to judge afterwards, from data every member
    /// has.
    pub fn take_removals(&mut self) -> Vec<Removal> {
        std::mem::take(&mut self.removals)
    }

    /// The server took our change: the group is now in `epoch`. For a
    /// group we made or joined, it is now the room's group, and the one
    /// the room had before, if another, is left behind for good.
    pub fn accepted(&mut self, room: &str, epoch: u64) -> anyhow::Result<()> {
        let Device {
            groups,
            conn,
            crypto,
            windows,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        // A commit takes the group one epoch on; a join is already there.
        let ours = g.mls.epoch().as_u64() + (g.pending == Some(Pending::Commit)) as u64;
        if ours != epoch {
            bail!("the server has the room at epoch {epoch}, and this device at {ours}");
        }
        match g.pending.take() {
            Some(Pending::Commit) => {
                let provider = Provider::new(conn, crypto);
                g.mls.merge_pending_commit(&provider)?;
            }
            Some(Pending::Create | Pending::Join) => {
                let new = g.mls.group_id().clone();
                if let Some(old) = current_group_id(conn, room)
                    && old != new
                {
                    let stored = MlsGroup::load(&Storage::new(conn), &old).ok().flatten();
                    if let Some(mut before) = stored {
                        delete_group(conn, &mut before);
                    }
                    set_left(conn, &old)?;
                }
                set_current_group(conn, room, &new)?;
                clear_unconfirmed(conn, room)?;
            }
            None => {}
        }
        g.refresh_keys(room, crypto);
        archive(conn, room, g);
        prune_archive(conn, *windows);
        prune_heard(conn, g);
        raise_seen(conn, g.mls.group_id(), g.mls.epoch().as_u64())?;
        scrub(conn);
        Ok(())
    }

    /// The server turned our change away: someone else's came first. A
    /// group we made or joined is dropped, and the room keeps the group it
    /// had before, if any.
    pub fn rejected(&mut self, room: &str) {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, room) else {
            return;
        };
        match g.pending {
            Some(Pending::Commit) => {
                g.pending = None;
                let _ = g.mls.clear_pending_commit(&Storage::new(conn));
            }
            Some(Pending::Create | Pending::Join) => self.discard_unconfirmed(room),
            None => {}
        }
    }

    /// Applies a sealed commit the server passed on, made in `epoch`.
    ///
    /// The commit is checked first, and refused with an error if it does
    /// more than Heimdall devices ever do: a member's commit may only take
    /// members out or renew its own keys, and a device joining (an
    /// external commit) may only add itself. Whoever made it must hold a credential that checks out
    /// ([`Member`]). Whether that member *should* be there is for the app to
    /// say; such members are taken out afterwards by [`Device::tidy`].
    /// After a refused commit this device is out of step with the others,
    /// so the app joins the group afresh.
    pub fn apply(&mut self, room: &RoomKey, epoch: u64, commit: &[u8]) -> anyhow::Result<Applied> {
        let id = room.id();
        let Device {
            groups,
            conn,
            crypto,
            windows,
            removals,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id) else {
            return Ok(Applied::NotInGroup);
        };
        if g.unconfirmed() || !g.mls.is_active() {
            return Ok(Applied::Stale);
        }
        let local = g.mls.epoch().as_u64();
        if epoch < local {
            return Ok(Applied::Stale);
        }
        if epoch > local {
            return Ok(Applied::Behind);
        }
        let provider = Provider::new(conn, crypto);
        if g.pending.take() == Some(Pending::Commit) {
            // Someone else's change won; ours is turned away.
            g.mls.clear_pending_commit(&provider.storage)?;
        }
        let commit = room
            .unwrap(commit)
            .context("a commit that does not open with the room key")?;
        let message = MlsMessageIn::tls_deserialize_exact(&commit)
            .context("unreadable commit")?
            .try_into_protocol_message()
            .map_err(|e| anyhow!("not a group message: {e:?}"))?;
        let processed = g.mls.process_message(&provider, message)?;
        let sender = processed.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            bail!("expected a commit");
        };
        let removed = check_commit(&id, &g.mls, &sender, &staged)?;
        g.mls.merge_staged_commit(&provider, *staged)?;
        removals.extend(removed);
        if g.mls.is_active() {
            g.refresh_keys(&id, crypto);
            archive(conn, &id, g);
            prune_archive(conn, *windows);
            prune_heard(conn, g);
            raise_seen(conn, g.mls.group_id(), g.mls.epoch().as_u64())?;
            scrub(conn);
            return Ok(Applied::Merged);
        }
        self.forget(&id);
        Ok(Applied::Removed)
    }

    /// Seals a note for the room.
    pub fn encrypt(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.seal_frame(room, Kind::Note, NOTE_BINDING, payload)
    }

    /// Seals one audio frame of a turn for the room.
    pub fn encrypt_audio(
        &mut self,
        room: &str,
        turn: &Turn,
        payload: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        self.seal_frame(room, Kind::Audio, &audio_binding(turn), payload)
    }

    /// Opens a note from the room.
    pub fn decrypt(&mut self, room: &str, data: &[u8]) -> Result<Opened, OpenError> {
        self.open_frame(room, Kind::Note, NOTE_BINDING, data)
    }

    /// Opens one audio frame of a turn from the room. A frame from any
    /// other turn does not open.
    pub fn decrypt_audio(
        &mut self,
        room: &str,
        turn: &Turn,
        data: &[u8],
    ) -> Result<Opened, OpenError> {
        self.open_frame(room, Kind::Audio, &audio_binding(turn), data)
    }

    /// Seals a text message for the room as an MLS application message
    /// (RFC 9420 section 6.3): encrypted with a key used once, signed by
    /// this device's place in the group, padded, and with the sender
    /// encrypted too. What stays readable to the server is the group's id
    /// and the epoch. This device cannot open it again itself
    /// ([`OpenError::Own`]).
    pub fn seal_text(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        if !g.ready() {
            bail!("the room is not ready");
        }
        let signer = Self::signer(conn, &g.mls)?;
        let provider = Provider::new(conn, crypto);
        let message = g
            .mls
            .create_message(&provider, &signer, payload)
            .map_err(|e| anyhow!("could not seal a message: {e}"))?;
        Ok(message.tls_serialize_detached()?)
    }

    /// Opens a text message sealed with [`Device::seal_text`], live or
    /// from stored history: from this epoch or one of the last
    /// [`TEXT_EPOCHS`] this device was in. MLS checks the sender's
    /// signature and gives each message a key of its own, deleted once
    /// used: a message opens once, so a copy played again does not open
    /// ([`OpenError::Replayed`]). Keep what was opened. For a message of a
    /// past epoch, check the signed time against [`Opened::ended`].
    pub fn open_text(&mut self, room: &str, data: &[u8]) -> Result<Opened, OpenError> {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        if g.unconfirmed() || !g.mls.is_active() {
            return Err(anyhow!("the room is not ready").into());
        }
        let message = MlsMessageIn::tls_deserialize_exact(data)
            .map_err(|e| anyhow!("unreadable message: {e}"))?
            .try_into_protocol_message()
            .map_err(|e| anyhow!("not a group message: {e:?}"))?;
        if message.content_type() != ContentType::Application
            || !matches!(message, ProtocolMessage::PrivateMessage(_))
        {
            return Err(anyhow!("not a text message").into());
        }
        let epoch = message.epoch().as_u64();
        let current = g.mls.epoch().as_u64();
        let provider = Provider::new(conn, crypto);
        let processed = g.mls.process_message(&provider, message).map_err(|e| {
            let text = format!("{e:?}");
            if text.contains("SecretReuseError") || text.contains("TooDistantInThePast") {
                OpenError::Replayed
            } else {
                OpenError::Failed(anyhow!(
                    "a message that does not open (from an epoch too long over, or tampered with): {e}"
                ))
            }
        })?;
        let leaf = match processed.sender() {
            Sender::Member(leaf) => leaf.u32(),
            _ => return Err(anyhow!("a message from outside the group").into()),
        };
        let payload = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => message.into_bytes(),
            ProcessedMessageContent::OwnPrivateMessage => return Err(OpenError::Own),
            _ => return Err(anyhow!("not a text message").into()),
        };
        // Who sent it: whoever held that place in the group in the
        // message's epoch, with a credential that checked out.
        let mut sender = g
            .epochs
            .iter()
            .find(|k| k.epoch == epoch)
            .and_then(|k| k.members.get(&leaf).cloned());
        let mut ended = None;
        if epoch != current {
            let group = base16ct::lower::encode_string(g.mls.group_id().as_slice());
            let (members, when) = archived_members(conn, room, &group, epoch);
            sender = sender.or_else(|| members.into_iter().find(|m| m.leaf == leaf));
            ended = Some(when.unwrap_or_else(now_secs));
        }
        Ok(Opened {
            payload,
            sender,
            ended,
            counter: 0,
        })
    }

    /// Seals a channel's welcome message ([`heimdall_proto::WelcomeNote`])
    /// with the room's notes key of this epoch. Returns the epoch it is
    /// sealed in and the sealed bytes, which name no sender.
    pub fn seal_welcome(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<(u64, Vec<u8>)> {
        self.seal_kept_note(room, WELCOME_BINDING, payload)
    }

    /// Opens a welcome message sealed in `epoch`, with keys in memory or
    /// kept for history. The caller checks it against the hash in the
    /// channel's signed rules.
    pub fn open_welcome(&mut self, room: &str, epoch: u64, data: &[u8]) -> Option<Vec<u8>> {
        self.open_kept_note(room, epoch, WELCOME_BINDING, data)
    }

    /// Seals a channel's move note ([`heimdall_proto::MoveNote`]) with the
    /// room's notes key of this epoch, for the group as it is now. Returns
    /// the epoch and the sealed bytes.
    pub fn seal_move(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<(u64, Vec<u8>)> {
        self.seal_kept_note(room, MOVE_BINDING, payload)
    }

    /// Opens a move note sealed in `epoch`, if this device was in the group
    /// then. The caller checks the move's signature.
    pub fn open_move(&mut self, room: &str, epoch: u64, data: &[u8]) -> Option<Vec<u8>> {
        self.open_kept_note(room, epoch, MOVE_BINDING, data)
    }

    /// Seals a note the server keeps for the group of this epoch, under
    /// the epoch's notes key (XChaCha20-Poly1305 with a random nonce).
    fn seal_kept_note(
        &mut self,
        room: &str,
        binding: &str,
        payload: &[u8],
    ) -> anyhow::Result<(u64, Vec<u8>)> {
        let g = self
            .group(room)
            .filter(|g| g.ready())
            .ok_or_else(|| anyhow!("the room is not ready"))?;
        let epoch = g.mls.epoch().as_u64();
        let keys = g
            .epochs
            .iter()
            .find(|k| k.epoch == epoch)
            .ok_or_else(|| anyhow!("no key for this epoch"))?;
        let key: &[u8; 32] = keys
            .notes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("a notes key of the wrong size"))?;
        Ok((
            epoch,
            account::seal(key, &note_aad(binding, room, epoch), payload),
        ))
    }

    fn open_kept_note(
        &mut self,
        room: &str,
        epoch: u64,
        binding: &str,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        let aad = note_aad(binding, room, epoch);
        let open = |key: &[u8]| {
            let key: &[u8; 32] = key.try_into().ok()?;
            account::open(key, &aad, data).ok()
        };
        if let Some(g) = self.group(room)
            && let Some(keys) = g.epochs.iter().find(|k| k.epoch == epoch)
            && let Some(note) = open(&keys.notes)
        {
            return Some(note);
        }
        archived(&mut self.conn, room, epoch)
            .into_iter()
            .filter_map(|kept| kept.notes)
            .find_map(|key| open(&key))
    }

    /// Opens the talk note of a stored turn. `epoch` is the group's epoch
    /// when the turn started, as the server knew it: the talker may still
    /// have been an epoch or so behind, which the frame's key id tells.
    pub fn open_stored_note(&mut self, room: &str, epoch: u64, data: &[u8]) -> Option<Opened> {
        self.open_stored(room, epoch, Kind::Note, NOTE_BINDING, data)
    }

    /// Opens one frame of a stored turn, recorded around `epoch` (see
    /// [`Device::open_stored_note`]). As live
    /// audio, it opens only for its own turn; unlike live audio, frames may
    /// be opened again (the turn played twice).
    pub fn open_stored_audio(
        &mut self,
        room: &str,
        epoch: u64,
        turn: &Turn,
        data: &[u8],
    ) -> Option<Opened> {
        self.open_stored(room, epoch, Kind::Audio, &audio_binding(turn), data)
    }

    fn open_stored(
        &mut self,
        room: &str,
        epoch: u64,
        kind: Kind,
        binding: &[u8],
        data: &[u8],
    ) -> Option<Opened> {
        // The epoch the frame names, near the one the server gave: the
        // talker may have been behind when the turn started, or moved on
        // during it (someone joined mid-turn).
        let lsb = frame_epoch(data)?;
        let before = epoch.checked_sub(u64::from((epoch as u8).wrapping_sub(lsb)));
        let ahead = u64::from(lsb.wrapping_sub(epoch as u8));
        let after = (ahead > 0 && ahead <= MAX_EPOCHS_IN_TURN)
            .then(|| epoch.checked_add(ahead))
            .flatten();
        [before, after]
            .into_iter()
            .flatten()
            .find_map(|e| self.open_kept(room, e, kind, binding, data, true))
    }

    /// Opens a frame with the keys of exactly `epoch`: from memory, and if
    /// `kept`, from those kept for history.
    fn open_kept(
        &mut self,
        room: &str,
        epoch: u64,
        kind: Kind,
        binding: &[u8],
        data: &[u8],
        kept: bool,
    ) -> Option<Opened> {
        // The epoch's keys in memory first, then those kept on disk.
        let mut in_memory = None;
        if let Some(g) = self.group(room)
            && let Some(keys) = g.epochs.iter().find(|k| k.epoch == epoch)
        {
            let members = &keys.members;
            let current = g.mls.epoch().as_u64() == epoch;
            in_memory = open_with(
                &keys.base,
                &keys.wrap,
                kind,
                epoch,
                binding,
                data,
                &|leaf| members.get(&leaf).cloned(),
            )
            .map(|o| (o, current));
        }
        if let Some((mut opened, current)) = in_memory {
            if !current {
                // Over, but recently: when this device saw it end.
                opened.ended = Some(
                    archived(&mut self.conn, room, epoch)
                        .iter()
                        .filter_map(|a| a.ended)
                        .max()
                        .unwrap_or_else(now_secs),
                );
            }
            return Some(opened);
        }
        if !kept {
            return None;
        }
        for kept in archived(&mut self.conn, room, epoch) {
            let Some(voice) = kept.voice else { continue };
            if voice.len() != SFRAME_KEY_LEN + WRAP_KEY_LEN {
                continue;
            }
            let (base, wrap) = voice.split_at(SFRAME_KEY_LEN);
            let members = &kept.members;
            let found = open_with(base, wrap, kind, epoch, binding, data, &|leaf| {
                members.iter().find(|m| m.leaf == leaf).cloned()
            });
            if let Some(mut opened) = found {
                // Kept but not over: the group itself is gone from here
                // (left), so it ended no later than now.
                opened.ended = Some(kept.ended.unwrap_or_else(now_secs));
                return Some(opened);
            }
        }
        None
    }

    /// How long to keep the keys of past epochs, for reading stored history
    /// after the group has moved on: the keys of welcome and move notes
    /// for `text`, voice keys for `voice`, counted from when the epoch
    /// ended. (Text messages have no such keys: each opens once, with the
    /// group's own state, and is kept by the app as opened.) Set it to how long the
    /// server keeps each, at most. Someone who steals this device's key
    /// store can read what was sent within those windows, which is why
    /// they are kept no longer. Zero keeps only the epochs live audio
    /// needs.
    pub fn keep_history_keys(&mut self, text: Duration, voice: Duration) {
        self.windows = (text, voice);
        // Kept, so that after a restart keys are neither dropped before the
        // app says again nor kept longer.
        let _ = block(set(
            &mut self.conn,
            "history_windows",
            &format!("{} {}", text.as_secs(), voice.as_secs()),
        ));
        prune_archive(&mut self.conn, self.windows);
        scrub(&mut self.conn);
    }

    /// Deletes the kept keys of a room's past epochs: the conversation is
    /// gone from this device.
    pub fn drop_history_keys(&mut self, room: &str) {
        let _ = block(
            sqlx::query("DELETE FROM heimdall_epochs WHERE room = ?")
                .bind(room)
                .execute(&mut self.conn),
        );
        scrub(&mut self.conn);
    }

    fn seal_frame(
        &mut self,
        room: &str,
        kind: Kind,
        binding: &[u8],
        payload: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let context = self.session | kind.bit();
        let Device {
            groups,
            conn,
            crypto,
            counters,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        if !g.ready() {
            bail!("the room is not ready");
        }
        let epoch = g.mls.epoch().as_u64();
        let slot = &mut g.send_keys[kind as usize];
        if slot.as_ref().is_none_or(|(e, _)| *e != epoch) {
            let keys = g
                .epochs
                .iter()
                .find(|e| e.epoch == epoch)
                .ok_or_else(|| anyhow!("no key for this epoch"))?;
            let index = u64::from(g.mls.own_leaf_index().u32());
            let key_id = MlsKeyId::try_new(context, epoch, index, key_id_bits())?;
            *slot = Some((
                epoch,
                EncryptionKey::derive_from_mls(SFRAME, &BaseKey(&keys.base), key_id)?,
            ));
        }
        let (_, key) = slot.as_ref().expect("just made");
        let frame = MediaFrame::try_with_meta_data(&mut counters[kind as usize], payload, binding)?
            .encrypt(key)?;
        let wrap = &g
            .epochs
            .iter()
            .find(|e| e.epoch == epoch)
            .ok_or_else(|| anyhow!("no key for this epoch"))?
            .wrap;
        // The binding is not sent: the receiver supplies it.
        wrap_frame(wrap, epoch, frame.sframe_cipher_text())
    }

    fn open_frame(
        &mut self,
        room: &str,
        kind: Kind,
        binding: &[u8],
        data: &[u8],
    ) -> Result<Opened, OpenError> {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        let lsb = u64::from(frame_epoch(data).ok_or_else(|| anyhow!("an empty frame"))?);
        let keys = g
            .epochs
            .iter()
            .rev()
            .find(|e| e.epoch & 0xff == lsb)
            .ok_or_else(|| anyhow!("audio from an epoch this device does not have"))?;
        let epoch = keys.epoch;
        let inner = unwrap_frame(&keys.wrap, data)
            .ok_or_else(|| anyhow!("a frame that does not open with this epoch's keys"))?;
        let frame = EncryptedFrame::try_with_meta_data(&inner, binding).map_err(failed)?;
        let key_id = frame.header().key_id();
        let mls_id = MlsKeyId::from_key_id(key_id, key_id_bits());
        if mls_id.context_id() & 1 != kind.bit() || mls_id.epoch_lsb() != lsb {
            return Err(anyhow!("a frame of another kind").into());
        }
        let counter = frame.header().counter();
        if counter >= 1 << 63 {
            return Err(anyhow!("a frame counter out of range").into());
        }
        let group = base16ct::lower::encode_string(g.mls.group_id().as_slice());
        // A key is kept only once a frame opened with it, so frames with
        // made-up key ids cannot fill the cache.
        let (media, newest) = match g.receive.get_mut(&(epoch, key_id)) {
            Some(known) => known.open(&frame)?,
            None => {
                // Not heard from in this run, or dropped from memory: the
                // key store has the highest counter heard with this key
                // before, if any, and nothing at or below it plays, as
                // which of those were heard is not kept.
                let floor = heard(conn, &group, epoch, key_id)?;
                if floor.is_none()
                    && keys_heard_from(conn, &group, epoch, mls_id.member_index())?
                        >= MAX_KEYS_PER_SENDER
                {
                    return Err(anyhow!("too many keys from one place in the group").into());
                }
                let mut known = Received::new(
                    DecryptionKey::derive_from_mls(SFRAME, &BaseKey(&keys.base), mls_id)
                        .map_err(failed)?,
                    key_id,
                    floor,
                );
                let (media, newest) = known.open(&frame)?;
                if g.receive.len() >= MAX_RECEIVE_KEYS {
                    // Drop the oldest epoch's first key from memory. Its
                    // highest counter stays in the key store, so its frames
                    // after this are refused unless newer than any seen.
                    if let Some(oldest) = g.receive.keys().min().copied() {
                        g.receive.remove(&oldest);
                    }
                }
                g.receive.insert((epoch, key_id), known);
                (media, newest)
            }
        };
        // Kept before the frame is played, so a restart cannot play it again.
        if newest {
            keep_heard(conn, &group, epoch, key_id, counter)?;
        }
        // Who sent it, from its place in the group in the frame's epoch.
        let sender = u32::try_from(mls_id.member_index())
            .ok()
            .and_then(|leaf| keys.members.get(&leaf))
            .cloned();
        // A frame of an epoch that is over is marked so, as stored ones
        // are: whoever kept that epoch's keys could have sealed it since.
        let ended = (epoch != g.mls.epoch().as_u64()).then(|| {
            archived(conn, room, epoch)
                .iter()
                .filter_map(|a| a.ended)
                .max()
                .unwrap_or_else(now_secs)
        });
        Ok(Opened {
            payload: media.payload().to_vec(),
            sender,
            ended,
            counter,
        })
    }
}

/// A key that never leaves this device, for audio that only comes back to
/// it: the Echo test contact. The server plays the frames back as they
/// came, and only this app can open them.
pub struct LocalKey {
    encrypt: EncryptionKey,
    decrypt: DecryptionKey,
    counter: MonotonicCounter,
}

impl LocalKey {
    pub fn new() -> anyhow::Result<LocalKey> {
        let material = Zeroizing::new(
            RustCrypto::default()
                .random_vec(32)
                .map_err(|e| anyhow!("no randomness: {e:?}"))?,
        );
        Ok(LocalKey {
            encrypt: EncryptionKey::derive_from(SFRAME, 0u64, &material)?,
            decrypt: DecryptionKey::derive_from(SFRAME, 0u64, &material)?,
            counter: MonotonicCounter::default(),
        })
    }

    /// Seals one frame of a turn: it opens only with the same turn, so
    /// the server cannot play back an older recording instead.
    pub fn encrypt(&mut self, turn: &Turn, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        Ok(
            MediaFrame::try_with_meta_data(&mut self.counter, payload, audio_binding(turn))?
                .encrypt(&self.encrypt)?
                .sframe_cipher_text()
                .to_vec(),
        )
    }

    pub fn decrypt(&self, turn: &Turn, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        Ok(
            EncryptedFrame::try_with_meta_data(data, audio_binding(turn))?
                .decrypt(&self.decrypt)?
                .payload()
                .to_vec(),
        )
    }
}

#[cfg(test)]
mod tests;
