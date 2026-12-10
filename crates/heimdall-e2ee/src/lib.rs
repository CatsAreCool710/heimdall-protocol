//! End-to-end encryption for Heimdall.
//!
//! * [`account`]: the account secret its devices share, and what comes
//!   from it: the identity key that certifies devices, the inbox key that
//!   invitations are sealed to, the vault key, linking new devices, and
//!   safety numbers.
//! * [`room`]: room keys, which name a conversation to the server, prove
//!   membership, and seal what the server keeps.
//! * [`Device`]: this install's keys and its MLS groups, one per room, with
//!   SFrame audio.
//!
//! Every conversation is an MLS group (RFC 9420) and every app install is a
//! member of it. Talk audio is encrypted frame by frame with SFrame (RFC
//! 9605), with keys taken from the group. The server only orders group
//! changes, and sees them sealed with the room key.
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
//!
//! # Storage and threads
//!
//! Group state lives in a SQLite file per account through
//! `openmls_sqlx_storage`. That runs its database calls by blocking in
//! place, so a [`Device`] must be used from a multi-threaded Tokio runtime.

pub mod account;
pub mod room;
mod words;

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::path::Path;
use std::str::FromStr;

use account::random32;
pub use account::{AccountSecret, AdminGrant, Invite, Link, link_code, recovery_key, safety_words};
use anyhow::{Context, anyhow, bail};
use ed25519_dalek::{Signer, SigningKey};
use heimdall_proto::DeviceCert;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlx_storage::{Codec, SqliteStorageProvider};
pub use room::ChannelAdmin;
pub use room::RoomKey;
use serde::{Deserialize, Serialize};
use sframe::frame::{EncryptedFrame, MediaFrame, MonotonicCounter};
use sframe::key::{DecryptionKey, EncryptionKey};
use sframe::mls::{MlsExporter, MlsKeyId, MlsKeyIdBitRange};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{ConnectOptions, Connection, Row};

/// X25519, AES-128-GCM, SHA-256 and Ed25519: MLS's mandatory suite.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Audio frames are sealed with AES-128-GCM.
const SFRAME: sframe::CipherSuite = sframe::CipherSuite::AesGcm128Sha256;
const SFRAME_KEY_LEN: usize = 16;
const SFRAME_LABEL: &str = "SFrame 1.0 Base Key";

/// How an SFrame key id is split (RFC 9605 section 5.2): the low 8 bits
/// are the epoch, the next 16 the sender's place in the group, and the rest
/// a number that is new every time the app starts, so a key is never used
/// twice with the same frame counter.
fn key_id_bits() -> MlsKeyIdBitRange {
    MlsKeyIdBitRange::new(8, 16)
}

/// Audio keys of earlier epochs are kept this long, counted in epochs, for
/// frames still on the way when the group moves on.
const OLD_EPOCHS: usize = 2;

/// Most audio keys kept per group: one per sender and app run, so plenty.
const MAX_RECEIVE_KEYS: usize = 256;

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

/// One group, as this device holds it.
struct Group {
    mls: MlsGroup,
    pending: Option<Pending>,
    /// SFrame base keys of recent epochs, oldest first.
    epochs: VecDeque<(u64, Vec<u8>)>,
    send_key: Option<(u64, EncryptionKey)>,
    counter: MonotonicCounter,
    /// Keys of senders heard from, with the highest frame counter seen,
    /// so a frame cannot be played twice.
    receive: HashMap<(u64, u64), (DecryptionKey, u64)>,
}

impl Group {
    fn new(mls: MlsGroup, pending: Option<Pending>, crypto: &RustCrypto) -> Group {
        let mut group = Group {
            mls,
            pending,
            epochs: VecDeque::new(),
            send_key: None,
            counter: MonotonicCounter::default(),
            receive: HashMap::new(),
        };
        group.refresh_keys(crypto);
        group
    }

    /// Takes the audio base key of a new epoch, and forgets old ones.
    fn refresh_keys(&mut self, crypto: &RustCrypto) {
        if !self.mls.is_active() {
            return;
        }
        let epoch = self.mls.epoch().as_u64();
        if self.epochs.back().is_some_and(|(e, _)| *e == epoch) {
            return;
        }
        match self
            .mls
            .export_secret(crypto, SFRAME_LABEL, b"", SFRAME_KEY_LEN)
        {
            Ok(base) => self.epochs.push_back((epoch, base)),
            Err(e) => {
                // Only fails for groups that are no longer active.
                tracing::warn!("no audio key for epoch {epoch}: {e}");
                return;
            }
        }
        while self.epochs.len() > OLD_EPOCHS + 1 {
            self.epochs.pop_front();
        }
        self.send_key = None;
        let kept: Vec<u64> = self.epochs.iter().map(|(e, _)| *e).collect();
        self.receive.retain(|(e, _), _| kept.contains(e));
    }

    /// Whether audio can go out: in the group, and the server agrees.
    fn ready(&self) -> bool {
        self.mls.is_active() && !matches!(self.pending, Some(Pending::Create | Pending::Join))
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn group_id(room: &str) -> GroupId {
    GroupId::from_slice(room.as_bytes())
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        // Handshakes are sealed with the room key before the server sees
        // them (`RoomKey::wrap`); audio is SFrame.
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .lifetime(Lifetime::new(LEAF_LIFETIME_SECONDS))
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build()
}

/// What a group member's credential holds: the device's certificate, the
/// identity key that signed it, and the device's signature on this one
/// membership's signing key in this one room.
#[derive(Serialize, Deserialize)]
struct Membership {
    #[serde(with = "b64")]
    identity_key: Vec<u8>,
    cert: DeviceCert,
    #[serde(with = "b64")]
    signature: Vec<u8>,
}

impl Membership {
    fn signed_message(room: &str, leaf_key: &[u8]) -> Vec<u8> {
        [
            b"heimdall leaf v1\0".as_slice(),
            room.as_bytes(),
            b"\0",
            leaf_key,
        ]
        .concat()
    }
}

mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&heimdall_proto::to_b64(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        heimdall_proto::from_b64(&text).ok_or_else(|| serde::de::Error::custom("not base64url"))
    }
}

/// A device in a group, its credential checked: the certificate is signed
/// by `identity_key`, and the device vouched for its place in this room.
/// Whether `identity_key` really is `address`'s is for the app to decide,
/// from what it remembers or what the directory says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// `name@domain`, lower case.
    pub address: String,
    pub device: String,
    pub identity_key: Vec<u8>,
    /// The device's own signing key, from its certificate.
    pub device_key: Vec<u8>,
    /// Its place in the group.
    pub leaf: u32,
}

impl Member {
    /// Checks a note this member's device signed for `room` with
    /// [`Device::sign`].
    pub fn verify(&self, room: &str, message: &[u8], signature: &[u8]) -> bool {
        heimdall_proto::keys::verify(&self.device_key, &signed_note(room, message), signature)
    }

    /// Reads and checks a group member. `None` if anything does not check out.
    fn check(room: &str, member: &openmls::group::Member) -> Option<Member> {
        let membership: Membership =
            serde_json::from_slice(member.credential.serialized_content()).ok()?;
        let leaf_key = member.signature_key.as_slice();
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
            address: cert.address.to_lowercase(),
            device: cert.device.clone(),
            identity_key: membership.identity_key,
            device_key: cert.key.clone(),
            leaf: member.index.u32(),
        })
    }
}

fn signed_note(room: &str, message: &[u8]) -> Vec<u8> {
    [
        b"heimdall note v1\0".as_slice(),
        room.as_bytes(),
        b"\0",
        message,
    ]
    .concat()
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
    session: u64,
    groups: HashMap<String, Group>,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("identity", &self.identity())
            .finish_non_exhaustive()
    }
}

impl Device {
    /// Opens the key store at `path`, making it on first use, or a
    /// throwaway one in memory with `None`. Its device id is ready at once,
    /// for logging in; [`Device::bind`] then says whose it is.
    pub async fn open(path: Option<&Path>) -> anyhow::Result<Device> {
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
                SqliteConnectOptions::new()
                    .filename(path)
                    .create_if_missing(true)
                    .connect()
                    .await
                    .with_context(|| format!("opening the key store {}", path.display()))?
            }
            None => SqliteConnection::connect("sqlite::memory:").await?,
        };
        Storage::new(&mut conn)
            .run_migrations()
            .context("preparing the key store")?;
        sqlx::query("CREATE TABLE IF NOT EXISTS heimdall_device (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .execute(&mut conn)
            .await?;

        let crypto = RustCrypto::default();
        let stored = |rows: &[sqlx::sqlite::SqliteRow], key: &str| {
            rows.iter()
                .find(|r| r.get::<String, _>("key") == key)
                .map(|r| r.get::<String, _>("value"))
        };
        let rows = sqlx::query("SELECT key, value FROM heimdall_device")
            .fetch_all(&mut conn)
            .await?;
        let address = stored(&rows, "address").unwrap_or_default();
        let id = match stored(&rows, "id") {
            Some(id) => id,
            None => hex(&crypto
                .random_vec(16)
                .map_err(|e| anyhow!("no randomness: {e:?}"))?),
        };
        let device_key = stored(&rows, "device_key")
            .and_then(|k| unhex32(&k))
            .unwrap_or_else(random32);
        let secret = stored(&rows, "secret")
            .and_then(|k| unhex32(&k))
            .map(AccountSecret::from_bytes);
        let runs = stored(&rows, "session")
            .and_then(|s| u64::from_str(&s).ok())
            .unwrap_or(0)
            + 1;
        // New for every run, even if the key store was restored from a
        // backup or opened twice: a count of runs and random bits.
        let session = ((runs & 0xF_FFFF) << 20) | u64::from(rand::random::<u32>() & 0xF_FFFF);
        for (key, value) in [
            ("id", id.clone()),
            ("session", runs.to_string()),
            ("device_key", hex(&device_key)),
        ] {
            set(&mut conn, key, &value).await?;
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
            groups: HashMap::new(),
        })
    }

    /// Says which account (`name@domain`) this device belongs to, as the
    /// server spelled it at login. A key store serves one account only.
    pub async fn bind(&mut self, address: &str) -> anyhow::Result<()> {
        let address = address.trim().to_lowercase();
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
        set(&mut self.conn, "secret", &hex(&secret.to_bytes())).await?;
        self.secret = Some(secret);
        Ok(())
    }

    /// Forgets the account secret: the account started over elsewhere, so
    /// this device has to be linked again.
    pub async fn clear_secret(&mut self) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM heimdall_device WHERE key = 'secret'")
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
            let provider = Provider::new(conn, crypto);
            let mut mls = MlsGroup::load(&provider.storage, &group_id(room))
                .ok()
                .flatten()?;
            // A change of ours that was never answered (the app stopped):
            // the server will tell us what happened.
            if mls.pending_commit().is_some() {
                let _ = mls.clear_pending_commit(&provider.storage);
            }
            groups.insert(room.to_string(), Group::new(mls, None, crypto));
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

    /// Forgets a group: we left it, or our copy is no good.
    pub fn forget(&mut self, room: &str) {
        if Self::load(&mut self.groups, &mut self.conn, &self.crypto, room).is_none() {
            return;
        }
        let Some(mut g) = self.groups.remove(room) else {
            return;
        };
        let storage = Storage::new(&mut self.conn);
        if let Some(leaf) = g.mls.own_leaf_node() {
            let _ = SignatureKeyPair::delete(
                &storage,
                leaf.signature_key().as_slice(),
                CIPHERSUITE.signature_algorithm(),
            );
        }
        let _ = g.mls.delete(&storage);
    }

    /// A new signing key for one group membership, vouched for by this
    /// device. Each membership gets its own, so a device that joins again
    /// never clashes with its old place in the group, which is taken out
    /// afterwards.
    fn new_signer(&mut self, room: &str) -> anyhow::Result<(SignatureKeyPair, CredentialWithKey)> {
        let (cert, identity_key) = self.ready_to_join()?;
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())?;
        signer.store(&Storage::new(&mut self.conn))?;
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
    /// Until [`Device::accepted`], the group is not used.
    pub fn create(&mut self, room: &RoomKey) -> anyhow::Result<Vec<u8>> {
        let id = room.id();
        self.forget(&id);
        let (signer, credential) = self.new_signer(&id)?;
        let provider = Provider::new(&mut self.conn, &self.crypto);
        let mls = MlsGroup::new_with_group_id(
            &provider,
            &signer,
            &create_config(),
            group_id(&id),
            credential,
        )?;
        let info = mls
            .export_group_info(provider.crypto(), &signer, true)?
            .tls_serialize_detached()?;
        let epoch = mls.epoch().as_u64();
        self.groups
            .insert(id, Group::new(mls, Some(Pending::Create), &self.crypto));
        Ok(room.wrap_info(epoch, &info))
    }

    /// Joins a room's group from the sealed GroupInfo the server keeps for
    /// `epoch`, the epoch the server says the room is at.
    pub fn join(
        &mut self,
        room: &RoomKey,
        epoch: u64,
        group_info: &[u8],
    ) -> anyhow::Result<Commit> {
        let id = room.id();
        self.forget(&id);
        let info = room
            .unwrap_info(epoch, group_info)
            .context("the room's GroupInfo does not open with its key for this epoch")?;
        let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(&info)
            .context("unreadable GroupInfo")?
            .extract()
        else {
            bail!("not a GroupInfo");
        };
        if info.group_id() != &group_id(&id) {
            bail!("the GroupInfo is for another group");
        }
        if info.epoch().as_u64() != epoch {
            bail!("the GroupInfo is for another epoch than the server says");
        }
        let (signer, credential) = self.new_signer(&id)?;
        let provider = Provider::new(&mut self.conn, &self.crypto);
        let (mls, bundle) = MlsGroup::external_commit_builder()
            .with_config(join_config())
            .skip_lifetime_validation()
            .build_group(&provider, info, credential)?
            .load_psks(provider.storage())?
            .build(provider.rand(), provider.crypto(), &signer, |_| true)?
            .finalize(&provider)?;
        let commit = room.wrap(&bundle.commit().tls_serialize_detached()?);
        let group_info = room.wrap_info(
            mls.epoch().as_u64(),
            &mls.export_group_info(provider.crypto(), &signer, true)?
                .tls_serialize_detached()?,
        );
        self.groups
            .insert(id, Group::new(mls, Some(Pending::Join), &self.crypto));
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
                Some(member) => {
                    (member.address == address && member.device == me) || !keep(&member)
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

    /// The server took our change: the group is now in `epoch`.
    pub fn accepted(&mut self, room: &str, epoch: u64) -> anyhow::Result<()> {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let g = Self::load(groups, conn, crypto, room).ok_or_else(|| anyhow!("not in the room"))?;
        // A commit takes the group one epoch on; a join is already there.
        let ours = g.mls.epoch().as_u64() + (g.pending == Some(Pending::Commit)) as u64;
        if ours != epoch {
            bail!("the server has the room at epoch {epoch}, and this device at {ours}");
        }
        if g.pending.take() == Some(Pending::Commit) {
            let provider = Provider::new(conn, crypto);
            g.mls.merge_pending_commit(&provider)?;
        }
        g.refresh_keys(crypto);
        Ok(())
    }

    /// The server turned our change away: someone else's came first.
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
        match g.pending.take() {
            Some(Pending::Commit) => {
                let _ = g.mls.clear_pending_commit(&Storage::new(conn));
            }
            // The group we made or joined never was.
            Some(Pending::Create | Pending::Join) => self.forget(room),
            None => {}
        }
    }

    /// Applies a sealed commit the server passed on, made in `epoch`. Who
    /// made it does not matter here: every commit the server ordered is
    /// taken, so all members stay in step, and members that should not be
    /// there are taken out afterwards by [`Device::tidy`].
    pub fn apply(&mut self, room: &RoomKey, epoch: u64, commit: &[u8]) -> anyhow::Result<Applied> {
        let id = room.id();
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = self;
        let Some(g) = Self::load(groups, conn, crypto, &id) else {
            return Ok(Applied::NotInGroup);
        };
        if matches!(g.pending, Some(Pending::Create | Pending::Join)) || !g.mls.is_active() {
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
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            bail!("expected a commit");
        };
        g.mls.merge_staged_commit(&provider, *staged)?;
        if g.mls.is_active() {
            g.refresh_keys(crypto);
            return Ok(Applied::Merged);
        }
        self.forget(&id);
        Ok(Applied::Removed)
    }

    /// Seals one audio frame, or a note, for the room.
    pub fn encrypt(&mut self, room: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let session = self.session;
        let g = self.group(room).ok_or_else(|| anyhow!("not in the room"))?;
        if !g.ready() {
            bail!("the room is not ready");
        }
        let epoch = g.mls.epoch().as_u64();
        if g.send_key.as_ref().is_none_or(|(e, _)| *e != epoch) {
            let (_, base) = g
                .epochs
                .iter()
                .find(|(e, _)| *e == epoch)
                .ok_or_else(|| anyhow!("no key for this epoch"))?;
            let index = u64::from(g.mls.own_leaf_index().u32());
            let key_id = MlsKeyId::try_new(session, epoch, index, key_id_bits())?;
            g.send_key = Some((
                epoch,
                EncryptionKey::derive_from_mls(SFRAME, &BaseKey(base), key_id)?,
            ));
        }
        let (_, key) = g.send_key.as_ref().expect("just made");
        let frame = MediaFrame::try_new(&mut g.counter, payload)?.encrypt(key)?;
        Ok(frame.as_ref().to_vec())
    }

    /// Opens one audio frame, or a note, from the room. Also says which
    /// member's keys sealed it, when that member is still in the group.
    pub fn decrypt(
        &mut self,
        room: &str,
        data: &[u8],
    ) -> anyhow::Result<(Vec<u8>, Option<Member>)> {
        let g = self.group(room).ok_or_else(|| anyhow!("not in the room"))?;
        let frame = EncryptedFrame::try_new(data)?;
        let key_id = frame.header().key_id();
        let mls_id = MlsKeyId::from_key_id(key_id, key_id_bits());
        let lsb = mls_id.epoch_lsb();
        let (epoch, base) = g
            .epochs
            .iter()
            .rev()
            .find(|(e, _)| e & 0xff == lsb)
            .ok_or_else(|| anyhow!("audio from an epoch this device does not have"))?;
        let epoch = *epoch;
        let counter = frame.header().counter();
        // A key is kept only once a frame opened with it, so frames with
        // made-up key ids cannot fill the cache.
        let media = match g.receive.get_mut(&(epoch, key_id)) {
            Some((key, last)) => {
                // Counters only go up: anything else is a replay.
                if counter <= *last {
                    bail!("a frame that was already played");
                }
                let media = frame.decrypt(&*key)?;
                *last = counter;
                media
            }
            None => {
                let key = DecryptionKey::derive_from_mls(SFRAME, &BaseKey(base), mls_id)?;
                let media = frame.decrypt(&key)?;
                if g.receive.len() >= MAX_RECEIVE_KEYS {
                    // Drop the oldest epoch's first key. Frames for it
                    // after this are refused, not replayed: the key comes
                    // back only with a newer counter than any seen.
                    if let Some(oldest) = g.receive.keys().min().copied() {
                        g.receive.remove(&oldest);
                    }
                }
                g.receive.insert((epoch, key_id), (key, counter));
                media
            }
        };
        // Who sent it, from its place in the group: only for this epoch,
        // as places are reused. Any member could claim another's place, so
        // this is a hint; signed notes say who is talking.
        let sender = (epoch == g.mls.epoch().as_u64())
            .then(|| LeafNodeIndex::new(mls_id.member_index() as u32))
            .and_then(|leaf| g.mls.member_at(leaf))
            .and_then(|m| Member::check(room, &m));
        Ok((media.payload().to_vec(), sender))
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
        let material = RustCrypto::default()
            .random_vec(32)
            .map_err(|e| anyhow!("no randomness: {e:?}"))?;
        Ok(LocalKey {
            encrypt: EncryptionKey::derive_from(SFRAME, 0u64, &material)?,
            decrypt: DecryptionKey::derive_from(SFRAME, 0u64, &material)?,
            counter: MonotonicCounter::default(),
        })
    }

    pub fn encrypt(&mut self, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        Ok(MediaFrame::try_new(&mut self.counter, payload)?
            .encrypt(&self.encrypt)?
            .as_ref()
            .to_vec())
    }

    pub fn decrypt(&self, data: &[u8]) -> anyhow::Result<Vec<u8>> {
        Ok(EncryptedFrame::try_new(data)?
            .decrypt(&self.decrypt)?
            .payload()
            .to_vec())
    }
}

#[cfg(test)]
mod tests;
