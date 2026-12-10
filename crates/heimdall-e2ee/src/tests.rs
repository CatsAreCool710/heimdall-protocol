//! Several devices and a stand-in for the server's ordering.

use std::collections::HashMap;

use super::*;

fn lobby() -> RoomKey {
    RoomKey::for_channel("Lobby", "example.org")
}

/// What the server keeps for a room, and the order it accepts things in.
/// It only ever sees sealed bytes.
#[derive(Default)]
struct Server {
    epoch: Option<u64>,
    group_info: Vec<u8>,
    log: Vec<(u64, Vec<u8>)>,
}

impl Server {
    fn create(&mut self, info: Vec<u8>) -> bool {
        if self.epoch.is_some() {
            return false;
        }
        self.epoch = Some(0);
        self.group_info = info;
        true
    }

    /// Accepts the first commit for the current epoch. Returns the new epoch.
    fn commit(&mut self, c: &Commit) -> Option<u64> {
        if self.epoch != Some(c.epoch) {
            return None;
        }
        self.log.push((c.epoch, c.commit.clone()));
        self.group_info = c.group_info.clone();
        self.epoch = Some(c.epoch + 1);
        self.epoch
    }

    /// Brings a device up to date, as fetching from the server does.
    fn catch_up(&self, device: &mut Device) {
        let from = device.epoch(&lobby().id()).unwrap();
        for (epoch, commit) in self.log.iter().filter(|(e, _)| *e >= from) {
            assert_eq!(
                device.apply(&lobby(), *epoch, commit).unwrap(),
                Applied::Merged,
                "epoch {epoch}"
            );
        }
    }
}

/// Account secrets by address, so devices of one account share theirs.
#[derive(Default)]
struct Accounts(HashMap<String, AccountSecret>);

impl Accounts {
    fn secret(&mut self, address: &str) -> AccountSecret {
        self.0
            .entry(address.to_lowercase())
            .or_insert_with(AccountSecret::generate)
            .clone()
    }

    async fn device(&mut self, address: &str) -> Device {
        self.open(None, address).await
    }

    async fn open(&mut self, path: Option<&Path>, address: &str) -> Device {
        let mut device = Device::open(path).await.unwrap();
        device.bind(address).await.unwrap();
        device.set_secret(self.secret(address)).await.unwrap();
        device
    }

    /// What an app would keep: devices whose identity key is the one it
    /// knows for their address.
    fn keep<'a>(&'a mut self) -> impl Fn(&Member) -> bool + 'a {
        let known: HashMap<String, Vec<u8>> = self
            .0
            .iter()
            .map(|(a, s)| (a.clone(), s.identity_key()))
            .collect();
        move |m: &Member| known.get(&m.address) == Some(&m.identity_key)
    }
}

fn room() -> String {
    lobby().id()
}

/// `device` joins and the server accepts it.
fn join(server: &mut Server, device: &mut Device) -> Commit {
    let c = device
        .join(&lobby(), server.epoch.unwrap(), &server.group_info)
        .unwrap();
    let epoch = server.commit(&c).expect("accepted");
    device.accepted(&room(), epoch).unwrap();
    c
}

fn hears(from: &mut Device, to: &mut Device) {
    let frame = from.encrypt(&room(), b"opus frame").unwrap();
    assert_ne!(&frame[..], b"opus frame");
    let (plain, sender) = to.decrypt(&room(), &frame).unwrap();
    assert_eq!(plain, b"opus frame");
    assert_eq!(
        sender.map(|s| format!("{}#{}", s.address, s.device)),
        Some(from.identity()),
        "the sender is known"
    );
}

async fn started(accounts: &mut Accounts, server: &mut Server, address: &str) -> Device {
    let mut first = accounts.device(address).await;
    assert!(server.create(first.create(&lobby()).unwrap()));
    first.accepted(&room(), 0).unwrap();
    first
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_join_and_hear_each_other() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = accounts.device("kim@example.org").await;
    assert!(kim.identity().starts_with("kim@example.org#"));
    assert!(server.create(kim.create(&lobby()).unwrap()));
    assert!(!kim.is_ready(&room()), "not before the server agrees");
    kim.accepted(&room(), 0).unwrap();
    assert!(kim.is_ready(&room()));

    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    assert_eq!(
        kim.apply(&lobby(), c.epoch, &c.commit).unwrap(),
        Applied::Merged
    );
    assert_eq!(kim.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut kim);
    let members = kim.members(&room());
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|m| m.address == "bo@example.org"
        && m.identity_key == accounts.secret("bo@example.org").identity_key()));

    // What the server keeps names nobody.
    assert!(!String::from_utf8_lossy(&server.group_info).contains("example.org"));
    assert!(
        !server
            .log
            .iter()
            .any(|(_, c)| String::from_utf8_lossy(c).contains("example.org"))
    );

    // A device that is not in the group hears nothing.
    let mut eve = accounts.device("eve@example.org").await;
    let frame = kim.encrypt(&room(), b"secret").unwrap();
    assert!(eve.decrypt(&room(), &frame).is_err());
    // And without the room key, nothing the server keeps opens.
    let other = RoomKey::random();
    assert!(
        eve.join(&other, server.epoch.unwrap(), &server.group_info)
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_needs_its_account_secret_to_join() {
    let mut accounts = Accounts::default();
    let mut server = Server::default();
    let _kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut unlinked = Device::open(None).await.unwrap();
    unlinked.bind("bo@example.org").await.unwrap();
    assert!(unlinked.cert().is_none());
    let err = unlinked
        .join(&lobby(), server.epoch.unwrap(), &server.group_info)
        .unwrap_err();
    assert!(err.to_string().contains("not linked"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_orders_commits_and_losers_catch_up() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;

    // Two devices join from the same GroupInfo; the second is turned away.
    let mut bo = accounts.device("bo@example.org").await;
    let mut sam = accounts.device("sam@example.org").await;
    let bo_join = bo
        .join(&lobby(), server.epoch.unwrap(), &server.group_info)
        .unwrap();
    let sam_join = sam
        .join(&lobby(), server.epoch.unwrap(), &server.group_info)
        .unwrap();
    bo.accepted(&room(), server.commit(&bo_join).unwrap())
        .unwrap();
    assert_eq!(server.commit(&sam_join), None);
    sam.rejected(&room());
    assert_eq!(sam.epoch(&room()), None, "the join that lost is forgotten");

    // Sam tries again from the new GroupInfo.
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);
    assert_eq!(kim.epoch(&room()), Some(2));
    hears(&mut sam, &mut kim);
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut sam);

    // A commit from too far ahead says to catch up first.
    let mut late = accounts.device("kim@example.org").await;
    let first = join(&mut server, &mut late);
    let mut ahead = accounts.device("bo@example.org").await;
    let second = join(&mut server, &mut ahead);
    assert_eq!(
        kim.apply(&lobby(), second.epoch, &second.commit).unwrap(),
        Applied::Behind
    );
    assert_eq!(
        kim.apply(&lobby(), first.epoch, &first.commit).unwrap(),
        Applied::Merged
    );
    assert_eq!(
        kim.apply(&lobby(), first.epoch, &first.commit).unwrap(),
        Applied::Stale
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_that_should_go_are_taken_out() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);

    // Sam's device should go (say it logged out for good); Kim notices.
    let sam_device = sam.id().to_string();
    let keep = |m: &Member| m.device != sam_device;
    assert_eq!(bo.tidy(&lobby(), &|_| true).unwrap(), None, "nothing to do");
    let removal = kim.tidy(&lobby(), &keep).unwrap().expect("a commit");
    assert!(kim.is_waiting(&room()));
    // Bo noticed too, but Kim's commit got there first.
    let also = bo.tidy(&lobby(), &keep).unwrap().expect("a commit");
    let epoch = server.commit(&removal).unwrap();
    assert_eq!(server.commit(&also), None);
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    bo.rejected(&room()); // arrives after; harmless
    assert_eq!(
        sam.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Removed
    );
    assert_eq!(sam.epoch(&room()), None);
    assert_eq!(kim.members(&room()).len(), 2);

    // Sam's old key no longer opens anything, and the others still hear each other.
    hears(&mut kim, &mut bo);
    let frame = kim.encrypt(&room(), b"after").unwrap();
    assert!(sam.decrypt(&room(), &frame).is_err());

    // The GroupInfo from a removal still lets someone join.
    let mut back = accounts.device("sam@example.org").await;
    join(&mut server, &mut back);
    server.catch_up(&mut kim);
    hears(&mut kim, &mut back);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_joins_again_drops_its_old_place() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bo.db");
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);

    // Bo's copy goes bad (say it fell far behind) and Bo joins afresh.
    bo.forget(&room());
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    assert_eq!(kim.members(&room()).len(), 3, "old and new place");
    let tidy = bo
        .tidy(&lobby(), &|_| true)
        .unwrap()
        .expect("drops the old place");
    bo.accepted(&room(), server.commit(&tidy).unwrap()).unwrap();
    server.catch_up(&mut kim);
    assert_eq!(kim.members(&room()).len(), 2);
    hears(&mut kim, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn someone_posing_as_another_account_is_taken_out() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    // Mallory's device claims to be one of Kim's, with a certificate signed
    // by an identity key of Mallory's own.
    let mut fake = Device::open(None).await.unwrap();
    fake.bind("kim@example.org").await.unwrap();
    fake.set_secret(AccountSecret::generate()).await.unwrap();
    let c = join(&mut server, &mut fake);
    // Everyone takes the commit, so nobody falls out of step...
    assert_eq!(
        kim.apply(&lobby(), c.epoch, &c.commit).unwrap(),
        Applied::Merged
    );
    // ...and then takes the impostor out, since Kim's identity key is not
    // the one it shows.
    let keep = accounts.keep();
    let removal = kim.tidy(&lobby(), &keep).unwrap().expect("a commit");
    kim.accepted(&room(), server.commit(&removal).unwrap())
        .unwrap();
    assert_eq!(kim.members(&room()).len(), 1);
    assert_eq!(
        fake.apply(&lobby(), removal.epoch, &removal.commit)
            .unwrap(),
        Applied::Removed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys").join("kim.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;

    let (id, before) = {
        let mut kim = accounts.open(Some(&path), "kim@example.org").await;
        join(&mut server, &mut kim);
        server.catch_up(&mut bo);
        (kim.id().to_string(), kim.encrypt(&room(), b"one").unwrap())
    };
    assert_eq!(bo.decrypt(&room(), &before).unwrap().0, b"one");

    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("Kim@Example.org").await.unwrap();
    assert_eq!(kim.id(), id, "same device");
    assert_eq!(
        kim.secret(),
        Some(&accounts.secret("kim@example.org")),
        "the account secret is kept"
    );
    assert_eq!(kim.epoch(&room()), Some(1));
    let after = kim.encrypt(&room(), b"two").unwrap();
    // A new session gives new keys, so frame counters starting over again
    // never repeat a nonce.
    assert_ne!(
        EncryptedFrame::try_new(&before[..])
            .unwrap()
            .header()
            .key_id(),
        EncryptedFrame::try_new(&after[..])
            .unwrap()
            .header()
            .key_id()
    );
    assert_eq!(bo.decrypt(&room(), &after).unwrap().0, b"two");
    hears(&mut bo, &mut kim);

    // The store belongs to one account.
    drop(kim);
    let mut other = Device::open(Some(&path)).await.unwrap();
    assert!(other.bind("bo@example.org").await.is_err());

    // Logging out for good deletes the keys: next time is a new device.
    other.destroy().await.unwrap();
    assert!(!path.exists());
    let fresh = Device::open(Some(&path)).await.unwrap();
    assert_ne!(fresh.id(), id);
    assert!(fresh.secret().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn audio_from_the_last_epoch_still_plays() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let in_flight = kim.encrypt(&room(), b"late").unwrap();
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    assert_eq!(bo.epoch(&room()), Some(2));
    assert_eq!(bo.decrypt(&room(), &in_flight).unwrap().0, b"late");
}

#[test]
fn local_keys_open_only_their_own_audio() {
    let mut key = LocalKey::new().unwrap();
    let turn = new_turn();
    let frame = key.encrypt(&turn, b"echo").unwrap();
    assert_eq!(key.decrypt(&turn, &frame).unwrap(), b"echo");
    assert!(LocalKey::new().unwrap().decrypt(&turn, &frame).is_err());
    // An older recording does not open as this turn's.
    assert!(key.decrypt(&new_turn(), &frame).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn replays_and_stale_group_info_are_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let first_info = server.group_info.clone();
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();

    // A frame plays once; the same bytes again are refused.
    let frame = kim.encrypt(&room(), b"hello").unwrap();
    assert!(bo.decrypt(&room(), &frame).is_ok());
    assert!(bo.decrypt(&room(), &frame).is_err(), "replayed");
    let next = kim.encrypt(&room(), b"again").unwrap();
    assert!(bo.decrypt(&room(), &next).is_ok());

    // Audio opens only in the turn it was sealed for: a recording from an
    // earlier turn, never heard here, does not pass for a new turn's.
    let (old, new) = (new_turn(), new_turn());
    let recorded = kim.encrypt_audio(&room(), &old, b"old turn").unwrap();
    assert!(
        bo.decrypt_audio(&room(), &new, &recorded).is_err(),
        "other turn"
    );
    // Nor does audio pass for a note, or a note for audio.
    assert!(bo.decrypt(&room(), &recorded).is_err(), "audio as a note");
    let note = kim.encrypt(&room(), b"note").unwrap();
    assert!(
        bo.decrypt_audio(&room(), &new, &note).is_err(),
        "note as audio"
    );
    // Failing to open used nothing up: the frame still plays in its turn.
    assert_eq!(
        bo.decrypt_audio(&room(), &old, &recorded).unwrap().0,
        b"old turn"
    );

    // The GroupInfo of epoch 0, offered as the current one, does not open.
    let mut sam = accounts.device("sam@example.org").await;
    assert!(sam.join(&lobby(), 1, &first_info).is_err());
    // The current one does.
    assert!(sam.join(&lobby(), 1, &server.group_info).is_ok());

    // Notes signed by a device check out against its place in the group,
    // and not against anyone else's.
    let signature = kim.sign(&room(), b"talk");
    let members = bo.members(&room());
    let kim_member = members
        .iter()
        .find(|m| m.address == "kim@example.org")
        .unwrap();
    let bo_member = members
        .iter()
        .find(|m| m.address == "bo@example.org")
        .unwrap();
    assert!(kim_member.verify(&room(), b"talk", &signature));
    assert!(!kim_member.verify(&room(), b"other", &signature));
    assert!(!bo_member.verify(&room(), b"talk", &signature));
    assert!(!kim_member.verify("another room", b"talk", &signature));
}

#[tokio::test(flavor = "multi_thread")]
async fn replays_are_refused_after_a_restart_and_when_keys_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let (first, second) = {
        let mut kim = accounts.open(Some(&path), "kim@example.org").await;
        join(&mut server, &mut kim);
        server.catch_up(&mut bo);
        let first = bo.encrypt(&room(), b"one").unwrap();
        let second = bo.encrypt(&room(), b"two").unwrap();
        assert_eq!(kim.decrypt(&room(), &first).unwrap().0, b"one");

        // Keys dropped from memory to make room for others: frames heard
        // with them still do not play again.
        kim.groups.get_mut(&room()).unwrap().receive.clear();
        assert!(kim.decrypt(&room(), &first).is_err(), "replayed");
        (first, second)
    };

    // After a restart, the recorded frame is still refused, and the next
    // one from the same run of Bo's app plays.
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    assert!(
        kim.decrypt(&room(), &first).is_err(),
        "replayed after a restart"
    );
    assert_eq!(kim.decrypt(&room(), &second).unwrap().0, b"two");
    assert!(kim.decrypt(&room(), &second).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_group_is_not_joined_again() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let (old_epoch, old_info) = (server.epoch.unwrap(), server.group_info.clone());
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);

    // Bo's copy goes bad. The server offers the GroupInfo of an epoch Bo
    // has been past, sealed for that epoch: refused.
    bo.forget(&room());
    let err = bo.join(&lobby(), old_epoch, &old_info).unwrap_err();
    assert!(err.to_string().contains("older"), "{err}");
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    hears(&mut kim, &mut bo);

    // The room is started over (`heimdall-server channel reset`): a new
    // group, at a lower epoch, is joined all the same...
    let (left_epoch, left_info) = (server.epoch.unwrap(), server.group_info.clone());
    let mut reset = Server::default();
    let mut kim = accounts.device("kim@example.org").await;
    assert!(reset.create(kim.create(&lobby()).unwrap()));
    kim.accepted(&room(), 0).unwrap();
    join(&mut reset, &mut bo);
    reset.catch_up(&mut kim);
    hears(&mut kim, &mut bo);
    // ...and the group it left behind is not joined again.
    bo.forget(&room());
    let err = bo.join(&lobby(), left_epoch, &left_info).unwrap_err();
    assert!(err.to_string().contains("started over"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn commits_that_add_someone_are_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();

    // Bo's device puts in a device of Eve's, which did not join by itself.
    let mut eve = accounts.device("eve@example.org").await;
    let (eve_signer, eve_credential) = eve.new_signer(&room()).unwrap();
    let key_package = KeyPackage::builder()
        .build(
            CIPHERSUITE,
            &Provider::new(&mut eve.conn, &eve.crypto),
            &eve_signer,
            eve_credential,
        )
        .unwrap()
        .key_package()
        .clone();
    let adding = {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = &mut bo;
        let g = Device::load(groups, conn, crypto, &room()).unwrap();
        let signer = Device::signer(conn, &g.mls).unwrap();
        let provider = Provider::new(conn, crypto);
        let bundle = g
            .mls
            .commit_builder()
            .propose_adds([key_package])
            .load_psks(provider.storage())
            .unwrap()
            .build(provider.rand(), provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        let (commit, _, _) = bundle.into_messages();
        Commit {
            epoch: g.mls.epoch().as_u64(),
            commit: lobby().wrap(&commit.tls_serialize_detached().unwrap()),
            group_info: Vec::new(),
        }
    };
    server.commit(&adding).unwrap();
    let err = kim
        .apply(&lobby(), adding.epoch, &adding.commit)
        .unwrap_err();
    assert!(err.to_string().contains("never make"), "{err}");
    assert_eq!(kim.epoch(&room()), Some(1), "not applied");
    assert_eq!(kim.members(&room()).len(), 2);
}
