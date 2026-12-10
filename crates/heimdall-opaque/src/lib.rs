//! Heimdall's password login: OPAQUE (RFC 9807), through the opaque-ke
//! library, with one cipher suite for the server, the apps and the web
//! pages (which run this crate compiled to WebAssembly).
//!
//! The password never leaves the person's device, not even when the
//! account is made: the server keeps a registration record it cannot
//! learn the password from, and a login proves the password without
//! sending it. Guessing passwords needs the server's help for each guess
//! (online, and rate limited), or a stolen database plus the server's
//! OPAQUE key, and even then every guess costs an Argon2id run.
//!
//! The cipher suite ([`Suite`]):
//! - OPRF: ristretto255 with SHA-512 (RFC 9497).
//! - Key exchange: 3DH (Triple Diffie-Hellman) on ristretto255 with
//!   SHA-512, as in RFC 9807.
//! - Key stretching: Argon2id, version 0x13, 19 MiB of memory, 2 passes, 1
//!   lane ([`KSF_MEMORY_KIB`], [`KSF_PASSES`], [`KSF_LANES`]): the
//!   parameters OWASP recommends, run by the client, never the server.
//! - Context: [`CONTEXT`], which both sides must agree on.
//!
//! Each message is opaque-ke's own encoding, which follows the RFC. The
//! server keys each account's OPRF by its [credential identifier]: the
//! account name as the server stores it, in lower case.
//!
//! [credential identifier]: credential_id

use argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    CipherSuite, ClientLoginFinishParameters, ClientRegistrationFinishParameters,
    CredentialFinalization, CredentialRequest, CredentialResponse, Identifiers,
    RegistrationRequest, RegistrationResponse, RegistrationUpload, ServerLoginParameters,
    ServerRegistration, ServerSetup,
};
use rand_core::OsRng;

/// Heimdall's OPAQUE cipher suite.
pub struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = Argon2<'static>;
}

/// Argon2id's memory, in KiB: 19 MiB.
pub const KSF_MEMORY_KIB: u32 = 19 * 1024;
/// Argon2id's passes over that memory.
pub const KSF_PASSES: u32 = 2;
/// Argon2id's lanes.
pub const KSF_LANES: u32 = 1;

/// Bound into every login, so a login made for something else (another
/// protocol, a later version) cannot be passed off as one of these.
pub const CONTEXT: &[u8] = b"Heimdall password login, version 1";

/// The shortest password allowed. The server never sees passwords, so
/// every app checks this before setting one ([`check_new_password`]).
pub const MIN_PASSWORD_CHARS: usize = 8;
/// The longest.
pub const MAX_PASSWORD_CHARS: usize = 256;

/// Why a password login or registration did not work.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The client's side of a login failed: the password is not the
    /// account's, the account does not exist, or the server is not the one
    /// the password was set up with. On purpose, these look the same.
    #[error("wrong username or password")]
    WrongPassword,
    /// A message was not a valid OPAQUE message.
    #[error("a password login message was not valid")]
    Malformed,
    /// The library failed for another reason.
    #[error("the password could not be processed: {0}")]
    Internal(String),
}

fn internal(e: impl std::fmt::Display) -> Error {
    Error::Internal(e.to_string())
}

/// The key stretching function with Heimdall's parameters, set here
/// rather than left to the library's defaults, so an update cannot change
/// them and lock everyone out.
fn ksf() -> Argon2<'static> {
    let params = Params::new(KSF_MEMORY_KIB, KSF_PASSES, KSF_LANES, None)
        .expect("Heimdall's Argon2 parameters are valid");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Whether `password` will do as a new password: an explanation if not.
pub fn check_new_password(password: &str) -> Result<(), String> {
    let n = password.chars().count();
    if n < MIN_PASSWORD_CHARS {
        return Err(format!(
            "passwords need at least {MIN_PASSWORD_CHARS} characters"
        ));
    }
    if n > MAX_PASSWORD_CHARS {
        return Err(format!(
            "passwords can be at most {MAX_PASSWORD_CHARS} characters"
        ));
    }
    Ok(())
}

/// The credential identifier the server keys an account's OPRF by, from
/// the name's comparison key (the server passes `heimdall_proto::user_key`
/// of it, as its database compares names), so `Kim` and `kim` are the same
/// account.
pub fn credential_id(name: &str) -> Vec<u8> {
    name.trim().to_lowercase().into_bytes()
}

// --- the client: apps and the web pages ---------------------------------

/// A registration (setting a password) waiting for the server's answer.
pub struct ClientRegistration(opaque_ke::ClientRegistration<Suite>);

/// Starts setting a password: the message for the server, and the state to
/// finish with. The password is checked first ([`check_new_password`]).
pub fn register_start(password: &str) -> Result<(ClientRegistration, Vec<u8>), Error> {
    check_new_password(password).map_err(Error::Internal)?;
    let started = opaque_ke::ClientRegistration::<Suite>::start(&mut OsRng, password.as_bytes())
        .map_err(internal)?;
    Ok((
        ClientRegistration(started.state),
        started.message.serialize().to_vec(),
    ))
}

impl ClientRegistration {
    /// Finishes with the server's answer: the record to send back, which
    /// the server keeps. Runs Argon2id: slow on purpose.
    pub fn finish(self, password: &str, response: &[u8]) -> Result<Vec<u8>, Error> {
        let response =
            RegistrationResponse::<Suite>::deserialize(response).map_err(|_| Error::Malformed)?;
        let ksf = ksf();
        let finished = self
            .0
            .finish(
                &mut OsRng,
                password.as_bytes(),
                response,
                ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&ksf)),
            )
            .map_err(internal)?;
        Ok(finished.message.serialize().to_vec())
    }
}

/// A login waiting for the server's answer.
pub struct ClientLogin(opaque_ke::ClientLogin<Suite>);

/// Starts a login: the message for the server, and the state to finish
/// with.
pub fn login_start(password: &str) -> Result<(ClientLogin, Vec<u8>), Error> {
    let started = opaque_ke::ClientLogin::<Suite>::start(&mut OsRng, password.as_bytes())
        .map_err(internal)?;
    Ok((
        ClientLogin(started.state),
        started.message.serialize().to_vec(),
    ))
}

impl ClientLogin {
    /// Finishes with the server's answer: the message that proves the
    /// password to the server, or [`Error::WrongPassword`]. Runs
    /// Argon2id: slow on purpose.
    pub fn finish(self, password: &str, response: &[u8]) -> Result<Vec<u8>, Error> {
        let response =
            CredentialResponse::<Suite>::deserialize(response).map_err(|_| Error::Malformed)?;
        let ksf = ksf();
        let finished = self
            .0
            .finish(
                &mut OsRng,
                password.as_bytes(),
                response,
                ClientLoginFinishParameters::new(Some(CONTEXT), Identifiers::default(), Some(&ksf)),
            )
            .map_err(|e| match e {
                opaque_ke::errors::ProtocolError::InvalidLoginError => Error::WrongPassword,
                other => internal(other),
            })?;
        Ok(finished.message.serialize().to_vec())
    }
}

// --- the server -----------------------------------------------------------

/// The server's OPAQUE secret: its key pair and OPRF seed. Made once and
/// kept with the server's other secrets; losing it makes every password
/// stop working, and anyone who has it and the database can try to guess
/// passwords offline (each guess costing an Argon2id run).
pub struct ServerKey(ServerSetup<Suite>);

impl ServerKey {
    /// A new random key.
    pub fn generate() -> Self {
        ServerKey(ServerSetup::<Suite>::new(&mut OsRng))
    }

    /// Reads a key saved with [`ServerKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        ServerSetup::<Suite>::deserialize(bytes)
            .map(ServerKey)
            .map_err(|_| Error::Malformed)
    }

    /// The key, to keep.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.serialize().to_vec()
    }

    /// A short fingerprint of the public key, for an admin to check which
    /// key a server has: the first 16 bytes of its SHA-256, in hex.
    pub fn fingerprint(&self) -> String {
        use sha2::Digest;
        let public = self.0.keypair().public().serialize();
        sha2::Sha256::digest(public)[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

impl std::fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ServerKey")
            .field(&self.fingerprint())
            .finish()
    }
}

/// The server's answer to a client starting to set a password for the
/// account `credential_id`.
pub fn registration_response(
    key: &ServerKey,
    request: &[u8],
    credential_id: &[u8],
) -> Result<Vec<u8>, Error> {
    let request =
        RegistrationRequest::<Suite>::deserialize(request).map_err(|_| Error::Malformed)?;
    let started = ServerRegistration::<Suite>::start(&key.0, request, credential_id)
        .map_err(|_| Error::Malformed)?;
    Ok(started.message.serialize().to_vec())
}

/// Checks the record a client sent at the end of setting a password, and
/// gives it back as the server stores it.
pub fn registration_record(upload: &[u8]) -> Result<Vec<u8>, Error> {
    let upload = RegistrationUpload::<Suite>::deserialize(upload).map_err(|_| Error::Malformed)?;
    Ok(ServerRegistration::<Suite>::finish(upload)
        .serialize()
        .to_vec())
}

/// A login waiting for the client's last message.
pub struct ServerLogin(opaque_ke::ServerLogin<Suite>);

/// The server's answer to a login for `credential_id`, whose stored record
/// is `record`. With no record (no such account, or one with no password
/// set) the answer is a made-up one, as RFC 9807 says, which looks like a
/// real one and is the same each time for the same name: nobody learns
/// from it whether the account exists. The login then fails at
/// [`ServerLogin::finish`].
pub fn login_response(
    key: &ServerKey,
    record: Option<&[u8]>,
    request: &[u8],
    credential_id: &[u8],
) -> Result<(ServerLogin, Vec<u8>), Error> {
    let record = match record {
        Some(bytes) => Some(ServerRegistration::<Suite>::deserialize(bytes).map_err(internal)?),
        None => None,
    };
    let request = CredentialRequest::<Suite>::deserialize(request).map_err(|_| Error::Malformed)?;
    let started = opaque_ke::ServerLogin::start(
        &mut OsRng,
        &key.0,
        record,
        request,
        credential_id,
        ServerLoginParameters {
            context: Some(CONTEXT),
            identifiers: Identifiers::default(),
        },
    )
    .map_err(|_| Error::Malformed)?;
    Ok((
        ServerLogin(started.state),
        started.message.serialize().to_vec(),
    ))
}

impl ServerLogin {
    /// Checks the client's last message: Ok if it knew the password.
    pub fn finish(self, finalization: &[u8]) -> Result<(), Error> {
        let message = CredentialFinalization::<Suite>::deserialize(finalization)
            .map_err(|_| Error::WrongPassword)?;
        self.0
            .finish(
                message,
                ServerLoginParameters {
                    context: Some(CONTEXT),
                    identifiers: Identifiers::default(),
                },
            )
            .map(|_| ())
            .map_err(|_| Error::WrongPassword)
    }
}

/// Sets a password with both sides in one process, for the server's own
/// command line (`heimdall-server user add` and `passwd`), which runs on
/// the server with its key: the record to store. The password is used
/// here and dropped; nothing but the record is kept.
pub fn register_locally(
    key: &ServerKey,
    password: &str,
    credential_id: &[u8],
) -> Result<Vec<u8>, Error> {
    let (client, request) = register_start(password)?;
    let response = registration_response(key, &request, credential_id)?;
    let upload = client.finish(password, &response)?;
    registration_record(&upload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(key: &ServerKey, record: Option<&[u8]>, name: &str, password: &str) -> bool {
        let (client, request) = login_start(password).unwrap();
        let (server, response) =
            login_response(key, record, &request, &credential_id(name)).unwrap();
        match client.finish(password, &response) {
            Ok(finalization) => server.finish(&finalization).is_ok(),
            Err(e) => {
                assert_eq!(e, Error::WrongPassword);
                false
            }
        }
    }

    #[test]
    fn register_and_log_in() {
        let key = ServerKey::generate();
        let (client, request) = register_start("correct horse").unwrap();
        let response = registration_response(&key, &request, &credential_id("Kim")).unwrap();
        let upload = client.finish("correct horse", &response).unwrap();
        let record = registration_record(&upload).unwrap();
        // The record holds nothing the password can be read from.
        assert!(
            !record
                .windows(b"correct horse".len())
                .any(|w| w == b"correct horse")
        );

        assert!(login(&key, Some(&record), "kim", "correct horse"));
        assert!(login(&key, Some(&record), " KIM ", "correct horse"));
        assert!(!login(&key, Some(&record), "kim", "wrong horse"));
        // Another server's key does not take the record.
        assert!(!login(
            &ServerKey::generate(),
            Some(&record),
            "kim",
            "correct horse"
        ));
    }

    #[test]
    fn an_unknown_account_answers_like_a_real_one() {
        let key = ServerKey::generate();
        let record = register_locally(&key, "a long password", &credential_id("kim")).unwrap();
        let answer = |record: Option<&[u8]>, name: &str| {
            let (_, request) = login_start("a guess at it").unwrap();
            login_response(&key, record, &request, &credential_id(name))
                .unwrap()
                .1
        };
        let real = answer(Some(&record), "kim");
        let fake = answer(None, "nobody");
        assert_eq!(real.len(), fake.len(), "the same size");
        assert!(!login(&key, None, "nobody", "a long password"));
    }

    #[test]
    fn keys_survive_saving() {
        let key = ServerKey::generate();
        let again = ServerKey::from_bytes(&key.to_bytes()).unwrap();
        assert_eq!(key.fingerprint(), again.fingerprint());
        let record = register_locally(&key, "a long password", &credential_id("kim")).unwrap();
        assert!(login(&again, Some(&record), "kim", "a long password"));
        assert!(ServerKey::from_bytes(b"not a key").is_err());
    }

    #[test]
    fn password_rules() {
        assert!(check_new_password("short").is_err());
        assert!(check_new_password("long enough").is_ok());
        assert!(check_new_password(&"x".repeat(257)).is_err());
        assert!(register_start("short").is_err());
    }

    #[test]
    fn broken_messages_are_refused() {
        let key = ServerKey::generate();
        assert_eq!(
            registration_response(&key, b"junk", b"kim").unwrap_err(),
            Error::Malformed
        );
        assert_eq!(registration_record(b"junk").unwrap_err(), Error::Malformed);
        let (client, _) = login_start("a long password").unwrap();
        assert_eq!(
            client.finish("a long password", b"junk").unwrap_err(),
            Error::Malformed
        );
        let record = register_locally(&key, "a long password", b"kim").unwrap();
        let (_, request) = login_start("a long password").unwrap();
        let (server, _) = login_response(&key, Some(&record), &request, b"kim").unwrap();
        assert_eq!(server.finish(b"junk").unwrap_err(), Error::WrongPassword);
    }
}
