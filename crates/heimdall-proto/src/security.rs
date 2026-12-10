//! An account's second factors, managed from the apps: an authenticator
//! app (TOTP, RFC 6238), passkeys (WebAuthn) and backup codes; and
//! approving a browser's login from an app that is logged in.
//!
//! All of it is optional and off until the person turns it on. With a
//! second factor on, a password login asks for a code as well
//! ([`crate::ServerMessage::SecondFactorNeeded`]). Passkeys are added on
//! the account's web page (a browser is what talks to them); the apps
//! list and remove them.

use serde::{Deserialize, Serialize};

/// A request about the account's second factors, in
/// [`crate::ClientMessage::Security`]. Only the person's own Heimdall apps
/// may send it, not other apps logged in through OAuth.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SecurityRequest {
    /// What is turned on: answered with [`SecurityEvent::Status`].
    Status,
    /// Start turning on an authenticator app: answered with
    /// [`SecurityEvent::TotpSetup`], the secret to add to the app. It is
    /// not on until [`SecurityRequest::TotpConfirm`].
    TotpStart,
    /// Turn the authenticator app on with a code it shows, proving it was
    /// set up right. Answered with [`SecurityEvent::BackupCodes`] when the
    /// account had no backup codes yet, then the status.
    TotpConfirm { code: String },
    /// Turn the authenticator app off, with a code from it or a backup
    /// code.
    TotpOff { code: String },
    /// Replace the backup codes with new ones, with a code from the
    /// authenticator app or a backup code. Answered with
    /// [`SecurityEvent::BackupCodes`].
    NewBackupCodes { code: String },
    /// Remove a passkey, by its id in [`SecurityStatus::passkeys`].
    RemovePasskey { id: i64 },
    /// Let a browser in: the code its login page shows when it is
    /// logging in by approval from an app (for browsers without
    /// JavaScript). Answered with [`SecurityEvent::BrowserApproved`].
    ApproveBrowser { code: String },
}

impl std::fmt::Debug for SecurityRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityRequest::Status => f.write_str("Status"),
            SecurityRequest::TotpStart => f.write_str("TotpStart"),
            SecurityRequest::TotpConfirm { .. } => f.write_str("TotpConfirm(..)"),
            SecurityRequest::TotpOff { .. } => f.write_str("TotpOff(..)"),
            SecurityRequest::NewBackupCodes { .. } => f.write_str("NewBackupCodes(..)"),
            SecurityRequest::RemovePasskey { id } => {
                f.debug_struct("RemovePasskey").field("id", id).finish()
            }
            SecurityRequest::ApproveBrowser { .. } => f.write_str("ApproveBrowser(..)"),
        }
    }
}

/// What is turned on for an account.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SecurityStatus {
    /// Whether an authenticator app is on.
    pub totp: bool,
    /// Its passkeys.
    #[serde(default)]
    pub passkeys: Vec<PasskeyInfo>,
    /// Backup codes not used yet.
    #[serde(default)]
    pub backup_codes_left: u32,
}

impl SecurityStatus {
    /// Whether a password login needs a second factor.
    pub fn second_factor(&self) -> bool {
        self.totp || !self.passkeys.is_empty()
    }
}

/// One of an account's passkeys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyInfo {
    pub id: i64,
    /// What the person called it when adding it.
    pub name: String,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}

/// An answer about second factors, in [`crate::ServerMessage::Security`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecurityEvent {
    Status {
        status: SecurityStatus,
    },
    /// The secret to add to an authenticator app: `secret` as base32 text
    /// to type in, and `uri` the `otpauth://` link a QR code holds.
    /// Answer [`SecurityRequest::TotpConfirm`] with a code the app shows.
    TotpSetup {
        secret: String,
        uri: String,
    },
    /// New backup codes, each good for one login. Shown only now: the
    /// server keeps only their hashes.
    BackupCodes {
        codes: Vec<String>,
    },
    /// The browser whose code was given is let in.
    BrowserApproved,
}

impl std::fmt::Debug for SecurityEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecurityEvent::Status { status } => {
                f.debug_struct("Status").field("status", status).finish()
            }
            SecurityEvent::TotpSetup { .. } => f.write_str("TotpSetup(..)"),
            SecurityEvent::BackupCodes { codes } => f
                .debug_struct("BackupCodes")
                .field("codes", &codes.len())
                .finish(),
            SecurityEvent::BrowserApproved => f.write_str("BrowserApproved"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_and_no_secrets_in_debug() {
        let secret = "JBSWY3DPEHPK3PXP";
        let request = crate::ClientMessage::Security {
            request: SecurityRequest::TotpConfirm {
                code: "123456".into(),
            },
        };
        assert_eq!(
            request.to_json(),
            r#"{"type":"security","request":{"action":"totp_confirm","code":"123456"}}"#
        );
        assert_eq!(
            crate::ClientMessage::from_json(&request.to_json()).unwrap(),
            request
        );
        assert!(!format!("{request:?}").contains("123456"));
        let setup = SecurityEvent::TotpSetup {
            secret: secret.into(),
            uri: format!("otpauth://totp/x?secret={secret}"),
        };
        assert!(!format!("{setup:?}").contains(secret));
        let codes = SecurityEvent::BackupCodes {
            codes: vec![secret.into()],
        };
        assert!(!format!("{codes:?}").contains(secret));
        let status = SecurityStatus::default();
        assert!(!status.second_factor());
        let event = crate::ServerMessage::Security {
            event: SecurityEvent::Status {
                status: SecurityStatus {
                    totp: true,
                    ..status
                },
            },
        };
        let back = crate::ServerMessage::from_json(&event.to_json()).unwrap();
        assert_eq!(back, event);
    }
}
