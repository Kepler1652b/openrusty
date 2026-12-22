use keyring::Entry;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const SERVICE_NAME: &str = "com.openrusty.OpenRusty.vpn";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CredentialPolicy {
    /// Never retain credentials after the current authentication attempt.
    #[default]
    AskEveryTime,
    /// Retain credentials in process memory until OpenRusty exits; buffers are zeroized on drop.
    Session,
    /// Store credentials in the desktop Secret Service (GNOME Keyring/KDE Wallet).
    Secure,
}

impl CredentialPolicy {
    pub fn label(self) -> &'static str {
        match self {
            Self::AskEveryTime => "Ask every time",
            Self::Session => "Remember for this session",
            Self::Secure => "Remember securely",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::AskEveryTime => Self::Session,
            Self::Session => Self::Secure,
            Self::Secure => Self::AskEveryTime,
        }
    }
}

/// Credentials are deliberately non-Clone and erased when dropped.
pub struct Credentials {
    username: String,
    password: String,
}

impl Credentials {
    pub fn new(username: String, password: String) -> Self {
        Self { username, password }
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn password(&self) -> &str {
        &self.password
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct CredentialStore;

impl CredentialStore {
    pub fn new() -> Self {
        Self
    }

    fn entry(profile_id: &str) -> Result<Entry, keyring::Error> {
        Entry::new(SERVICE_NAME, profile_id)
    }

    pub fn load(&self, profile_id: &str) -> Result<Option<Credentials>, String> {
        let entry = Self::entry(profile_id).map_err(|error| error.to_string())?;
        let secret = match entry.get_password() {
            Ok(secret) => Zeroizing::new(secret),
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(error) => return Err(format!("desktop keyring is unavailable: {error}")),
        };

        let (username, password): (String, String) =
            serde_json::from_str(&secret).map_err(|_| {
                "saved credentials are unreadable; remove them and sign in again".to_string()
            })?;
        Ok(Some(Credentials::new(username, password)))
    }

    pub fn save(&self, profile_id: &str, credentials: &Credentials) -> Result<(), String> {
        let entry = Self::entry(profile_id).map_err(|error| error.to_string())?;
        let serialized = Zeroizing::new(
            serde_json::to_string(&(credentials.username(), credentials.password()))
                .map_err(|error| format!("could not encode credentials: {error}"))?,
        );
        entry
            .set_password(&serialized)
            .map_err(|error| format!("could not save credentials to the desktop keyring: {error}"))
    }

    pub fn delete(&self, profile_id: &str) -> Result<(), String> {
        let entry = Self::entry(profile_id).map_err(|error| error.to_string())?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(format!("could not remove saved credentials: {error}")),
        }
    }

    // pub fn has_saved(&self, profile_id: &str) -> Result<bool, String> {
    //     self.load(profile_id)
    //         .map(|credentials| credentials.is_some())
    // }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_cycles_through_all_modes() {
        assert_eq!(
            CredentialPolicy::AskEveryTime.next(),
            CredentialPolicy::Session
        );
        assert_eq!(CredentialPolicy::Session.next(), CredentialPolicy::Secure);
        assert_eq!(
            CredentialPolicy::Secure.next(),
            CredentialPolicy::AskEveryTime
        );
    }

    #[test]
    fn credentials_expose_only_borrowed_values() {
        let credentials = Credentials::new("alice".into(), "secret".into());
        assert_eq!(credentials.username(), "alice");
        assert_eq!(credentials.password(), "secret");
    }
}
