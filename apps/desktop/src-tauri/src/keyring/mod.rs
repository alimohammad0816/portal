//! Saved VPN passwords, in the desktop's own password store.

use serde::{Deserialize, Serialize};

#[cfg(windows)]
mod credentials;
#[cfg(target_os = "macos")]
mod keychain;
#[cfg(target_os = "linux")]
mod secret_service;

#[cfg(windows)]
use self::credentials as system;
#[cfg(target_os = "macos")]
use self::keychain as system;
#[cfg(target_os = "linux")]
use self::secret_service as system;

#[cfg(windows)]
pub use self::credentials::forget_all;
pub use self::system::{forget, has, load, save};

/// Keyring entries: a profile's sign-in, its private key passphrase, and
/// the connection proxy's sign-in (shared by all profiles).
pub fn login_slot(profile: &str) -> String {
    profile.to_string()
}

pub fn key_slot(profile: &str) -> String {
    format!("{profile}:key")
}

pub const PROXY_SLOT: &str = "connection-proxy";

#[derive(Serialize, Deserialize, Clone)]
pub struct Saved {
    pub username: String,
    pub password: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round trip against the real keyring of the session running the
    /// tests: `cargo test -p portal-desktop -- --ignored keyring`.
    #[tokio::test]
    #[cfg_attr(not(windows), ignore)]
    async fn keyring_round_trip() {
        let id = "test-profile-delete-me";
        let saved = Saved {
            username: "alice".into(),
            password: "p@ss \"w\"".into(),
        };
        save(id, "test", &saved).await.unwrap();
        assert!(has(id).await);
        let back = load(id).await.unwrap().unwrap();
        assert_eq!(
            (back.username.as_str(), back.password.as_str()),
            ("alice", "p@ss \"w\"")
        );
        forget(id).await.unwrap();
        assert!(!has(id).await);
        assert!(load(id).await.unwrap().is_none());
    }
}
