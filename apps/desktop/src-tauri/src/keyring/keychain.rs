//! Saved VPN passwords in the user's login keychain. macOS lets only the
//! app that saved an item read it, and asks the user about any other.

use security_framework::base::Error;
use security_framework::item::{ItemClass, ItemSearchOptions};
use security_framework::passwords;

use super::Saved;

const SERVICE: &str = "io.github.alimohammad0816.Portal";
/// `errSecItemNotFound`.
const NOT_FOUND: i32 = -25300;

type Result<T> = std::result::Result<T, String>;

/// Keychain calls wait while macOS asks the user something.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::result::Result<T, Error> + Send + 'static,
) -> Result<Option<T>> {
    match tauri::async_runtime::spawn_blocking(f).await {
        Ok(Ok(v)) => Ok(Some(v)),
        Ok(Err(e)) if e.code() == NOT_FOUND => Ok(None),
        Ok(Err(e)) => Err(format!("Keychain: {e}")),
        Err(e) => Err(e.to_string()),
    }
}

pub async fn load(slot: &str) -> Result<Option<Saved>> {
    let slot = slot.to_string();
    let data = blocking(move || passwords::get_generic_password(SERVICE, &slot)).await?;
    Ok(data.and_then(|d| serde_json::from_slice(&d).ok()))
}

pub async fn save(slot: &str, _profile_name: &str, saved: &Saved) -> Result<()> {
    let value = serde_json::to_vec(saved).map_err(|e| e.to_string())?;
    let slot = slot.to_string();
    blocking(move || passwords::set_generic_password(SERVICE, &slot, &value)).await?;
    Ok(())
}

pub async fn forget(slot: &str) -> Result<()> {
    let slot = slot.to_string();
    blocking(move || passwords::delete_generic_password(SERVICE, &slot)).await?;
    Ok(())
}

/// Looks at the item's attributes only, which never asks the user.
pub async fn has(slot: &str) -> bool {
    let slot = slot.to_string();
    let found = blocking(move || {
        ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .account(&slot)
            .load_attributes(true)
            .search()
            .map(|items| !items.is_empty())
    })
    .await;
    matches!(found, Ok(Some(true)))
}
