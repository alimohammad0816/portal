/** The macOS app looks and works a little differently: see its uses. */
export const isMac = /Mac/.test(navigator.userAgent);

/** Where the desktop keeps passwords, and where Portal waits when closed. */
export const KEYRING = isMac ? "Keychain" : "keyring";
export const TRAY = isMac ? "menu bar" : "tray";
