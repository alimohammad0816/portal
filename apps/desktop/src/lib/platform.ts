import { api } from "./api";

/** These apps look and work a little differently: see their uses. */
export const isMac = /Mac/.test(navigator.userAgent);
export const isWindows = /Windows/.test(navigator.userAgent);

/** Where the desktop keeps passwords, and where Portal waits when closed. */
export const KEYRING = isMac ? "Keychain" : isWindows ? "Credential Manager" : "keyring";
export const TRAY = isMac ? "menu bar" : "tray";

let byApp = !isMac && !isWindows;
if (isWindows) {
  api.splitByApp().then((v) => {
    byApp = v;
  }, () => {});
}

/** Whether this system can split traffic by app. */
export const offersApps = () => byApp;
