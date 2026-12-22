#!/bin/sh
# Remove Portal from this Mac:
#   sudo /Library/PrivilegedHelperTools/io.github.alimohammad0816.Portal/uninstall.sh
# Add --purge to delete saved profiles and settings too.
if [ "$(id -u)" != 0 ]; then
  echo "Run this with sudo." >&2
  exit 1
fi
id=io.github.alimohammad0816.Portal
dir=/Library/PrivilegedHelperTools/$id

/bin/launchctl bootout "system/$id.Daemon" 2>/dev/null
for _ in 1 2 3 4 5 6 7 8 9 10; do
  pgrep -qx portald || break
  sleep 1
done

# An always-on firewall outlives the service; lift it.
/sbin/pfctl -q -a com.apple/000.portal -F all 2>/dev/null
if [ -f /var/run/portald.pf-token ]; then
  /sbin/pfctl -q -X "$(cat /var/run/portald.pf-token)" 2>/dev/null
fi
/sbin/ifconfig lo0 -alias 127.0.0.153 2>/dev/null

user=$(stat -f %Su /dev/console)
home=$(dscl . -read "/Users/$user" NFSHomeDirectory 2>/dev/null | sed 's/^NFSHomeDirectory: //')
if [ -n "$home" ] && [ "$user" != root ]; then
  rm -f "$home/Library/LaunchAgents/$id.plist"
fi

rm -f "/Library/LaunchDaemons/$id.Daemon.plist"
rm -f /var/run/portald.sock /var/run/portald.pf-token /var/log/portald.log
if [ "$(readlink /usr/local/bin/portal)" = "$dir/portal" ]; then
  rm -f /usr/local/bin/portal
fi
rm -rf /var/run/portald /Applications/Portal.app
if [ "$1" = --purge ]; then
  rm -rf /var/db/portald
fi
/usr/sbin/pkgutil --forget "$id" >/dev/null 2>&1
rm -rf "$dir"
echo "Portal is removed."
if [ -d /var/db/portald ]; then
  echo "Saved profiles are still in /var/db/portald."
fi
exit 0
