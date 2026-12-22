#!/usr/bin/env bash
# Put the built app, service, CLI and OpenVPN into one installer package.
#
#   packaging/macos/build-pkg.sh OPENVPN_DIR OUTPUT.pkg
set -euo pipefail

cd "$(dirname "$0")/../.."
openvpn=$1
output=$2
id=io.github.alimohammad0816.Portal
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root="$work/root"
helper="$root/Library/PrivilegedHelperTools/$id"

mkdir -p "$root/Applications" "$root/Library/LaunchDaemons" "$helper"
ditto target/release/bundle/macos/Portal.app "$root/Applications/Portal.app"
install -m 644 "packaging/macos/$id.Daemon.plist" "$root/Library/LaunchDaemons/"
for b in portald portal; do
  strip -x -o "$helper/$b" "target/release/$b"
  codesign --force --sign - --identifier "$id.$b" "$helper/$b"
done
install -m 755 "$openvpn/openvpn" packaging/macos/uninstall.sh "$helper/"
cp -R "$openvpn/licenses" "$helper/licenses"
cp LICENSE "$helper/licenses/Portal.txt"
chmod 755 "$helper"/{portald,portal}
xattr -cr "$root"

# Without this, macOS would "update" any other copy of the app it finds,
# such as a build folder, instead of the one in Applications.
pkgbuild --analyze --root "$root" "$work/components.plist" >/dev/null
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "$work/components.plist"
# Lets an older version replace a newer one when the user asks for it.
/usr/libexec/PlistBuddy -c "Set :0:BundleIsVersionChecked false" "$work/components.plist"

mkdir "$work/pkgs"
pkgbuild --root "$root" --component-plist "$work/components.plist" \
  --identifier "$id" --version "$version" --install-location / \
  --scripts packaging/macos/scripts --ownership recommended \
  "$work/pkgs/portal.pkg"
sed "s/@VERSION@/$version/" packaging/macos/distribution.xml.in > "$work/distribution.xml"
mkdir -p "$(dirname "$output")"
productbuild --distribution "$work/distribution.xml" --package-path "$work/pkgs" "$output"
ls -l "$output"
