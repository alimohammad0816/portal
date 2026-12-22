#!/bin/bash
# Install the cask the way the README says, but with this build's package,
# then remove it. For CI runners.
#   homebrew-test.sh portal-macos-arm64.pkg
set -euo pipefail
pkg=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ENV_HINTS=1

# A tap is a git repository with a Casks folder, like this one.
tap=$(mktemp -d)
cp -R Casks "$tap/"
sed -i '' "s|^  url .*|  url \"file://$pkg\"|" "$tap/Casks/portal.rb"
git -C "$tap" init -q
git -C "$tap" add .
git -C "$tap" -c user.name=ci -c user.email=ci@localhost commit -qm cask
brew tap alimohammad0816/portal "$tap"
brew install --cask alimohammad0816/portal/portal
for _ in $(seq 20); do portal status && break || sleep 1; done
portal status
brew list --cask portal
brew uninstall --cask --zap portal
test ! -e /Applications/Portal.app
test ! -e /Library/LaunchDaemons/io.github.alimohammad0816.Portal.Daemon.plist
test ! -e /var/db/portald
echo "installs and uninstalls with Homebrew"
