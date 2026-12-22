# This repository doubles as a Homebrew tap:
#   brew tap alimohammad0816/portal https://github.com/alimohammad0816/portal
#   brew install --cask alimohammad0816/portal/portal
#
# Portal updates itself and checks each update's signature, so the cask just
# installs the latest release.
cask "portal" do
  version :latest
  sha256 :no_check

  url "https://github.com/alimohammad0816/portal/releases/latest/download/portal-macos-arm64.pkg"
  name "Portal"
  desc "OpenVPN client with split tunnelling and a kill switch"
  homepage "https://github.com/alimohammad0816/portal"

  auto_updates true
  depends_on arch: :arm64
  depends_on macos: :tahoe

  pkg "portal-macos-arm64.pkg"

  uninstall quit:    "io.github.alimohammad0816.Portal",
            script:  {
              executable:   "/Library/PrivilegedHelperTools/io.github.alimohammad0816.Portal/uninstall.sh",
              sudo:         true,
              must_succeed: false,
            },
            pkgutil: "io.github.alimohammad0816.Portal"

  zap delete: "/var/db/portald",
      trash:  [
        "~/Library/Application Support/io.github.alimohammad0816.Portal",
        "~/Library/Caches/io.github.alimohammad0816.Portal",
        "~/Library/WebKit/io.github.alimohammad0816.Portal",
      ]
end
