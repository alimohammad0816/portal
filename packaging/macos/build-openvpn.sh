#!/usr/bin/env bash
# Build the OpenVPN that ships inside the macOS package: one arm64 binary
# with its libraries built in, so it needs nothing but macOS itself.
#
#   packaging/macos/build-openvpn.sh OUTPUT_DIR
set -euo pipefail

out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
prefix="$work/prefix"
jobs=$(sysctl -n hw.ncpu)
export MACOSX_DEPLOYMENT_TARGET=26.0
export CFLAGS="-O2 -arch arm64" LDFLAGS="-arch arm64"
# Nothing from Homebrew may slip in.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

fetch() { # url sha256 folder
  curl -fsSL --retry 3 "$1" -o "$work/$3.tar.gz"
  echo "$2  $work/$3.tar.gz" | shasum -a 256 -c -
  mkdir "$work/$3"
  tar -xzf "$work/$3.tar.gz" -C "$work/$3" --strip-components 1
}

fetch https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz \
  809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 openssl &
fetch https://www.oberhumer.com/opensource/lzo/download/lzo-2.10.tar.gz \
  c0f892943208266f9b6543b3ae308fab6284c5c90e627931446fb49b4221a072 lzo &
fetch https://github.com/lz4/lz4/archive/refs/tags/v1.11.1.tar.gz \
  683fed08a844ad012196381e40badf80c0bbe4962959761416d41c9e67d77ec7 lz4 &
fetch https://swupdate.openvpn.net/community/releases/openvpn-2.7.10.tar.gz \
  0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63 openvpn &
for job in $(jobs -p); do wait "$job"; done

(
  cd "$work/openssl"
  # Providers and settings are never loaded from disk: the paths below don't
  # exist, and OpenVPN runs as root.
  ./Configure darwin64-arm64-cc no-shared no-tests no-docs no-module no-engine \
    --prefix="$prefix" --openssldir=/var/empty/portal-openssl >/dev/null
  make -s -j"$jobs" build_libs >/dev/null
  make -s install_dev >/dev/null
)
(
  cd "$work/lzo"
  ./configure --quiet --prefix="$prefix" --disable-shared --enable-static \
    --build=aarch64-apple-darwin >/dev/null
  make -s -j"$jobs" >/dev/null
  make -s install >/dev/null
)
(
  cd "$work/lz4"
  make -s -C lib -j"$jobs" liblz4.a
  install -m 644 lib/liblz4.a "$prefix/lib/"
  install -m 644 lib/lz4.h "$prefix/include/"
)
(
  cd "$work/openvpn"
  ./configure --quiet --prefix="$prefix" --disable-shared --enable-static \
    --disable-plugins --disable-plugin-auth-pam --disable-plugin-down-root \
    --disable-debug --disable-unit-tests --disable-pkcs11 \
    OPENSSL_CFLAGS="-I$prefix/include" OPENSSL_LIBS="-L$prefix/lib -lssl -lcrypto" \
    LZO_CFLAGS="-I$prefix/include" LZO_LIBS="-L$prefix/lib -llzo2" \
    LZ4_CFLAGS="-I$prefix/include" LZ4_LIBS="-L$prefix/lib -llz4" >/dev/null
  make -s -j"$jobs" -C include >/dev/null
  make -s -j"$jobs" -C src/compat >/dev/null
  make -s -j"$jobs" -C src/openvpn >/dev/null
)

strip -x -o "$out/openvpn" "$work/openvpn/src/openvpn/openvpn"
codesign --force --sign - --identifier io.github.alimohammad0816.Portal.openvpn "$out/openvpn"
mkdir -p "$out/licenses"
cp "$work/openvpn/COPYING" "$out/licenses/OpenVPN.txt"
cp "$work/openvpn/COPYRIGHT.GPL" "$out/licenses/GPL-2.0.txt"
cp "$work/openssl/LICENSE.txt" "$out/licenses/OpenSSL.txt"
cp "$work/lzo/COPYING" "$out/licenses/LZO.txt"
cp "$work/lz4/lib/LICENSE" "$out/licenses/LZ4.txt"

if otool -L "$out/openvpn" | tail -n +2 | grep -vE '^\s+/(usr/lib|System/Library)/'; then
  echo "openvpn needs libraries that macOS doesn't have" >&2
  exit 1
fi
"$out/openvpn" --version | head -2
