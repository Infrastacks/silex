#!/usr/bin/env bash
set -euo pipefail

# Install a SHA-256-verified OpenSSL 3.5.0 toolchain into /opt/openssl-3.5
# for Linux CI/release runners whose distro OpenSSL is older than 3.5.
PREFIX="/opt/openssl-3.5"
VERSION="3.5.0"
SHA256="344d0a79f1a9b08029b0744e2cc401a43f9c90acd1044d09a530b4885a8e9fc0"
URL="https://github.com/openssl/openssl/releases/download/openssl-${VERSION}/openssl-${VERSION}.tar.gz"

if [ ! -x "$PREFIX/bin/openssl" ] || ! "$PREFIX/bin/openssl" version | grep -Fq "OpenSSL ${VERSION}"; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  cd "$tmp"
  curl -fsSLo "openssl-${VERSION}.tar.gz" "$URL"
  printf '%s  openssl-%s.tar.gz\n' "$SHA256" "$VERSION" | sha256sum -c -
  tar -xzf "openssl-${VERSION}.tar.gz"
  cd "openssl-${VERSION}"
  ./Configure --prefix="$PREFIX" --libdir=lib no-docs no-tests
  make -j"$(nproc)" build_sw
  sudo make install_sw
fi

"$PREFIX/bin/openssl" version | grep -Fq "OpenSSL ${VERSION}"

if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$PREFIX/bin" >> "$GITHUB_PATH"
fi
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "LD_LIBRARY_PATH=$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" >> "$GITHUB_ENV"
fi
