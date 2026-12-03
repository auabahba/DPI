#!/usr/bin/env bash
# Installs the Rust toolchain this workspace needs.
#
# Toolchains and system packages do not survive workspace archiving, so re-run
# this after restoring a checkpoint before building.
set -euo pipefail

if ! command -v cargo >/dev/null 2>&1; then
  curl -sSf https://sh.rustup.rs -o /tmp/rustup.sh
  sh /tmp/rustup.sh -y --profile minimal --default-toolchain stable --no-modify-path
fi

# shellcheck disable=SC1091
. "$HOME/.cargo/env"
cargo --version
rustc --version
