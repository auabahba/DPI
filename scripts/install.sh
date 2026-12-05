#!/usr/bin/env bash
# Installs dpi and dpi-agent on this machine from a checkout.
#
#   bash scripts/install.sh
#
# One command, and it does what the manual steps in the README spell out, in
# order: fill in a missing C linker and the Rust toolchain, build the release
# binaries, create the `dpi` system user and group, install `dpi` and
# `dpi-agent` under /usr/local/bin, and install, enable and start the
# socket-activated agent unit.
#
# `--with-window` adds an optional last step: build `crates/dpi-gui` and install
# its binary and desktop entry. The window is its own workspace and needs Rust
# 1.95, so on an older rustc that step is skipped with a note and nothing else
# changes: the collectors still build on 1.75, and the CLI install is the same
# with or without the flag.
#
# Run it as your ordinary user: it calls sudo itself, and building as root
# would leave root-owned files in target/. It refuses to run as root for that
# reason.
#
# Every step is idempotent, so re-running it after a `git pull` rebuilds and
# reinstalls in place.
#
# Needs `curl` (to fetch rustup) and a C linker for the final link step; it
# installs either from the distribution's package manager when they are
# missing.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# DPI_PREFIX moves the binaries somewhere else than /usr/local, for trying the
# script out without touching the system install.
prefix=${DPI_PREFIX:-/usr/local}
# DPI_DESKTOP_DIR moves the window's launcher entry, for the same reason.
desktop_dir=${DPI_DESKTOP_DIR:-/usr/share/applications}
unit_dir=/etc/systemd/system
relogin=no
# Filled in by the window step: installed, skipped, or left as no.
window=no
with_window=no

step() {
  echo
  echo "== $*"
}

die() {
  echo "install: $*" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
usage: bash scripts/install.sh [--with-window]

  --with-window   also build and install the window (crates/dpi-gui) and its
                  desktop entry. The window needs Rust 1.95 or newer; on an
                  older rustc the step is skipped with a note and everything
                  else is still installed.
  -h, --help      print this text
USAGE
}

for argument in "$@"; do
  case "$argument" in
    --with-window) with_window=yes ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die "unknown argument: $argument"
      ;;
  esac
done

# True when version $1 is at least version $2, compared numerically field by
# field so 1.75.0 >= 1.75 and 1.100 >= 1.75 both hold.
version_ge() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]
}

pkg_install() {
  if command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y "$@"
  elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -S --needed --noconfirm "$@"
  elif command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq
    sudo apt-get install -y "$@"
  elif command -v zypper >/dev/null 2>&1; then
    sudo zypper install -y "$@"
  else
    return 1
  fi
}

[ -f "$root/Cargo.toml" ] ||
  die "no Cargo.toml above $root; clone the repository and run this from inside it"

[ "$(id -u)" -ne 0 ] ||
  die "run this as your ordinary user, not root: it calls sudo itself and the build would leave root-owned files in $root/target"

command -v sudo >/dev/null 2>&1 || die "sudo is not installed"
sudo -v || die "sudo is not usable for $(id -un)"

step "checking the build prerequisites"
if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
  echo "no C linker; installing one"
  if command -v apt-get >/dev/null 2>&1; then
    pkg_install build-essential || die "could not install build-essential; install a C compiler and re-run"
  else
    pkg_install gcc || die "could not install gcc; install a C compiler and re-run"
  fi
fi
command -v curl >/dev/null 2>&1 ||
  pkg_install curl ||
  die "curl is missing and could not be installed; install it and re-run"

step "checking the Rust toolchain"
if [ -f "$HOME/.cargo/env" ]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
needed=$(sed -n 's/^rust-version *= *"\(.*\)"/\1/p' "$root/Cargo.toml")
needed=${needed:-1.75}

if command -v cargo >/dev/null 2>&1 && version_ge "$(cargo --version | awk '{print $2}')" "$needed"; then
  echo "cargo $(cargo --version | awk '{print $2}') is new enough ($needed or newer)"
elif command -v rustup >/dev/null 2>&1; then
  echo "updating stable to reach $needed"
  rustup update stable
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
else
  echo "installing Rust into $HOME/.cargo (rustup, minimal profile, stable)"
  curl -sSf https://sh.rustup.rs -o "${TMPDIR:-/tmp}/dpi-rustup.sh"
  sh "${TMPDIR:-/tmp}/dpi-rustup.sh" -y --profile minimal --default-toolchain stable --no-modify-path
  rm -f "${TMPDIR:-/tmp}/dpi-rustup.sh"
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
command -v cargo >/dev/null 2>&1 ||
  die "cargo is still not on PATH; open a new shell or add . \"\$HOME/.cargo/env\" to your rc file, then re-run"
version_ge "$(cargo --version | awk '{print $2}')" "$needed" ||
  die "cargo $(cargo --version | awk '{print $2}') is older than the $needed this workspace needs"
cargo --version
rustc --version

step "building the release binaries"
cd "$root"
cargo build --release --locked

step "creating the dpi system user"
if getent group dpi >/dev/null 2>&1; then
  echo "group dpi already exists"
else
  sudo groupadd --system dpi
fi
if getent passwd dpi >/dev/null 2>&1; then
  echo "user dpi already exists"
else
  sudo useradd --system --gid dpi --no-create-home --shell /usr/sbin/nologin dpi
fi

user=$(id -un)
if getent group dpi | cut -d: -f4 | tr ',' '\n' | grep -qx "$user"; then
  echo "$user is already in group dpi"
else
  sudo usermod -aG dpi "$user"
  relogin=yes
fi

step "installing binaries into $prefix/bin"
sudo install -d -m755 "$prefix/bin"
sudo install -m755 target/release/dpi "$prefix/bin/dpi"
sudo install -m755 target/release/dpi-agent "$prefix/bin/dpi-agent"

if command -v systemctl >/dev/null 2>&1; then
  step "installing the agent units"
  sudo install -d -m755 "$unit_dir"
  sudo install -m644 packaging/systemd/dpi-agent.socket \
    packaging/systemd/dpi-agent.service "$unit_dir/"
  sudo systemctl daemon-reload
  sudo systemctl reset-failed dpi-agent.service dpi-agent.socket 2>/dev/null || true
  sudo systemctl enable dpi-agent.socket
  sudo systemctl restart dpi-agent.socket
  if ! sudo systemctl is-active --quiet dpi-agent.socket; then
    die "dpi-agent.socket did not start; see: journalctl -u dpi-agent.socket"
  fi
else
  echo
  echo "no systemctl on this machine: binaries are installed, but the agent is"
  echo "socket-activated by systemd. Start it by hand with:"
  echo "  dpi-agent --socket /run/dpi/agent.sock"
fi

window_floor=1.95
if [ "$with_window" = yes ]; then
  step "building the window"
  window_dir=$root/crates/dpi-gui
  [ -d "$window_dir" ] || die "no $window_dir in this checkout"
  declared=$(sed -n 's/^rust-version *= *"\(.*\)"/\1/p' "$window_dir/Cargo.toml")
  window_floor=${declared:-1.95}
  if ! command -v rustc >/dev/null 2>&1; then
    echo "no rustc on PATH, so the window cannot be built"
    window=skipped
  elif ! version_ge "$(rustc --version | awk '{print $2}')" "$window_floor"; then
    echo "rustc $(rustc --version | awk '{print $2}') is older than the $window_floor the window needs"
    window=skipped
  else
    (cd "$window_dir" && cargo build --release)
    sudo install -m755 "$window_dir/target/release/dpi-gui" "$prefix/bin/dpi-gui"
    sudo install -d -m755 "$desktop_dir"
    sudo install -m644 "$root/packaging/desktop/dpi-gui.desktop" "$desktop_dir/"
    if command -v update-desktop-database >/dev/null 2>&1; then
      sudo update-desktop-database "$desktop_dir"
    fi
    window=installed
  fi
  if [ "$window" = skipped ]; then
    echo "the CLI and the agent are installed; to add the window later:"
    echo "  rustup update stable && bash scripts/install.sh --with-window"
  fi
fi

step "done"
echo "dpi:       $prefix/bin/dpi"
echo "dpi-agent: $prefix/bin/dpi-agent"
case "$window" in
  installed) echo "dpi-gui:   $prefix/bin/dpi-gui (also in the desktop menu)" ;;
  skipped) echo "dpi-gui:   skipped, rustc is older than $window_floor" ;;
  *) echo "dpi-gui:   not installed (pass --with-window)" ;;
esac
if [ "$relogin" = yes ]; then
  echo
  echo "added $user to group dpi: log out and back in (or run: newgrp dpi)"
  echo "before dpi check can open the agent socket"
fi
echo
echo "try: dpi check"
