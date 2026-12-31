#!/bin/bash
# PactGuard installer.
#   curl -fsSL https://raw.githubusercontent.com/SGgda/pact-guard/main/install.sh | bash
#
# Linux (Ubuntu/Debian): installs PactGuard for the current user.
# macOS: creates an isolated OrbStack machine that shares only ~/PactGuard, installs PactGuard
#        in it, and adds a `pactguard` command to your Mac. Running it again updates PactGuard.
set -euo pipefail

REPO="${PACTGUARD_REPO:-SGgda/pact-guard}"
REF="${PACTGUARD_REF:-main}"
RAW="https://raw.githubusercontent.com/$REPO/$REF"
MACHINE="${PACTGUARD_MACHINE:-pactguard-app}"
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf '\nPactGuard install stopped: %s\n' "$*" >&2; exit 1; }

install_linux() {
  command -v apt-get >/dev/null || die "this installer supports Ubuntu and Debian."
  say "Installing system tools"
  sudo apt-get update -qq </dev/null
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    python3 python3-venv strace faketime curl git ca-certificates </dev/null >/dev/null
  if ! command -v npx >/dev/null; then
    say "Installing Node.js (needed for npm servers)"
    curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - >/dev/null 2>&1
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nodejs </dev/null >/dev/null
  fi
  export PATH="$HOME/.local/bin:$PATH"
  if ! command -v uv >/dev/null; then
    say "Installing uv (needed for PyPI servers)"
    curl -LsSf https://astral.sh/uv/install.sh | sh >/dev/null 2>&1
  fi
  say "Installing PactGuard"
  uv tool install --quiet --force --refresh-package pactguard \
    "${PACTGUARD_SRC:-pactguard @ git+https://github.com/$REPO.git@$REF}" </dev/null
  sudo ln -sf "$HOME/.local/bin/pactguard" /usr/local/bin/pactguard
  mkdir -p "$HOME/PactGuard" 2>/dev/null || true
  say "Checking that it works"
  pactguard doctor </dev/null || die "a required tool is missing (see above)."
  # In a throwaway data folder, so the user's dashboard starts empty.
  PACTGUARD_HOME="$(mktemp -d)" pactguard scan demo:notes_server --fail-on fail \
    </dev/null >/tmp/pactguard-selftest.log 2>&1 \
    || { tail -20 /tmp/pactguard-selftest.log; die "the self-test scan failed."; }
  echo "Self-test scan passed."
}

fetch() {  # path in the repository, destination
  if [ -n "${PACTGUARD_LOCAL:-}" ]; then cp "$PACTGUARD_LOCAL/$1" "$2"; else curl -fsSL "$RAW/$1" -o "$2"; fi
}

# OrbStack shows shared folders under /mnt/mac by default. PactGuard needs ~/PactGuard at the same
# path as on the Mac, so that paths mean the same thing to the AI app and to the server.
folder_visible() {
  local mark=".pactguard-check-$$" ok=1
  echo ok > "$HOME/PactGuard/$mark"
  "$1" -m "$MACHINE" test -f "$HOME/PactGuard/$mark" </dev/null >/dev/null 2>&1 && ok=0
  rm -f "$HOME/PactGuard/$mark"
  return $ok
}

share_folder() {
  local orb="$1" dir="$HOME/PactGuard"
  folder_visible "$orb" && return
  say "Sharing ~/PactGuard with the machine"
  "$orb" config set "machine.$MACHINE.mounts" "$dir:$dir" </dev/null || true
  "$orb" restart "$MACHINE" </dev/null || true
  folder_visible "$orb" && return
  # Fallback: show the default location at the Mac path too, now and after every restart.
  "$orb" -m "$MACHINE" sudo sh -c 'set -e; mkdir -p "$1"
    grep -qF " $1 none bind" /etc/fstab || echo "/mnt/mac$1 $1 none bind,nofail 0 0" >> /etc/fstab
    mount --bind "/mnt/mac$1" "$1"' sh "$dir" </dev/null || true
  folder_visible "$orb" || die "the machine cannot see $dir. Send us the output of: orb config show"
}

install_mac() {
  local orb="" p tmp
  for p in "$(command -v orb || true)" /usr/local/bin/orb /opt/homebrew/bin/orb "$HOME/.orbstack/bin/orb"; do
    [ -z "$orb" ] && [ -n "$p" ] && [ -x "$p" ] && orb="$p"
  done
  [ -n "$orb" ] || die "PactGuard needs OrbStack (free for personal use). Install it from https://orbstack.dev, open it once, then run this again."

  mkdir -p "$HOME/PactGuard" "$HOME/.local/bin" "$HOME/.local/share/pactguard"
  if "$orb" list </dev/null 2>/dev/null | awk '{print $1}' | grep -qx "$MACHINE"; then
    say "Updating PactGuard in the machine '$MACHINE'"
  else
    say "Creating an isolated Linux machine '$MACHINE' (shares only ~/PactGuard)"
    "$orb" create --isolated --mount "$HOME/PactGuard:$HOME/PactGuard" ubuntu:noble "$MACHINE" </dev/null \
      || die "could not create the machine. If OrbStack does not know --isolated or --mount, update it (OrbStack menu, Check for Updates) and run this again."
  fi
  share_folder "$orb"
  tmp="$(mktemp)"
  fetch install.sh "$tmp"
  "$orb" -m "$MACHINE" /usr/bin/env "PACTGUARD_REPO=$REPO" "PACTGUARD_REF=$REF" bash -s < "$tmp"
  rm -f "$tmp"

  say "Adding the pactguard command to your Mac"
  fetch mac/edit_config.js "$HOME/.local/share/pactguard/edit_config.js"
  fetch mac/pactguard "$HOME/.local/bin/pactguard.new"
  chmod +x "$HOME/.local/bin/pactguard.new"
  /bin/bash -n "$HOME/.local/bin/pactguard.new" || die "the downloaded command does not work with this Mac's bash."
  mv "$HOME/.local/bin/pactguard.new" "$HOME/.local/bin/pactguard"
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) if ! grep -qs 'PactGuard installer' "$HOME/.zshrc"; then
         printf '\nexport PATH="$HOME/.local/bin:$PATH"  # added by the PactGuard installer\n' >> "$HOME/.zshrc"
       fi
       NEW_WINDOW=1 ;;
  esac
  say "PactGuard is ready."
  [ -n "${NEW_WINDOW:-}" ] && echo "Open a new Terminal window first, so it finds the new command."
  echo "Start it with:  pactguard dashboard"
}

main() {
  case "$(uname -s)" in
    Darwin) install_mac ;;
    Linux) install_linux ;;
    *) die "PactGuard runs on macOS and Linux." ;;
  esac
}
main
