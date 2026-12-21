#!/usr/bin/env bash
# setup.sh for real on Linux or macOS: builds AgentWarden, installs it into a temporary home,
# checks that the dashboard answers, that a second run changes nothing, and that uninstall
# leaves only the kept data. CI runs it; nothing in your own home folder is used, and nothing
# starts at login.
#
#   bash tests/setup-unix-real.sh NEW_FOLDER PORT
#
# NEW_FOLDER must not exist yet; it is left behind for a look.
set -u
top=${1:?the new folder to work in} port=${2:?a free port}
repo=$(cd "$(dirname "$0")/.." && pwd -P)

# The Rust toolchain stays where it is; everything else of the person goes to the new folder.
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
mkdir "$top" || exit 1
top=$(cd "$top" && pwd -P)
export HOME="$top/home" WARDEN_HOME="$top/home"
export XDG_DATA_HOME="$HOME/xdg/data" XDG_CONFIG_HOME="$HOME/xdg/config" XDG_CACHE_HOME="$HOME/xdg/cache" XDG_STATE_HOME="$HOME/xdg/state"
mkdir "$HOME"
case $(uname -s) in
  Darwin) root="$HOME/Library/Application Support/AgentWarden" ;;
  *) root="$XDG_DATA_HOME/agentwarden" ;;
esac

ok() { echo "ok    $*"; }
bad() {
  echo ""
  echo "FAILED: $*"
  echo "--- files in the temporary home:"
  find "$HOME" | sed "s|^$top/||" | head -n 80
  echo "--- the end of AgentWarden's log:"
  tail -n 40 "$root/data/wardend.log" 2>/dev/null
  # Stop what this script installed, by its own path.
  [ ! -f "$root/bin/setup.sh" ] || bash "$root/bin/setup.sh" --stop
  exit 1
}
installed_files() { find "$HOME" -path "$root/data" -prune -o -type f -exec cksum {} \; -exec ls -l {} \; | sort; }
daemons() { ps -ww -U "$(id -u)" -o pid= -o args= | grep -F "$root/bin/wardend " | grep -v grep; }

echo "=== 1. install"
"$BASH" "$repo/setup.sh" --port "$port" --no-browser 2>&1 | tee "$top/install.txt"
[ "${PIPESTATUS[0]}" = 0 ] || bad "setup.sh did not install AgentWarden (see above)"
ok "setup.sh installed AgentWarden"
for p in wardend warden-analyzer warden-bridge warden-mcp setup.sh agent/agent.mjs skills/agentwarden-safety/SKILL.md; do
  [ -f "$root/bin/$p" ] || bad "$p is not in $root/bin"
done
ok "the programs are in $root/bin"
[ -z "$(ls "$HOME/Library/LaunchAgents" "$XDG_CONFIG_HOME/systemd/user" "$XDG_CONFIG_HOME/autostart" 2>/dev/null)" ] || bad "something was set to start at login"
ok "nothing starts at login"

link=$(sed -n 's/^Dashboard: //p' "$top/install.txt")
page=$(curl -sS -L -m 30 -c "$top/cookies" -b "$top/cookies" "$link") || bad "the dashboard does not answer at the printed address"
case $page in *AgentWarden*) ok "the printed address opens the dashboard" ;; *) bad "the printed address does not show the dashboard: $page" ;; esac
if [ "$(uname -s)" = Linux ]; then
  # Also proves that warden-sandbox-init is where wardend looks for it.
  grep -q '^Sandboxes: this system can run them' "$top/install.txt" || bad "the daemon's own probe says it cannot run sandboxes"
  ok "the daemon can run sandboxes with the installed helper"
fi

echo "=== 2. a second run"
installed_files > "$top/before.txt"; daemons > "$top/daemon-before.txt"
"$BASH" "$repo/setup.sh" --no-browser 2>&1 | tee "$top/second.txt"
[ "${PIPESTATUS[0]}" = 0 ] || bad "the second run failed"
grep -q "up to date and running (port $port)" "$top/second.txt" || bad "the second run did not say that all is up to date"
installed_files > "$top/after.txt"; daemons > "$top/daemon-after.txt"
diff "$top/before.txt" "$top/after.txt" || bad "the second run changed installed files (above: before and after)"
diff "$top/daemon-before.txt" "$top/daemon-after.txt" || bad "the second run restarted AgentWarden"
[ -s "$top/before.txt" ] || bad "no installed file was found"
[ -s "$top/daemon-after.txt" ] || bad "no running wardend was found"
ok "the second run changed no file and restarted nothing"

echo "=== 3. uninstall"
"$BASH" "$root/bin/setup.sh" --uninstall || bad "the uninstall failed"
[ -z "$(daemons)" ] || bad "wardend still runs: $(daemons)"
ok "AgentWarden has stopped"
grep -q '"daemon.stop"' "$root/data/audit/audit.jsonl" || bad "the stop is not in the activity log"
ok "it stopped cleanly and recorded it; the activity log is kept"
# macOS itself may keep caches in a home folder.
left=$(find "$HOME" \( -path "$root/data" -o -path "$HOME/Library/Caches" \) -prune -o ! -type d -print)
[ -z "$left" ] || bad "files left behind besides the kept data: $left"
[ ! -e "$root/bin" ] || bad "the program folder is still there"
ok "nothing is left but the kept data"
echo "setup.sh works on this system"
