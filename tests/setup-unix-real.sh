#!/usr/bin/env bash
# setup.sh for real on Linux or macOS: builds AgentWarden, installs it into a temporary home,
# checks that the dashboard answers, that a second run changes nothing, that stopping ends a
# running agent too, that another program on its port is not taken for it, and that uninstall gives a
# protected AI tool its settings back and leaves only the kept data. CI runs it; nothing in your own
# home folder is used, and nothing starts at login.
# Needs curl and Node.js.
#
#   bash tests/setup-unix-real.sh NEW_FOLDER PORT     (also uses the port after PORT)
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
grep -q '^AgentWarden does not start again after a restart\. Until you start it, nothing your AI tools do is checked\.$' "$top/install.txt" &&
  grep -qF "To start it when you log in: '$root/bin/setup.sh' --autostart" "$top/install.txt" || bad "setup.sh does not say so, or not how to change it"
ok "and setup.sh says what that means"

link=$(sed -n 's/^Dashboard: //p' "$top/install.txt")
page=$(curl -sS -L -m 30 -c "$top/cookies" -b "$top/cookies" "$link") || bad "the dashboard does not answer at the printed address"
case $page in *AgentWarden*) ok "the printed address opens the dashboard" ;; *) bad "the printed address does not show the dashboard: $page" ;; esac
# Started by systemd at login, its output is in the system's journal, which others may read too.
grep -q '^Dashboard: ' "$root/data/wardend.log" && ! grep -q 'auth?' "$root/data/wardend.log" || bad "what AgentWarden writes into its log holds the link that signs in"
ok "its own output does not hold the link that signs in"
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

echo "=== 3. a second one at login, stopping while an agent runs and a dashboard page is open"
# systemd and launchd start one that ended with an error again and again.
said=$(WARDEN_AT_LOGIN=1 "$root/bin/wardend" --data "$root/data" --port "$port" 2>&1) || bad "at login, while another one runs, it ends with an error: $said"
case $said in *"runs already with the data folder $root/data"*) ;; *) bad "it does not say why it ends: $said" ;; esac
"$root/bin/wardend" --data "$root/data" --port "$port" > "$top/twice.txt" 2>&1 && bad "a second one that somebody starts by hand ends without an error"
ok "a second one at login ends by itself, without an error"
# The agent ignores the hang-up of its terminal and the polite request to end. On macOS only
# wardend itself ends a sandbox's processes; the open page keeps its connection for longer than
# a stop takes.
base="http://127.0.0.1:$port" token=$(cat "$root/data/secrets/api.token")
call() { curl -sS -m 60 -X "$1" -H "Authorization: Bearer $token" -H 'X-Warden: 1' -H 'Content-Type: application/json' -d "${3-}" "$base$2"; }
made=$(call POST /api/sandboxes '{"name":"stop test","agent":{"kind":"command","task":"run on","command":"trap \"\" HUP TERM; while :; do echo x >> \"$WARDEN_WORKSPACE/beat\"; sleep 0.2; done"}}')
id=$(printf '%s' "$made" | node -pe 'JSON.parse(require("fs").readFileSync(0, "utf8")).id') || bad "no sandbox was made: $made"
curl -sN -H "Authorization: Bearer $token" "$base/api/events/stream" > /dev/null 2>&1 &
started=$(call POST "/api/sandboxes/$id/start" '{}')
beats() { find "$root/data" -name beat -type f -exec cat {} + 2>/dev/null | wc -l | tr -d ' '; }
for _ in $(seq 1 100); do [ "$(beats)" -gt 3 ] && break; sleep 0.2; done
[ "$(beats)" -gt 3 ] || bad "the agent did not run: $started"
"$BASH" "$root/bin/setup.sh" --stop || bad "--stop failed"
[ -z "$(daemons)" ] || bad "wardend still runs: $(daemons)"
before=$(beats)
sleep 2
[ "$(beats)" = "$before" ] || bad "the agent still runs after AgentWarden has stopped"
grep -q '"sandbox.terminate"' "$root/data/audit/audit.jsonl" || bad "the end of the agent is not in the activity log"
ok "the agent ended with AgentWarden, and that is recorded"

echo "=== 4. stopping one that was started by hand, under another spelling of its path"
by_hand() {   # by_hand DATA
  ( cd "$root/bin" && exec nohup ./wardend --data "$1" --port $((port + 1)) ) > "$top/by-hand.log" 2>&1 < /dev/null &
  hand=$!
  for _ in $(seq 1 100); do grep -q '^Dashboard: ' "$top/by-hand.log" && break; sleep 0.2; done
  "$BASH" "$root/bin/setup.sh" --stop || bad "--stop failed"
  if kill -0 "$hand" 2>/dev/null; then kill -KILL "$hand"; bad "the one started with --data $1 still runs"; fi
}
by_hand ../data
ok "it was stopped"
if [ "$(uname -s)" = Linux ]; then
  by_hand "$top/other data"
  ok "also with a data folder of its own"
fi

echo "=== 5. another program on its port"
# It says yes to everything and keeps what it was sent.
node -e '
  const fs = require("fs"), [port, file] = process.argv.slice(1);
  require("http").createServer((q, r) => { fs.appendFileSync(file, `${q.method} ${q.url} ${q.headers.authorization ? "with a key" : ""}\n`); r.end("[]"); }).listen(+port, "127.0.0.1");
' "$port" "$top/stranger.txt" &
stranger=$!
for _ in $(seq 1 100); do curl -s "$base/hello" > /dev/null && break; sleep 0.2; done
# RUST_BACKTRACE adds a long list of functions to the reason: many Rust developers have it set.
said=$(RUST_BACKTRACE=1 "$BASH" "$root/bin/setup.sh" --open --no-browser 2>&1) && bad "--open took it for AgentWarden: $said"
case $said in *"AgentWarden did not start"*"cannot listen on 127.0.0.1:$port"*) ;; *) bad "--open does not say why it failed: $said" ;; esac
grep -q '^Stack backtrace:' "$root/data/wardend.log" || bad "RUST_BACKTRACE did nothing, so this proves nothing"
said=$("$BASH" "$root/bin/setup.sh" --uninstall 2>&1) && bad "--uninstall took its word about the AI tools: $said"
[ -x "$root/bin/wardend" ] || bad "--uninstall removed the programs: $said"
got=$(grep -v '^GET /hello ' "$top/stranger.txt")
[ -z "$got" ] || bad "setup.sh sent it something: $got"
kill "$stranger"; wait "$stranger" 2>/dev/null
ok "it is not taken for AgentWarden, and it was sent nothing"

echo "=== 6. uninstall while an AI tool is protected"
# Settings as a person has them: a hook of their own, an order and an indentation of their own.
settings="$HOME/.claude/settings.json" skill="$HOME/.claude/skills/agentwarden-safety/SKILL.md"
mkdir "$HOME/.claude"
cat > "$settings" << 'END'
{
      "theme" : "dark",
  "model":"opus",
	"hooks": { "PreToolUse": [ {"matcher": "Bash",
        "hooks": [ { "type": "command", "command": "echo mine >> \"$HOME/my hook.log\"" } ] } ] },
  "permissions": { "deny": [], "allow": [ "Read", "Bash(ls:*)" ] }
}
END
cp "$settings" "$top/settings.json"

# The installed AgentWarden protects Claude Code, and the program that its settings name checks a step.
protect() {
  local answer said
  "$BASH" "$root/bin/setup.sh" --open --no-browser > /dev/null || bad "AgentWarden did not start again"
  token=$(cat "$root/data/secrets/api.token")
  answer=$(call POST /api/integrations/claude-code/protect '{"skill":true}')
  grep -qF "$root/bin/warden-guard" "$settings" && [ -f "$skill" ] || bad "Claude Code was not protected: $answer"
  said=$(node -p 'JSON.stringify({ session_id: "s1", cwd: process.env.HOME, hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: process.env.HOME + "/.ssh/id_rsa" }, tool_use_id: "t1" })' |
    "$root/bin/warden-guard" hook claude-code PreToolUse)
  case $said in *'"permissionDecision":"ask"'*) ;; *) bad "no question before a key is read, but: $said" ;; esac
  ok "Claude Code is protected: AgentWarden asks before a key is read"
}
given_back() {
  cmp "$top/settings.json" "$settings" || bad "Claude Code's settings are not as they were: $(cat "$settings")"
  [ ! -e "$skill" ] || bad "AgentWarden's skill is still there"
  ok "Claude Code has its settings back, byte for byte"
}
protect
"$BASH" "$root/bin/setup.sh" --uninstall || bad "the uninstall failed"
given_back

echo "=== 7. installed again, and uninstalled while it is stopped"
# Only AgentWarden itself takes its lines out of a tool's settings, so the uninstall starts it once more.
"$BASH" "$repo/setup.sh" --port "$port" --no-browser > "$top/again.txt" 2>&1 || bad "it could not be installed again: $(cat "$top/again.txt")"
protect
"$BASH" "$root/bin/setup.sh" --stop || bad "--stop failed"
grep -qF "$root/bin/warden-guard" "$settings" || bad "stopping took the protection out of Claude Code"
stops=$(grep -c '"daemon.stop"' "$root/data/audit/audit.jsonl")
"$BASH" "$root/bin/setup.sh" --uninstall || bad "the uninstall failed"
given_back
[ -z "$(daemons)" ] || bad "wardend still runs: $(daemons)"
ok "AgentWarden has stopped"
[ "$(grep -c '"daemon.stop"' "$root/data/audit/audit.jsonl")" -gt "$stops" ] || bad "the stop is not in the activity log"
ok "it stopped cleanly and recorded it; the activity log is kept"
# macOS itself may keep caches in a home folder.
left=$(find "$HOME" \( -path "$root/data" -o -path "$HOME/Library/Caches" \) -prune -o ! -type d ! -path "$settings" -print)
[ -z "$left" ] || bad "files left behind besides the kept data: $left"
[ ! -e "$root/bin" ] || bad "the program folder is still there"
ok "nothing of AgentWarden is left but the kept data"
echo "setup.sh works on this system"
