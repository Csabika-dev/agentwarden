#!/bin/bash
# Temporary (see workflows/mac-lab.yml). Everything happens in a new folder, with a home folder and a
# Keychain of its own.
set -u
say() { printf '\n======== %s\n' "$*"; }
limit() { perl -e 'alarm shift; exec @ARGV or exit 127' "$@"; }   # macOS has no `timeout`
T=$(mktemp -d); T=$(cd "$T" && pwd -P); REPO=$PWD
B=$T/bin; H=$T/home; KC=$H/Library/Keychains/login.keychain-db
mkdir -p "$B" "$H/Library/Keychains" "$H/Library/Preferences"

say "this Mac"
sw_vers; uname -m; csrutil status; spctl --status
otool -L target/debug/wardend target/debug/warden-analyzer target/debug/warden-bridge | sort -u | head -30
cp target/debug/wardend target/debug/warden-* "$B" 2>/dev/null
codesign -dv "$B/wardend" 2>&1 | head -8

say "a Keychain of its own"
k() { HOME=$H limit 20 /usr/bin/security "$@"; echo "  (security $1: exit $?)"; }
k create-keychain -p test "$KC"; k set-keychain-settings "$KC"; k unlock-keychain -p test "$KC"
k list-keychains -d user -s "$KC"; k default-keychain -d user -s "$KC"; k default-keychain; k list-keychains

start() {
  HOME=$H WARDEN_HOME=$H CLAUDE_CONFIG_DIR=$H/.claude "$B/wardend" --data "$T/data" --port 8731 --agent-dir "$REPO/agent" >> "$T/daemon.log" 2>&1 &
  PID=$!
  for i in $(seq 1 100); do [ -f "$T/data/secrets/api.token" ] && curl -s -o /dev/null --max-time 2 http://127.0.0.1:8731/ && return; sleep 0.2; done
  echo "the service did not start"; tail -n 20 "$T/daemon.log"
}
call() { # seconds path curl-options…
  local s=$1 p=$2 at=$SECONDS; shift 2
  curl -sS --max-time "$s" -H "Authorization: Bearer $(cat "$T/data/secrets/api.token")" -H 'X-Warden: 1' -H 'Content-Type: application/json' "$@" "http://127.0.0.1:8731$p" | head -c 300
  echo "   -> $p: exit ${PIPESTATUS[0]}, $((SECONDS - at)) s"
}
dialog() { ps -axo pid,etime,command | grep -i "[S]ecurityAgent\|[U]serNotificationCenter\|[C]oreServicesUIAgent" | cut -c1-200; }

say "saving a key, and reading it by the program that saved it"
start
call 20 /api/settings/api-key -X POST -d '{"key":"sk-ant-test-00000000000000000000000000000000"}'
call 20 /api/status | grep -o '"api_key_configured":[a-z]*\|->.*'
dialog
say "the alert watcher reads it too (every 10 seconds)"
sleep 25
grep -i "key\|analyz" "$T/daemon.log" | tail -n 12 | sed 's/auth?t=.*//'
dialog
HOME=$H limit 20 /usr/bin/security dump-keychain -a "$KC" 2>&1 | grep -v "^ *0x0000000[0-68-F] \|<NULL>" | head -60
kill "$PID"; wait "$PID" 2>/dev/null

say "after an update: the same program with another signature"
codesign -f -s - -i "agentwarden.other" "$B/wardend" 2>&1; codesign -dv "$B/wardend" 2>&1 | grep -i "identifier\|cdhash\|signature"
start
call 20 /api/status | grep -o '"api_key_configured":[a-z]*\|->.*'
call 20 /api/sandboxes
dialog
log show --last 3m --style compact --predicate 'process == "securityd" OR process == "SecurityAgent" OR process == "authd"' 2>/dev/null | grep -i "warden\|prompt\|deny\|interaction\|partition" | tail -n 25 | cut -c1-260
kill -9 "$PID" 2>/dev/null; pkill -9 -f "$B/" 2>/dev/null

say "a downloaded file that a browser saved: tar in the Terminal"
mkdir -p "$T/dl/aw" && cd "$T/dl" && cp "$REPO/target/debug/warden-analyzer" "$REPO/target/debug/wardend" aw/ && printf '#!/bin/bash\necho "the script ran"\n' > aw/setup.sh && chmod +x aw/setup.sh
tar -czf aw.tar.gz aw && mv aw made
mark="0083;$(printf %x "$(date +%s)");Safari;$(uuidgen)"
xattr -w com.apple.quarantine "$mark" aw.tar.gz; xattr -l aw.tar.gz
tar -xzf aw.tar.gz; ls -l@ aw
run() { limit 20 "$@"; echo "   -> $*: exit $?"; }
run aw/warden-analyzer --version; run aw/setup.sh; run /bin/bash aw/setup.sh
mv aw by-tar
say "the same file opened in Finder (Archive Utility)"
open -a "Archive Utility" aw.tar.gz; echo "open: exit $?"
for i in $(seq 1 20); do [ -d aw ] && break; sleep 1; done; sleep 2; ls -la; ls -l@ aw 2>/dev/null
if [ -d aw ]; then
  spctl -a -vv -t execute aw/warden-analyzer 2>&1
  run aw/warden-analyzer --version; dialog; run aw/setup.sh; dialog; run /bin/bash aw/setup.sh
  say "copied by a script, as setup.sh does"
  mkdir installed; cp aw/warden-analyzer installed/; ls -l@ installed; run installed/warden-analyzer --version; dialog
  xattr -p com.apple.quarantine aw/warden-analyzer
fi
say "the programs with the mark set by hand"
mkdir marked; cp made/warden-analyzer made/setup.sh marked/; xattr -w com.apple.quarantine "$mark" marked/warden-analyzer; xattr -w com.apple.quarantine "$mark" marked/setup.sh
run marked/warden-analyzer --version; dialog; run marked/setup.sh; run /bin/bash marked/setup.sh
log show --last 4m --style compact --predicate 'process == "syspolicyd" OR process == "CoreServicesUIAgent"' 2>/dev/null | grep -i "warden\|setup.sh\|denied\|malware\|prompt" | tail -n 25 | cut -c1-260
pkill -9 -f "$T/" 2>/dev/null
rm -rf "$T"
exit 0
