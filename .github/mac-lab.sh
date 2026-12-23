#!/bin/bash
# Temporary (see workflows/mac-lab.yml), second round. Everything happens in a new folder, with a
# home folder and a Keychain of its own; two launchd jobs with names of their own are removed again.
set -u
say() { printf '\n======== %s\n' "$*"; }
limit() { perl -e 'alarm shift; exec @ARGV or exit 127' "$@"; }   # macOS has no `timeout`
T=$(mktemp -d); T=$(cd "$T" && pwd -P)
H=$T/home; KC=$H/Library/Keychains/login.keychain-db
mkdir -p "$H/Library/Keychains" "$H/Library/Preferences"
dialog() { ps -axo pid,etime,command | grep -i "[S]ecurityAgent\|[C]oreServicesUIAgent" | cut -c1-160; }

say "this Mac"
sw_vers; uname -m; csrutil status; spctl --status; spctl developer-mode 2>&1 | head -5
echo "who may start programs that Apple has not checked (Developer Tools):"
for db in "/Library/Application Support/com.apple.TCC/TCC.db" "$HOME/Library/Application Support/com.apple.TCC/TCC.db"; do
  sudo sqlite3 "$db" "select service, client, auth_value from access where service like '%DeveloperTool%'" 2>&1 | head -20
done

say "the Keychain: which calls answer without a window"
cat > "$T/kc.swift" <<'EOF'
import Foundation
import Security
// kc WHAT [VALUE]: add, read, update, delete on one item; "quiet" as last word: no window allowed.
let a = CommandLine.arguments
if a.last == "quiet" { SecKeychainSetUserInteractionAllowed(false) }
let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "AgentWarden", kSecAttrAccount as String: "lab"]
var code: OSStatus = 0, text = ""
switch a[1] {
case "add": code = SecItemAdd(q.merging([kSecValueData as String: a[2].data(using: .utf8)!]) { $1 } as CFDictionary, nil)
case "update": code = SecItemUpdate(q as CFDictionary, [kSecValueData as String: a[2].data(using: .utf8)!] as CFDictionary)
case "delete": code = SecItemDelete(q as CFDictionary)
case "there": code = SecItemCopyMatching(q as CFDictionary, nil)
default:
  var r: CFTypeRef?
  code = SecItemCopyMatching(q.merging([kSecReturnData as String: true]) { $1 } as CFDictionary, &r)
  if let d = r as? Data { text = String(data: d, encoding: .utf8) ?? "?" }
}
print("\(a.dropFirst().joined(separator: " ")): \(code) \(SecCopyErrorMessageString(code, nil) as String? ?? "") \(text)")
EOF
swiftc -suppress-warnings -o "$T/old" "$T/kc.swift" && cp "$T/old" "$T/new" && codesign -f -s - -i agentwarden.new "$T/new" 2>&1
export HOME_OF_LAB=$H
HOME=$H limit 20 /usr/bin/security create-keychain -p test "$KC"
HOME=$H limit 20 /usr/bin/security list-keychains -d user -s "$KC"
HOME=$H limit 20 /usr/bin/security default-keychain -d user -s "$KC"
kc() { local at; at=$(perl -MTime::HiRes=time -e 'print time'); printf '%s ' "$1"; HOME=$H limit 12 "$T/$1" "${@:2}"; printf '      exit %s, %s s\n' $? "$(perl -MTime::HiRes=time -e "printf '%.1f', time - $at")"; }
kc old add one; kc old read quiet
kc new there quiet; kc new read quiet
kc new update two quiet; kc old read quiet; kc new read quiet
kc new delete quiet; kc new add three quiet; kc new read quiet; kc old read quiet
echo "- and with a window allowed:"; kc old read; dialog
kc old update four; dialog; kc new read quiet

say "fetched with curl: is there a mark?"
mkdir -p "$T/www" "$T/got"; cp target/debug/warden-analyzer "$T/www/"; ( cd "$T/www" && exec python3 -m http.server 8732 --bind 127.0.0.1 ) > /dev/null 2>&1 & WEB=$!
sleep 2; ( cd "$T/got" && curl -sSLO http://127.0.0.1:8732/warden-analyzer && xattr -l warden-analyzer; chmod +x warden-analyzer; ls -l@ warden-analyzer; ./warden-analyzer --version; echo "exit $?" ); kill $WEB

say "a marked program, started by launchd as at login, and by Terminal"
mark="0083;$(printf %x "$(date +%s)");Safari;$(uuidgen)"
mkdir "$T/marked" "$T/plain"; cp target/debug/warden-analyzer "$T/marked/"; cp target/debug/warden-analyzer "$T/plain/"
xattr -w com.apple.quarantine "$mark" "$T/marked/warden-analyzer"
for kind in plain marked; do
  label="agentwarden.lab.$kind"; plist="$T/$label.plist"
  cat > "$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$T/$kind/warden-analyzer</string><string>--version</string></array>
<key>StandardOutPath</key><string>$T/$kind.out</string><key>StandardErrorPath</key><string>$T/$kind.out</string>
<key>RunAtLoad</key><true/></dict></plist>
EOF
  launchctl bootstrap "gui/$(id -u)" "$plist"; echo "$kind: bootstrap $?"; sleep 8
  launchctl print "gui/$(id -u)/$label" 2>&1 | grep -E "last exit|state =|runs =|reason" ; echo "  it said: $(cat "$T/$kind.out" 2>/dev/null)"
  dialog; launchctl bootout "gui/$(id -u)/$label" 2>/dev/null
done
printf '#!/bin/bash\n"%s/marked/warden-analyzer" --version > "%s/terminal.out" 2>&1; echo "exit $?" >> "%s/terminal.out"\n' "$T" "$T" "$T" > "$T/x.command"; chmod +x "$T/x.command"
open -a Terminal "$T/x.command"; echo "open: $?"; for i in $(seq 1 20); do [ -s "$T/terminal.out" ] && break; sleep 1; done; sleep 2; echo "Terminal: $(cat "$T/terminal.out" 2>/dev/null)"; dialog
echo "- opened as Finder does it:"; open "$T/marked/warden-analyzer"; echo "open: $?"; sleep 6; dialog
screencapture -x "$T/screen.png" 2>/dev/null && mkdir -p "$RUNNER_TEMP/lab" && cp "$T/screen.png" "$RUNNER_TEMP/lab/"
log show --last 3m --style compact --predicate 'process == "syspolicyd" OR process == "CoreServicesUIAgent" OR process == "XProtectService"' 2>/dev/null | grep -i "warden\|denied\|prompt\|gatekeeper\|unnotarized\|developer" | tail -n 40 | cut -c1-300
pkill -9 -f "$T/" 2>/dev/null
rm -rf "$T"
exit 0
