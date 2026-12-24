#!/usr/bin/env bash
# AgentWarden setup for Linux and macOS, for this user only. No administrator rights: it never
# runs sudo, and prints the command when a system package is missing.
#
#   ./setup.sh                 install AgentWarden and start it
#   ./setup.sh --uninstall     remove it (settings and records are kept)
#
# Installing copies the programs to a folder of your own, starts AgentWarden and prints the
# dashboard's address. In the unpacked download the programs are ready, in bin/, and nothing is
# built or fetched. In the source code they are built with cargo first (cargo fetches the Rust
# packages named in Cargo.lock; nothing else is downloaded). Run it again to update or repair:
# when nothing changed, it changes nothing.
#
# Uninstalling first takes AgentWarden out of every AI tool, ends a lockdown and removes Guard
# mode's decoy files, all through the running AgentWarden, then removes start at login and the
# programs. The data folder (settings, activity record, sandboxes) is kept unless --remove-data.
#
#   --uninstall          remove AgentWarden
#   --remove-data        with --uninstall: also delete AgentWarden's files in the data folder
#   --force              with --uninstall: go on even if an AI tool could not be cleaned up
#   --autostart          start AgentWarden when you log in (systemd user service, desktop
#                        autostart entry or, on macOS, a LaunchAgent); again when Node.js or an
#                        AI tool has moved to another folder
#   --no-autostart       no longer start it when you log in
#   --open               start the installed AgentWarden if needed and open the dashboard
#   --stop               stop the installed AgentWarden
#   --no-browser         do not open the dashboard
#   --port N             7878, or the next free port if another program uses it
#   --install-dir DIR    where the programs go (settings and records then go to DIR-data)
#   --data-dir DIR       where settings and records go: a new or empty folder
#
# The usual places (an update keeps the places of the installation):
#   Linux   ${XDG_DATA_HOME:-~/.local/share}/agentwarden/{bin,data}
#   macOS   ~/Library/Application Support/AgentWarden/{bin,data}
#
# Works with the bash 3.2 that comes with macOS. Everything is in functions that the last line
# starts, so replacing or deleting this file while it runs does no harm.
#
# Rule for this file: a delete names fixed files, inside a folder that was entered and checked to
# be AgentWarden's just before (in_bin, in_data). No delete takes a path from a variable. The
# data folder's names are ordinary ones (logs, audit), so they are deleted only in a folder that
# setup itself made (own_data).
set -u

RUST_MIN=1.91   # the newest rust-version among the packages in Cargo.lock
MARKER_HEAD="AgentWarden setup"
TAB=$(printf '\t')
CR=$(printf '\r')

say()  { printf '%s\n' "$*"; }
step() { printf -- '- %s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die()  { printf '%s\n' "$*" >&2; exit 1; }

# A path as one word for the shell, in the commands that setup prints: also one with an apostrophe.
quoted() { printf "'%s'" "$(printf '%s\n' "$1" | LC_ALL=C sed "s/'/'\\\\''/g")"; }

# ---- places

absolute() { case $1 in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$PWD" "$1" ;; esac; }

# The folder's real path (macOS: /tmp and /var are links), also when its end is not there yet.
real_dir() {
  local p=$1 rest=''
  while [ ! -d "$p" ]; do
    rest="/$(basename -- "$p")$rest"
    p=$(dirname -- "$p")
  done
  p=$(cd -- "$p" && pwd -P) || return 1
  printf '%s%s' "${p%/}" "$rest"
}

# install.conf marks the program folder as AgentWarden's: setup never writes into, or deletes
# from, a folder without it.
marker_get() {   # marker_get KEY: the value, from $BIN/install.conf
  local line
  [ -f "$BIN/install.conf" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in "$1="*) printf '%s' "${line#*=}"; return 0 ;; esac
  done < "$BIN/install.conf"
  return 1
}

is_ours() {
  local first=''
  [ -n "$BIN" ] && [ -f "$BIN/install.conf" ] && IFS= read -r first < "$BIN/install.conf"
  [ "$first" = "$MARKER_HEAD" ]
}

in_bin() { is_ours && cd -- "$BIN" || return; }
in_data() { [ -n "$DATA" ] && [ -f "$DATA/secrets/wardend.lock" ] && cd -- "$DATA" || return; }

# setup.conf in the data folder says that setup made that folder, or found it empty: what is in
# it under AgentWarden's names is AgentWarden's.
own_data() {
  local first=''
  [ -n "$DATA" ] && [ -f "$DATA/setup.conf" ] && IFS= read -r first < "$DATA/setup.conf"
  [ "$first" = "$MARKER_HEAD" ]
}

# Whether AgentWarden may write to the data folder: a new one, an empty one, its own, or one that
# an AgentWarden started by hand has used.
usable_data() {
  [ -e "$DATA" ] || return 0
  [ -d "$DATA" ] || return 1
  [ -z "$(ls -A "$DATA")" ] || own_data || [ -f "$DATA/secrets/wardend.lock" ]
}

make_data() {
  usable_data || { warn "The data folder $DATA holds other files and no AgentWarden data."; return 1; }
  if [ ! -d "$DATA" ] || [ -z "$(ls -A "$DATA")" ]; then
    mkdir -p -- "$DATA" && chmod 700 "$DATA" &&
      printf '%s\nAgentWarden'\''s settings and records. Setup made this folder and may delete them.\n' "$MARKER_HEAD" > "$DATA/setup.conf"
  fi
}

write_marker() {   # write_marker STATE
  # A new file first, then swapped in: an interruption never leaves a half-written marker.
  printf '%s\nstate=%s\nversion=%s\ndata=%s\nport=%s\nautostart=%s\n' \
    "$MARKER_HEAD" "$1" "$VERSION" "$DATA" "$PORT" "$AUTOSTART" > "$BIN/install.conf.tmp" &&
    mv -f -- "$BIN/install.conf.tmp" "$BIN/install.conf"
}

find_places() {
  local root="$HOME/.local/share/agentwarden"
  case ${XDG_DATA_HOME:-} in /*) root="$XDG_DATA_HOME/agentwarden" ;; esac
  [ "$OS" != Darwin ] || root="$HOME/Library/Application Support/AgentWarden"
  if [ -z "$BIN" ]; then
    BIN=$HERE   # run from the installed copy: that copy is the installation
    is_ours || BIN="$root/bin"
  fi
  BIN=$(real_dir "$(absolute "$BIN")") || die "The folder $BIN cannot be opened."
  # The places of an existing installation win over the defaults (not over what is given now).
  if is_ours; then
    INSTALLED=yes
    OLD_STATE=$(marker_get state) || OLD_STATE=''
    OLD_DATA=$(marker_get data) || OLD_DATA=''
    OLD_PORT=$(marker_get port) || OLD_PORT=''
    [ -n "$DATA" ] || DATA=$OLD_DATA
    [ -n "$PORT" ] || PORT=$OLD_PORT
    AUTOSTART=$(marker_get autostart) || AUTOSTART=no
    VERSION=$(marker_get version) || VERSION=unknown
  fi
  if [ -z "$DATA" ]; then
    # Next to a program folder of your choice, a folder named "data" may well be yours.
    if [ "$BIN" = "$(real_dir "$root/bin")" ]; then DATA="$root/data"; else DATA="$BIN-data"; fi
  fi
  DATA=$(real_dir "$(absolute "$DATA")") || die "The folder $DATA cannot be opened."
  case "$BIN$DATA" in *"
"*) die "A folder name with a line break in it cannot be used." ;; esac
  case "$DATA/" in "$BIN/"*) die "The data folder cannot be inside the program folder." ;; esac
}

# ---- talking to AgentWarden

# api METHOD PATH [BODY]: calls AgentWarden's API over bash's own /dev/tcp, so no curl is needed
# and the token never shows up in a process list. Sets API_STATUS and API_BODY; true for 2xx.
api() {
  local body=${3-} token='' line='' ok=1
  API_STATUS=0 API_BODY=''
  [ -f "$DATA/secrets/api.token" ] && IFS= read -r token < "$DATA/secrets/api.token"
  [ -n "$token" ] || return 1
  { exec 3<> "/dev/tcp/127.0.0.1/$PORT"; } 2>/dev/null || return 1
  {
    printf '%s %s HTTP/1.0\r\nHost: 127.0.0.1:%s\r\nAuthorization: Bearer %s\r\n' "$1" "$2" "$PORT" "$token"
    printf 'X-Warden: 1\r\nContent-Type: application/json\r\nContent-Length: %s\r\n\r\n%s' "${#body}" "$body"
  } >&3 2>/dev/null
  if IFS= read -r -t 60 line <&3; then
    line=${line#* }
    API_STATUS=${line%% *}
    while IFS= read -r -t 60 line <&3 && [ "$line" != "$CR" ]; do :; done
    IFS= read -r -t 60 -d '' API_BODY <&3
  fi
  exec 3>&-
  case $API_STATUS in 2??) ok=0 ;; esac
  return $ok
}

api_error() {
  local why
  why=$(printf '%s' "$API_BODY" | json_pairs 2>/dev/null | awk -F '\t' '$2 == "error" && !n++ { print $3 }')
  if [ -z "$why" ]; then
    if [ "$API_STATUS" = 0 ]; then why="AgentWarden is not answering"; else why="it answered $API_STATUS"; fi
  fi
  printf '%s' "$why"
}

# JSON in, one line per plain value out: DEPTH <tab> KEY <tab> VALUE <tab> the key of the object
# it is in, and DEPTH <tab> } where an object ends. A line break inside a value becomes the character \001. Fails on text that is
# not JSON.
json_pairs() {
  LC_ALL=C awk '
    function plain(v,   out, i, c) {
      if (index(v, "\\") == 0) return v
      out = ""
      while ((i = index(v, "\\")) > 0) {
        out = out substr(v, 1, i - 1)
        c = substr(v, i + 1, 1)
        v = substr(v, i + 2)
        if (c == "n") out = out "\001"
        else if (c == "t" || c == "r" || c == "b" || c == "f") out = out " "
        else if (c == "u") { out = out "?"; v = substr(v, 5) }
        else out = out c
      }
      return out v
    }
    { s = s $0 "\n" }
    END {
      depth = 0; key = ""
      while (length(s) > 0) {
        c = substr(s, 1, 1)
        if (c == "\"") {
          if (!match(s, /^"([^"\\]|\\.)*"/)) exit 1
          v = substr(s, 2, RLENGTH - 2); s = substr(s, RLENGTH + 1)
          if (match(s, /^[ \t\r\n]*:/)) { key = plain(v); s = substr(s, RLENGTH + 1) }
          else print depth "\t" key "\t" plain(v) "\t" inside[depth]
        }
        else if (c == "{") { depth++; inside[depth] = key; s = substr(s, 2) }
        else if (c == "}") { print depth "\t}"; depth--; key = ""; s = substr(s, 2) }
        else if (match(s, /^[][ \t\r\n,]+/)) s = substr(s, RLENGTH + 1)
        else if (match(s, /^[-+.a-zA-Z0-9]+/)) { print depth "\t" key "\t" substr(s, 1, RLENGTH) "\t" inside[depth]; s = substr(s, RLENGTH + 1) }
        else exit 1
      }
      if (depth != 0) exit 1
    }'
}

# json_on DEPTH [KEY]: whether the JSON on standard input has "on": true at that depth, in the
# object under KEY.
json_on() { json_pairs | awk -F '\t' -v d="$1" -v k="${2-}" '$1 == d && $4 == k && $2 == "on" && $3 == "true" { found = 1 } END { exit !found }'; }

# Whether this installation's AgentWarden answers. Any program can listen on its port, also one of
# another user: it is neither taken for AgentWarden nor given the key. So the process that holds
# the data folder is looked at first. It has to be started for this port and to have the port by
# now: wardend writes its process id down first, and a new key only after it has the port.
running() {
  local pid
  pid=$(noted_pid) && [ ! "$DATA/secrets/wardend.pid" -nt "$DATA/secrets/api.token" ] || return 1
  for_port "$pid" && api GET /api/status
}

wait_running() {   # wait_running SECONDS, or until no program of ours is left that could answer
  local until=$((SECONDS + $1)) early=$((SECONDS + 3)) pid any
  while [ "$SECONDS" -lt "$until" ]; do
    running && return 0
    if [ "$SECONDS" -ge "$early" ] && ! kill -0 "$STARTED" 2>/dev/null; then
      any=no
      for pid in $(own_pids wardend); do for_port "$pid" && any=yes; done
      [ $any = yes ] || return 1
    fi
    sleep 0.5
  done
  return 1
}

port_used() { ( exec 3<> "/dev/tcp/127.0.0.1/$1" ) 2>/dev/null; }

# The port that a wardend was started for, from its command. (Without --port it takes 7878.)
port_in() { case "$1 " in *" --port "*) set -- "${1##* --port }"; printf '%s' "${1%% *}" ;; *) printf 7878 ;; esac; }
for_port() { [ "$(port_in "$(ps -ww -o args= -p "$1" 2>/dev/null)")" = "$PORT" ]; }

# The process id that the wardend with this data folder wrote down, while it runs.
noted_pid() {
  local pid='' uid name
  [ -f "$DATA/secrets/wardend.pid" ] && IFS= read -r pid < "$DATA/secrets/wardend.pid"
  case $pid in '' | *[!0-9]*) return 1 ;; esac
  # The number may belong to another program by now.
  read -r uid name <<< "$(ps -ww -o uid= -o comm= -p "$pid" 2>/dev/null)"
  [ "$uid" = "$(id -u)" ] && [ "${name##*/}" = wardend ] && printf '%s' "$pid"
}

# This installation's running programs named $1, by their full path and never by name alone.
# One started by hand can show another spelling of the path (./wardend, a linked folder): on
# Linux the system knows the program behind it, and wardend writes its process id down.
own_pids() {
  local pid args noted='' me
  me=$(id -u)
  [ "$1" != wardend ] || ! noted=$(noted_pid) || printf '%s\n' "$noted"
  # Two -o options: macOS reads everything after the first "=" as a heading.
  ps -ww -U "$me" -o pid= -o args= 2>/dev/null | while read -r pid args; do
    [ "$pid" != "$noted" ] || continue
    case "$args " in
      "$BIN/$1 "*) printf '%s\n' "$pid" ;;
      *) [ ! "/proc/$pid/exe" -ef "$BIN/$1" ] || printf '%s\n' "$pid" ;;
    esac
  done
}

# Whether systemd or launchd runs the process $1 as the one of the login.
of_login() {
  case $OS in
    Darwin) launchctl print "gui/$(id -u)/dev.agentwarden.daemon" 2>/dev/null | grep -q "^[[:space:]]*pid = $1\$" ;;
    *) [ "$(systemctl --user show --property MainPID agentwarden.service 2>/dev/null)" = "MainPID=$1" ] ;;
  esac
}

# Until the next login they start it no more.
end_login() {
  case $OS in
    Darwin) launchctl bootout "gui/$(id -u)/dev.agentwarden.daemon" ;;
    *) systemctl --user stop agentwarden.service ;;
  esac > /dev/null 2>&1
}

end_programs() {   # end_programs NAME SECONDS: asks them to stop, then ends what is left
  local pid login until=$((SECONDS + $2))
  for pid in $(own_pids "$1"); do kill -TERM "$pid" 2>/dev/null; done
  while [ -n "$(own_pids "$1")" ]; do
    if [ "$SECONDS" -ge "$until" ]; then
      for pid in $(own_pids "$1"); do
        warn "Ending $1 (process $pid), which did not stop by itself."
        login=no
        of_login "$pid" && login=yes
        kill -KILL "$pid" 2>/dev/null
        # To systemd and launchd this is a crash, after which they start it again.
        [ $login = no ] || end_login
      done
      if [ "$OS" = Darwin ] && [ "$1" = wardend ]; then
        warn "An agent that it ran in a sandbox may still be running, unwatched. Restarting the Mac ends it."
      fi
      sleep 1
      break
    fi
    sleep 0.3
  done
  [ -z "$(own_pids "$1")" ]
}

# The command of a wardend on our port that was started by hand under another spelling of its path,
# and whose process id is not written down (any more): it may be this installation's. Linux knows
# the program behind a process: there it is another copy's, or own_pids has found it.
by_hand() {
  local pid args
  ps -ww -U "$(id -u)" -o pid= -o args= 2>/dev/null | while read -r pid args; do
    case ${args%% *} in /*) continue ;; wardend | */wardend) ;; *) continue ;; esac
    case $(readlink "/proc/$pid/exe" 2>/dev/null) in */wardend | */"wardend (deleted)") continue ;; esac
    [ "$(port_in "$args")" != "$PORT" ] || printf '%s\n' "$args"
  done
}

# True only when no AgentWarden of this installation runs any more.
stop_daemon() {
  local other
  end_programs wardend 15 || return 1
  end_programs warden-analyzer 5 || return 1   # it ends by itself when wardend is gone
  other=$(by_hand)
  [ -n "$other" ] || return 0
  warn "An AgentWarden that was started by hand still answers on port $PORT, and setup cannot tell whether it is this one: $other"
  warn "Stop it where you started it."
  return 1
}

start_daemon() {
  local log="$DATA/wardend.log"
  make_data || return 1
  [ -f "$log" ] && mv -f -- "$log" "$DATA/wardend.previous.log"
  ( umask 077 && : > "$log" )   # nobody else needs to read it
  # The whole subshell writes to the log and becomes the daemon, so that nothing keeps setup's own
  # output open (./setup.sh | tee would otherwise never end).
  ( cd -- "$BIN" && exec nohup "$BIN/wardend" --data "$DATA" --agent-dir "$BIN/agent" --port "$PORT" ) >> "$log" 2>&1 < /dev/null &
  STARTED=$!
}

did_not_start() {
  warn "AgentWarden did not start. The end of its log ($DATA/wardend.log):"
  # Where RUST_BACKTRACE is set, as many Rust developers have it, a long list of functions follows
  # the reason. It stays in the log.
  sed '/^Stack backtrace:/,$d' "$DATA/wardend.log" 2>/dev/null | tail -n 15 | sed 's/^/  /' >&2
}

show_dashboard() {
  local token='' url opener code
  IFS= read -r token < "$DATA/secrets/api.token"
  url="http://127.0.0.1:$PORT/auth?t=$token"
  say "Dashboard: $url"
  say "(The link signs you in and changes at every start. Do not share it.)"
  [ "$BROWSER" = yes ] || return 0
  if [ "$OS" = Darwin ]; then
    opener=open
  else
    [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || return 0
    opener=xdg-open
  fi
  command -v "$opener" > /dev/null 2>&1 || return 0
  # Other users of this computer can read a program's arguments, so the browser is not given the
  # token but a code that signs in once and soon ends.
  code=''
  if api POST /api/dashboard/link '{}'; then
    code=$(printf '%s' "$API_BODY" | json_pairs | awk -F '\t' '$2 == "code" { print $3 }')
  fi
  if [ -z "$code" ]; then
    warn "The browser was not opened: $(api_error). Open the address above."
    return 0
  fi
  ( "$opener" "http://127.0.0.1:$PORT/auth?c=$code" > /dev/null 2>&1 < /dev/null & )
}

# Linux: what the daemon's own start-up probe says about sandboxes, with its one-time fix.
sandbox_note() {
  local found status detail
  [ "$OS" = Linux ] && running || return 0
  found=$(printf '%s' "$API_BODY" | json_pairs | awk -F '\t' '
    $2 == "name" { name = $3 } $2 == "status" { status = $3 } $2 == "detail" { detail = $3 }
    $2 == "}" { if (name == "Linux namespace sandbox") print status "\t" detail; name = status = detail = "" }')
  status=${found%%"$TAB"*}
  detail=${found#*"$TAB"}
  case $status in
    working) say "Sandboxes: this system can run them." ;;
    '') warn "AgentWarden did not say whether this system can run sandboxes; see the dashboard's capability list." ;;
    *)
      say ""
      say "Sandboxes do not work on this system yet, so AgentWarden starts no agent:"
      printf '%s\n' "$detail" | tr '\001' '\n' | sed 's/^/  /'
      if [ "$status" = needs_admin ]; then
        say "Setup does not run this for you. Afterwards stop and open AgentWarden once ($(quoted "$BIN/setup.sh") --stop, then --open)."
      fi ;;
  esac
}

# macOS: before it gives the saved AI key to a program that has changed, it asks the person in a
# window. AgentWarden says so once it has waited for two seconds.
key_note() {   # key_note yes|no: whether AgentWarden was started just now
  local said
  [ "$OS" = Darwin ] && [ -f "$DATA/secrets/anthropic.keychain" ] || return 0
  [ "$1" = no ] || sleep 3
  running || return 0
  said=$(printf '%s' "$API_BODY" | json_pairs | awk -F '\t' '$1 == 1 && $2 == "api_key_problem" { print $3 }')
  [ -z "$said" ] || { say ""; say "$said"; }
}

# ---- start at login

# The file that starts this installation at login, if there is one. wardend writes the entries and
# reads them: another copy's entry is not this installation's.
autostart_file() { [ ! -x "$BIN/wardend" ] || "$BIN/wardend" --autostart-entry; }

add_autostart() {
  "$BIN/wardend" --data "$DATA" --port "$PORT" --install-autostart || return 1
  AUTOSTART=yes
}

# Start at login, as it was asked for. An entry names the port, the data folder and the program
# folders (PATH) of this terminal, where Node.js may be: so one that is there is written again.
set_autostart() {   # needs moved: yes when the port or the data folder is another one now
  case $WANT_AUTOSTART in
    yes | again)
      if [ $moved = yes ] || [ -z "$(autostart_file)" ]; then
        step "Setting up start at login"
        add_autostart
      else
        add_autostart > /dev/null && { [ $WANT_AUTOSTART = again ] ||
          say "AgentWarden already starts when you log in. From the next log-in on it finds the programs that this terminal finds."; }
      fi || { warn "Start at login could not be set up (see above). AgentWarden itself is installed."; return 1; } ;;
    no)
      # macOS ends the AgentWarden that it started at login together with its login item. It is
      # stopped here first, so that it is really gone when it is started again.
      if [ "$OS" = Darwin ] && [ -n "$(autostart_file)" ] && [ -n "$(own_pids wardend)" ]; then
        step "Restarting AgentWarden without start at login"
        stop_daemon || die "The running AgentWarden could not be stopped."
      fi
      remove_autostart ;;
  esac
}

# The installed copy of setup has nothing to install, but start at login needs no download.
only_autostart() {
  local moved=no code=0 was_running=no
  [ -z "$(own_pids wardend)" ] || was_running=yes
  set_autostart || code=1
  if [ $was_running = yes ] && ! running; then
    start_daemon
    wait_running 60 || { did_not_start; exit 1; }
  fi
  if [ -n "$(autostart_file)" ]; then AUTOSTART=yes; else AUTOSTART=no; fi
  write_marker installed
  return $code
}

# Leaves another copy's entry alone, and says so.
remove_autostart() {
  if ! "$BIN/wardend" --uninstall-autostart || [ -n "$(autostart_file)" ]; then
    warn "Start at login could not be removed (see above). $(autostart_file)"
    return 1
  fi
  AUTOSTART=no
}

# ======================================================================== uninstall

# One line per AI tool: ID, STATUS, whether it has the skill, NAME, its files.
tool_lines() {
  json_pairs | awk -F '\t' '
    $1 == 1 && $2 == "id" { id = $3 } $1 == 1 && $2 == "status" { status = $3 }
    $1 == 1 && $2 == "skill" { skill = $3 } $1 == 1 && $2 == "name" { name = $3 }
    $1 == 1 && $2 == "files" { files = files " " $3 }
    $1 == 1 && $2 == "}" {
      if (id ~ /^[a-z0-9-]+$/) print id "\t" (status == "" ? "-" : status) "\t" (skill == "" ? "false" : skill) "\t" name "\t" files " "
      id = status = skill = name = files = ""
    }'
}

# Takes AgentWarden out of every AI tool. Sets PROBLEMS (text, empty when all went well).
clean_tools() {
  local tools id status skill name files any=no
  PROBLEMS=''
  if ! api GET /api/integrations; then
    PROBLEMS="  The list of AI tools could not be read: $(api_error).
"
    return
  fi
  tools=$(printf '%s' "$API_BODY" | tool_lines)
  while IFS=$TAB read -r id status skill name files; do
    [ -n "$id" ] || continue
    case $status in protected | needs_attention) ;; *) [ "$skill" = true ] || continue ;; esac
    any=yes
    if api POST "/api/integrations/$id/unprotect" '{"skill":true}'; then
      say "  $name: protection removed."
    else
      PROBLEMS="$PROBLEMS  $name: $(api_error) (settings:$files)
"
    fi
  done <<< "$tools"
  if [ $any = no ]; then
    say "  No AI tool was protected."
    return
  fi
  # Check again: only a tool that no longer has AgentWarden's hook is safe.
  if ! api GET /api/integrations; then
    PROBLEMS="$PROBLEMS  The AI tools could not be checked again: $(api_error).
"
    return
  fi
  tools=$(printf '%s' "$API_BODY" | tool_lines)
  while IFS=$TAB read -r id status skill name files; do
    case $status in protected | needs_attention) ;; *) continue ;; esac
    case $PROBLEMS in *"  $name: "*) ;; *) PROBLEMS="$PROBLEMS  $name: AgentWarden is still set up in it (settings:$files)
" ;; esac
  done <<< "$tools"
}

# Guard mode's decoy files are removed by AgentWarden itself. When it could not run, they are
# named from its own list, for the person to delete: setup deletes nothing in the home folder.
name_left_decoys() {
  local list="$DATA/decoy/guard.json" pairs path
  [ -f "$list" ] || return 0
  if ! pairs=$(json_pairs < "$list"); then
    warn "  The list of decoy key files ($list) could not be read. If you turned decoy keys on, look in your home folder for .aws-backup, .ssh-backup and .secrets-backup and delete them by hand."
    return 0
  fi
  json_on 1 < "$list" || return 0
  printf '%s\n' "$pairs" | awk -F '\t' '$2 == "path" { print $3 }' | while IFS= read -r path; do
    [ ! -f "$path" ] || warn "  A decoy key file is still there; delete it by hand: $path"
  done
}

# Only what AgentWarden itself writes there, by name, and only in a folder that setup made.
# setup.conf, which says so, goes last, so that an interrupted run can be repeated.
delete_data() {
  (
    own_data && cd -- "$DATA" || exit 1
    rm -rf -- audit logs sandboxes snapshots guard integrations chain memory netwatch publish review anomaly \
      taskplan decoy vault runlater auditcheck testlab runtime helpers jobs update
    rm -f -- guard.json guard.json.bad* notify.json notify.json.bad-* analyzer.json analyzer.json.bad-* analyzer.state \
      update.json update-state.json update.log mcp-hosts.json mcp-tools.json lockdown.json lockdown.json.bad-* \
      wardend.log wardend.previous.log wardend-login.log wardend.run.json
    rm -rf -- secrets && rm -f -- setup.conf
  )
}

uninstall() {
  local id name left sandboxes
  say "Removing AgentWarden"
  [ $INSTALLED = yes ] || die "AgentWarden is not installed in $BIN (it has no install.conf of AgentWarden's), so nothing was removed."
  cd / || exit 1   # not inside the folder that is about to be deleted

  # 1. Take the protection out of every AI tool, while AgentWarden still runs.
  step "Taking AgentWarden out of your AI tools"
  PROBLEMS=''
  if ! running && [ -x "$BIN/wardend" ]; then
    start_daemon
    wait_running 60 || did_not_start
  fi
  if running; then
    clean_tools
  elif [ "$OLD_STATE" = removing ] && [ ! -x "$BIN/wardend" ]; then
    # An uninstall that was interrupted after this step has removed the programs already. While
    # they are there, AgentWarden may have been opened since, and may protect a tool again.
    say "  Already done by the uninstall that was interrupted."
  else
    PROBLEMS="  AgentWarden could not be started to check your AI tools.
"
  fi
  if [ -n "$PROBLEMS" ]; then
    warn "AgentWarden could not be taken out of every AI tool:"
    printf '%s' "$PROBLEMS" >&2
    if [ "$FORCE" = no ]; then
      warn ""
      warn "AgentWarden was NOT removed. If it were, a protected AI tool would try to run a program"
      warn "that no longer exists before each action, and could stop working."
      warn "What to do: open AgentWarden, turn protection off for these tools on the Protection page,"
      warn "then run the uninstall again. To remove AgentWarden anyway, add --force, and then delete"
      warn "the AgentWarden entries (warden-guard) from the tools' settings by hand."
      exit 1
    fi
    warn "Going on because of --force. Remove the AgentWarden entries (warden-guard) from these tools'"
    warn "settings by hand, or they will try to run a program that no longer exists."
  fi
  write_marker removing   # the AI tools are done: a later run may finish without AgentWarden

  if running; then
    if api GET /api/lockdown && printf '%s' "$API_BODY" | json_on 1; then
      if api POST /api/lockdown/end '{"by":"setup"}'; then say "  Lockdown was on; it is ended."; else warn "  Lockdown could not be ended: $(api_error)"; fi
    fi
    # Decoy keys that Guard mode put in the home folder (only files that are unchanged).
    if api GET /api/decoy && printf '%s' "$API_BODY" | json_on 2 guard; then
      if api PUT /api/decoy/guard '{"on":false}'; then
        say "  The decoy key files in your home folder were removed."
        printf '%s' "$API_BODY" | json_pairs | awk -F '\t' '$2 == "left" && $4 == "guard" { print "  Left in place because it was changed: " $3 }'
      else
        warn "  The decoy key files could not be removed: $(api_error)."
      fi
    fi
    if [ $REMOVE_DATA = yes ]; then
      # Through AgentWarden, which also takes back what it gave the sandboxes and, on macOS,
      # removes the API key from the login Keychain.
      if api GET /api/sandboxes; then
        sandboxes=$(printf '%s' "$API_BODY" | json_pairs | awk -F '\t' '
          $1 == 1 && $2 == "id" { id = $3 } $1 == 1 && $2 == "name" { name = $3 }
          $1 == 1 && $2 == "}" { if (id ~ /^[a-z0-9-]+$/) print id "\t" name; id = name = "" }')
        while IFS=$TAB read -r id name; do
          [ -n "$id" ] || continue
          if api DELETE "/api/sandboxes/$id"; then say "  Removed the sandbox '$name'."; else warn "  The sandbox '$name' could not be removed: $(api_error)"; fi
        done <<< "$sandboxes"
      fi
      api DELETE /api/settings/api-key || warn "  The AI service's API key could not be removed: $(api_error)"
    fi
  fi

  # 2. Start at login first, so nothing starts AgentWarden again, then stop it.
  step "Stopping AgentWarden"
  if [ -x "$BIN/wardend" ]; then
    remove_autostart || [ "$FORCE" = yes ] || exit 1
  fi
  stop_daemon || die "AgentWarden could not be stopped. Run the uninstall again."
  name_left_decoys
  # The hook program obeys this file even without AgentWarden: a kept data folder must not hold it.
  ( in_data && rm -f -- lockdown.json )

  # 3. The programs: only what setup put there. install.conf goes last, so that an interrupted
  #    uninstall can be run again.
  step "Removing the programs"
  ( in_bin && rm -rf -- agent skills .new .old && rm -f -- wardend warden-* setup.sh ) ||
    die "Some programs could not be deleted from $BIN. Run the uninstall again."
  ( in_bin && rm -f -- install.conf )
  if ! rmdir -- "$BIN" 2>/dev/null; then
    left=$(ls -A "$BIN")
    warn "The folder $BIN is kept, because it holds files that setup did not put there: $left"
  fi

  if [ $REMOVE_DATA = yes ] && [ -d "$DATA" ]; then
    if ! own_data; then
      warn "The data folder $DATA was not made by setup, so nothing in it was deleted. AgentWarden's records are still in it."
    elif ! delete_data; then
      warn "The data folder $DATA was not deleted: a file in it could not be deleted. Delete the folder by hand."
    elif rmdir -- "$DATA" 2>/dev/null; then
      say "Deleted the data folder $DATA."
    else
      left=$(ls -A "$DATA")
      warn "AgentWarden's files in $DATA were deleted. The folder is kept, because it also holds: $left"
    fi
  elif [ -d "$DATA" ]; then
    say "Your AgentWarden data is kept in $DATA. Delete that folder if you do not need it."
  fi
  rmdir -- "$(dirname -- "$BIN")" 2>/dev/null   # only when nothing is left in it
  say "AgentWarden has been removed."
}

# ======================================================================== install

# What builds AgentWarden, checked before anything is changed. Prints the command that installs
# what is missing; it is never run for you.
check_tools() {
  local need='' rust='' have pm apt='' dnf='' pacman='' cargo_fix
  if command -v apt-get > /dev/null 2>&1; then
    pm=apt cargo_fix="sudo apt install rustup && rustup default stable"
  elif command -v dnf > /dev/null 2>&1; then
    pm=dnf cargo_fix="sudo dnf install rustup && rustup-init -y"
  elif command -v pacman > /dev/null 2>&1; then
    pm=pacman cargo_fix="sudo pacman -S --needed rustup && rustup default stable"
  elif command -v brew > /dev/null 2>&1; then
    pm=brew cargo_fix="brew install rust"
  else
    pm=none cargo_fix="see https://www.rust-lang.org/tools/install"
  fi

  # rustup's usual folder is not on PATH until the next login.
  if ! command -v cargo > /dev/null 2>&1 && [ -x "${CARGO_HOME:-$HOME/.cargo}/bin/cargo" ]; then
    PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
    export PATH
  fi
  if ! command -v cargo > /dev/null 2>&1; then
    rust="Rust (cargo) is not installed. Install Rust $RUST_MIN or newer: $cargo_fix"
  elif ! have=$(cargo --version 2>/dev/null) || [ -z "$have" ]; then
    rust="cargo is there but does not run. With rustup, choose a toolchain: rustup default stable"
  else
    have=${have#cargo }
    have=${have%%[ -]*}
    if ! awk -v a="$have" -v b="$RUST_MIN" 'BEGIN { split(a, x, "."); split(b, y, "."); exit !(x[1] + 0 > y[1] + 0 || (x[1] + 0 == y[1] + 0 && x[2] + 0 >= y[2] + 0)) }' < /dev/null; then
      rust="Rust $have is too old; AgentWarden needs $RUST_MIN or newer. With rustup: rustup update stable. Otherwise: $cargo_fix"
    fi
  fi

  if [ "$OS" = Darwin ]; then
    if ! xcode-select -p > /dev/null 2>&1; then
      need="Apple's command-line tools (the linker). Install them with: xcode-select --install"
    fi
  else
    if ! command -v cc > /dev/null 2>&1; then
      need="$need a C compiler and linker (cc),"
      apt="$apt build-essential" dnf="$dnf gcc" pacman="$pacman base-devel"
    fi
    if [ -z "${OPENSSL_DIR:-}${OPENSSL_LIB_DIR:-}" ]; then
      if ! command -v pkg-config > /dev/null 2>&1; then
        need="$need pkg-config, OpenSSL's development files,"
        apt="$apt pkg-config libssl-dev" dnf="$dnf pkgconf-pkg-config openssl-devel" pacman="$pacman pkgconf openssl"
      elif ! pkg-config --exists openssl 2>/dev/null; then
        need="$need OpenSSL's development files,"
        apt="$apt libssl-dev" dnf="$dnf openssl-devel" pacman="$pacman openssl"
      fi
    fi
    need=${need# }
    need=${need%,}
    if [ -n "$need" ]; then
      case $pm in
        apt) need="$need. Install with: sudo apt install$apt" ;;
        dnf) need="$need. Install with: sudo dnf install$dnf" ;;
        pacman) need="$need. Install with: sudo pacman -S --needed$pacman" ;;
        *) need="$need. Install these with your system's package manager" ;;
      esac
    fi
  fi

  [ -n "$rust$need" ] || return 0
  warn "AgentWarden cannot be built yet:"
  [ -z "$rust" ] || warn "  $rust"
  [ -z "$need" ] || warn "  Missing: $need"
  warn "Then run setup again. Nothing was changed."
  exit 1
}

# The programs of this version, one per line. (warden-release is the publisher's own tool.)
programs() {
  printf 'wardend\nwarden-analyzer\nwarden-bridge\nwarden-guard\nwarden-mcp\nwarden-verify\n'
  # Each Linux sandbox's first process. wardend looks for it next to itself.
  [ "$OS" != Linux ] || printf 'warden-sandbox-init\n'
}

# A download has the programs in bin/ beside this file. The source code has them to build.
is_download() { [ -d "$HERE/bin" ] && [ ! -f "$HERE/Cargo.toml" ]; }

# Whether the download is whole and its programs run on this computer, before anything is changed.
check_download() {
  local p said code missing='' why fix
  BUILT="$HERE/bin"
  for p in $(programs); do
    [ -f "$BUILT/$p" ] || missing="$missing bin/$p"
  done
  for p in agent skills; do
    [ -d "$HERE/$p" ] || missing="$missing $p"
  done
  [ -z "$missing" ] || die "This download is not complete:$missing missing. Unpack it again, or download it again. Nothing was changed."
  said=$("$BUILT/wardend" --version 2>&1)
  code=$?
  case $code:$said in
    0:"wardend "*) VERSION=${said#wardend }; return ;;
  esac
  # macOS ends a program that it refuses to start, and only its own window says so.
  if [ "$OS:$code" = Darwin:137 ]; then
    warn "macOS did not let the programs of this download start. Nothing was changed."
    warn "  They are not signed by a developer that Apple knows, and a browser marks what it saves as coming from"
    warn "  the internet. If a window asks, choose Done (not Move to Trash). Then fetch the file in the Terminal"
    warn "  with curl, as shown here: https://github.com/Csabika-dev/agentwarden/blob/main/docs/INSTALL.md#linux-and-macos"
    exit 1
  fi
  why="It said: $said (code $code)" fix="Build AgentWarden from its source code instead: https://github.com/Csabika-dev/agentwarden"
  case $said in
    *"Exec format error"* | *"cannot execute binary"* | *"Bad CPU type"*)
      why="They are made for another processor; this computer has $(uname -m)."
      fix="Get the download for it: linux-x64 for x86_64, linux-arm64 for aarch64, macos-arm64 for a Mac with an Apple chip, macos-x64 for one with an Intel chip." ;;
    *libssl* | *libcrypto*)
      why="OpenSSL 3 is missing (libssl.so.3)."
      if command -v apt-get > /dev/null 2>&1; then fix="Install it with: sudo apt install libssl3"
      elif command -v dnf > /dev/null 2>&1; then fix="Install it with: sudo dnf install openssl-libs"
      elif command -v pacman > /dev/null 2>&1; then fix="Install it with: sudo pacman -S openssl"
      else fix="Install OpenSSL 3 with your system's package manager."; fi ;;
    *GLIBC*) why="This Linux is older than they need (glibc 2.34; Ubuntu 22.04, Debian 12 and Fedora 36 have it)." ;;
    *"No such file"* | *"required file not found"* | *": not found"*) why="They need glibc, and this Linux has another C library." ;;
    *"ermission denied"*) why="No program may be started from this folder." fix="Unpack the download in your home folder, with tar, and run setup there." ;;
  esac
  warn "The programs of this download do not run here. Nothing was changed."
  warn "  $why"
  warn "  $fix"
  exit 1
}

build() {
  local target p missing=''
  target=$(absolute "${CARGO_TARGET_DIR:-$HERE/target}")
  step "Building AgentWarden (the first time takes several minutes)"
  ( cd -- "$HERE" && unset CARGO_BUILD_TARGET && CARGO_TARGET_DIR=$target cargo build --release --locked \
    -p wardend -p warden-analyzer -p warden-platform ) || die "The build failed (see above). Nothing was changed."
  BUILT="$target/release"
  for p in $(programs); do
    [ -f "$BUILT/$p" ] || missing="$missing $p"
  done
  [ -z "$missing" ] || die "The build did not produce:$missing (looked in $BUILT). Nothing was changed."
}

# Programs of an older version that this one no longer has.
stale_programs() {
  local f name now
  now=" $(programs | tr '\n' ' ')"
  for f in "$BIN"/warden-*; do
    [ -f "$f" ] || continue
    name=$(basename -- "$f")
    case $name in *.json) continue ;; esac   # written by the daemon
    case $now in *" $name "*) ;; *) printf '%s\n' "$name" ;; esac
  done
}

# Whether the installed files are exactly the ones that would be installed now.
up_to_date() {
  local p d
  for p in $(programs); do
    [ -x "$BIN/$p" ] && cmp -s -- "$BUILT/$p" "$BIN/$p" || return 1
  done
  cmp -s -- "$HERE/setup.sh" "$BIN/setup.sh" || return 1
  for d in agent skills; do
    diff -r -- "$HERE/$d" "$BIN/$d" > /dev/null 2>&1 || return 1
  done
  [ -z "$(stale_programs)" ]
}

clear_staging() { ( in_bin && rm -rf -- .new .old ); }

# Copied to .new first, then renamed over the old one, so no program is ever half-written.
copy_files() {
  local p d
  clear_staging && mkdir -- "$BIN/.new" "$BIN/.old" || return 1
  for p in $(programs); do
    cp -- "$BUILT/$p" "$BIN/.new/$p" && chmod 755 "$BIN/.new/$p" || return 1
  done
  cp -- "$HERE/setup.sh" "$BIN/.new/setup.sh" && chmod 755 "$BIN/.new/setup.sh" || return 1
  for d in agent skills; do
    cp -R -- "$HERE/$d" "$BIN/.new/$d" || return 1
  done
}

swap_files() {
  local p d
  for p in $(stale_programs); do mv -f -- "$BIN/$p" "$BIN/.old/$p" || return 1; done
  for p in $(programs) setup.sh; do
    mv -f -- "$BIN/.new/$p" "$BIN/$p" || return 1
  done
  for d in agent skills; do
    if [ -e "$BIN/$d" ]; then mv -- "$BIN/$d" "$BIN/.old/$d" || return 1; fi
    mv -- "$BIN/.new/$d" "$BIN/$d" || return 1
  done
}

at_exit() {
  local code=$?
  trap - EXIT
  clear_staging
  if [ $RESTART = yes ] && [ -x "$BIN/wardend" ]; then
    warn "Setup did not finish; starting AgentWarden again."
    start_daemon
  fi
  exit $code
}

install() {
  local changed=yes moved=no was_running=no first=no code=0
  say "Installing AgentWarden"
  if [ "$HERE" = "$BIN" ]; then
    if [ -n "$WANT_AUTOSTART" ] && [ "$OLD_STATE" = installed ] && [ "$PORT" = "$OLD_PORT" ] && [ "$DATA" = "$OLD_DATA" ]; then
      only_autostart
      return
    fi
    die "This is the installed copy of setup. To update or repair AgentWarden, run the setup.sh of the newer download or of the source code."
  fi
  if ! is_download && { [ ! -f "$HERE/Cargo.toml" ] || [ ! -d "$HERE/crates" ]; }; then
    die "Run setup.sh in the unpacked download or in AgentWarden's source code: next to it is neither the folder bin nor Cargo.toml."
  fi
  if [ $INSTALLED = no ] && [ -d "$BIN" ] && [ -n "$(ls -A "$BIN")" ]; then
    die "$BIN already exists and was not made by AgentWarden's setup. Choose another folder with --install-dir."
  fi
  usable_data || die "The data folder $DATA already holds other files. Choose a new or empty folder with --data-dir."
  [ "$OLD_STATE" != installing ] || say "(The last setup did not finish; it is completed now.)"
  [ "$OLD_STATE" = installed ] || first=yes
  if is_download; then
    check_download
  else
    check_tools
    build
    VERSION=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$HERE/Cargo.toml" | head -n 1)
    [ -n "$VERSION" ] || VERSION=unknown
  fi

  # Port: keep the one of an earlier installation, else 7878 or the next free one.
  if [ -z "$PORT" ]; then
    PORT=7878
    while port_used "$PORT" && [ "$PORT" -lt 7900 ]; do PORT=$((PORT + 1)); done
    [ "$PORT" = 7878 ] || say "Port 7878 is used by another program; AgentWarden uses port $PORT."
  fi
  if [ $INSTALLED = yes ]; then
    if [ "$PORT" != "$OLD_PORT" ] || [ "$DATA" != "$OLD_DATA" ]; then moved=yes; fi
    if [ $moved = no ] && [ "$OLD_STATE" = installed ] && up_to_date; then changed=no; fi
    [ -z "$(own_pids wardend)" ] || was_running=yes
  fi
  # Started by hand on another port, or stuck: only a restart brings it to where setup says it is.
  if [ $changed = no ] && [ $was_running = yes ] && ! wait_running 20; then
    step "Stopping the AgentWarden that runs but does not answer on port $PORT"
    stop_daemon || die "The running AgentWarden could not be stopped."
    was_running=no
  fi
  if { [ "$PORT" != "$OLD_PORT" ] || [ $was_running = no ]; } && port_used "$PORT"; then
    die "Port $PORT is used by another program. Stop that program, or run setup again with --port and a free port."
  fi

  if [ $changed = yes ]; then
    mkdir -p -- "$BIN" || die "$BIN could not be made."
    # Written first: it marks the folder as AgentWarden's, also when this run is interrupted.
    write_marker installing || die "$BIN cannot be written to."
    trap at_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    step "Copying the programs to $BIN"
    copy_files || die "The programs could not be copied to $BIN."
    # From here on, if anything fails, AgentWarden is started again (old or new).
    if [ $was_running = yes ]; then
      step "Stopping the AgentWarden that is running now"
      RESTART=yes
      stop_daemon || die "The running AgentWarden could not be stopped."
    fi
    swap_files || die "The programs could not be put in place in $BIN. Run setup again."
    write_marker installed || die "$BIN cannot be written to."
    if [ -z "$WANT_AUTOSTART" ] && [ -n "$(autostart_file)" ]; then WANT_AUTOSTART=again; fi
  fi

  if [ $changed = yes ] || [ $was_running = no ]; then
    step "Starting AgentWarden"
    RESTART=no
    start_daemon
  fi
  if ! wait_running 60; then
    did_not_start
    exit 1
  fi

  set_autostart || code=1
  if ! running; then
    start_daemon
    wait_running 60 || { did_not_start; exit 1; }
  fi
  # Another copy may have taken start at login over since the last run.
  if [ -n "$(autostart_file)" ]; then AUTOSTART=yes; else AUTOSTART=no; fi
  [ "$(marker_get autostart)" = "$AUTOSTART" ] || write_marker installed

  say ""
  if [ $changed = no ]; then
    say "AgentWarden $VERSION is up to date and running (port $PORT). No program was changed."
  else
    say "AgentWarden $VERSION is installed and running (port $PORT)."
  fi
  show_dashboard
  sandbox_note
  key_note $changed
  if [ ! -d "$BIN/agent/node_modules" ]; then
    say "The built-in agent (optional) needs Node.js 20 or newer and one npm package."
    say "  For it, run: (cd $(quoted "$HERE/agent") && npm ci) and then setup again."
  fi
  say "Programs: $BIN"
  say "Data:     $DATA"
  if ! own_data; then
    say "The data folder was not made by setup, so --uninstall --remove-data will not delete anything in it."
    case $(ls -ld -- "$DATA") in
      d???------*) ;;
      *) warn "Other users of this computer may be able to read it. To close it: chmod 700 $(quoted "$DATA")" ;;
    esac
  fi
  say "Open it again:  $(quoted "$BIN/setup.sh") --open"
  [ "$AUTOSTART" = yes ] || [ $first = yes ] || say "Start at login: $(quoted "$BIN/setup.sh") --autostart"
  say "Remove it:      $(quoted "$BIN/setup.sh") --uninstall"
  if [ "$AUTOSTART" = no ] && [ $first = yes ]; then
    warn ""
    warn "AgentWarden does not start again after a restart. Until you start it, nothing your AI tools do is checked."
    warn "To start it when you log in: $(quoted "$BIN/setup.sh") --autostart"
  fi
  return $code
}

# ========================================================================

usage() { sed -n '2,/^# starts, so/p' "$HERE/setup.sh" | sed 's/^# \{0,1\}//'; }

main() {
  local action=install
  HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
  BIN='' DATA='' PORT='' VERSION=unknown AUTOSTART=no WANT_AUTOSTART='' BROWSER=yes FORCE=no REMOVE_DATA=no
  INSTALLED=no OLD_STATE='' OLD_DATA='' OLD_PORT='' BUILT='' RESTART=no STARTED=''
  while [ $# -gt 0 ]; do
    case $1 in
      --port | --install-dir | --data-dir)
        if [ $# -lt 2 ] || [ -z "$2" ]; then die "$1 needs a value."; fi
        case $1 in --port) PORT=$2 ;; --install-dir) BIN=$2 ;; --data-dir) DATA=$2 ;; esac
        shift ;;
      --uninstall) action=uninstall ;;
      --open) action=open ;;
      --stop) action=stop ;;
      --remove-data) REMOVE_DATA=yes ;;
      --force) FORCE=yes ;;
      --autostart) WANT_AUTOSTART=yes ;;
      --no-autostart) WANT_AUTOSTART=no ;;
      --no-browser) BROWSER=no ;;
      -h | --help) usage; exit 0 ;;
      *) die "Unknown option: $1. See ./setup.sh --help" ;;
    esac
    shift
  done
  case $PORT in *[!0-9]* | 0* | ??????*) die "--port needs a number from 1 to 65535." ;; esac
  if [ -n "$PORT" ] && [ "$PORT" -gt 65535 ]; then die "--port needs a number from 1 to 65535."; fi
  if [ $REMOVE_DATA = yes ] && [ $action != uninstall ]; then die "--remove-data only goes with --uninstall."; fi

  OS=$(uname -s)
  case $OS in
    Linux | Darwin) ;;
    *) die "setup.sh is for Linux and macOS (this is $OS). On Windows, use Setup.cmd." ;;
  esac
  [ -z "${SUDO_USER:-}" ] || die "Run setup.sh as yourself, without sudo: AgentWarden is installed for one user and needs no administrator rights."
  case ${HOME:-} in /*) ;; *) die "HOME is not set." ;; esac

  find_places
  case $action in
    install) install ;;
    uninstall) uninstall ;;
    *)
      [ $INSTALLED = yes ] || die "AgentWarden is not installed in $BIN."
      if [ $action = stop ]; then
        if [ -z "$(own_pids wardend)" ] && [ -z "$(by_hand)" ]; then say "AgentWarden is not running."; exit 0; fi
        stop_daemon || die "AgentWarden could not be stopped."
        say "AgentWarden has stopped. It checks nothing until you start it again: $(quoted "$BIN/setup.sh") --open"
      else
        if ! running; then
          start_daemon
          wait_running 60 || { did_not_start; exit 1; }
        fi
        # An uninstall was interrupted, and now it is used again.
        [ "$OLD_STATE" != removing ] || write_marker installed
        show_dashboard
      fi ;;
  esac
}

main "$@"; exit $?
