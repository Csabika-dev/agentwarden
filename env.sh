# Source before building from Git Bash: puts Rust + MinGW-w64 on PATH and uses a short
# target dir (the GNU toolchain's tools fail on long paths).
MINGW_BIN=$(ls -d "$LOCALAPPDATA"/Microsoft/WinGet/Packages/BrechtSanders.WinLibs*/mingw64/bin 2>/dev/null | head -1)
export PATH="$HOME/.cargo/bin:${MINGW_BIN:+$(cygpath -u "$MINGW_BIN"):}$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$(cygpath -m "${TEMP:-/tmp}")/agentwarden-target}"
