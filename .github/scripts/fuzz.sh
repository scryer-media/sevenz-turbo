#!/usr/bin/env bash
# Builds, replays and runs the fuzz targets under fuzz/, the way CI does.
#
#   fuzz.sh targets                      the target names, as a JSON list
#   fuzz.sh build                        build every target
#   fuzz.sh replay                       run every target once over its fixed inputs
#   fuzz.sh run <target> <seconds>       fuzz one target into fuzz/corpus/<target>
#   fuzz.sh prune <target>               minimise fuzz/corpus/<target>
#
# The fixed inputs of a target are fuzz/regressions/<target>/, where every
# input that once failed is kept, and, for the targets that read header bytes,
# the header of every archive under tests/resources.
#
# fuzz/ is its own workspace and its lockfile is not tracked. Each build starts
# from a copy of the root Cargo.lock, so the crate is fuzzed with the
# dependency versions it is tested with; only the fuzzer's own dependencies
# are resolved afresh.
#
# FUZZ_WITHHOLD=1 keeps a failing run's output, and with it the input and the
# trace, out of the log: a failure on a crafted archive is a security report
# (SECURITY.md), and a CI log is public. With FUZZ_RETAIN_DIR and
# FUZZ_AGE_RECIPIENT (an age public key) also set, the output and the failing
# inputs are written to that directory as fuzz-failure-<target>.tar.age,
# encrypted to that key, so only the holder of its private half reads them:
#
#   age -d -i <key file> fuzz-failure-<target>.tar.age | tar -x
set -euo pipefail

root="$(cd "$(dirname -- "$0")/../.." && pwd)"
cd "$root"
toolchain="${FUZZ_TOOLCHAIN:-nightly-2026-09-01}"
# The targets whose input is the bytes of a 7z header.
header_targets=" header unordered "

fuzz() {
  cargo "+$toolchain" fuzz "$@"
}

targets() {
  python3 - <<'PY'
import json
import tomllib

with open("fuzz/Cargo.toml", "rb") as manifest:
    print(json.dumps([binary["name"] for binary in tomllib.load(manifest)["bin"]]))
PY
}

target_names() {
  targets | python3 -c 'import json, sys; print("\n".join(json.load(sys.stdin)))'
}

require_target() {
  if ! target_names | grep -qxF -- "$1"; then
    echo "no fuzz target named '$1'" >&2
    exit 2
  fi
}

lock() {
  cp Cargo.lock fuzz/Cargo.lock
}

# Writes the header of every archive under tests/resources into "$1".
header_seeds() {
  python3 - "$1" <<'PY'
import hashlib
import pathlib
import struct
import sys

out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
written = 0
for path in sorted(pathlib.Path("tests/resources").rglob("*")):
    if not path.is_file():
        continue
    data = path.read_bytes()
    if len(data) < 32 or data[:6] != b"7z\xbc\xaf\x27\x1c":
        continue
    offset, size = struct.unpack_from("<QQ", data, 12)
    header = data[32 + offset : 32 + offset + size]
    if size == 0 or len(header) != size:
        continue
    (out / hashlib.sha256(header).hexdigest()).write_bytes(header)
    written += 1
if written == 0:
    sys.exit("no archive under tests/resources gave a header")
PY
}

# Encrypts the output in "$2" and the failing inputs of target "$1" into
# FUZZ_RETAIN_DIR, and says whether it did.
retain_failure() {
  if [ -z "${FUZZ_RETAIN_DIR:-}" ] || [ -z "${FUZZ_AGE_RECIPIENT:-}" ] || ! command -v age >/dev/null; then
    echo "The failing input was not kept." >&2
    return
  fi
  mkdir -p "$FUZZ_RETAIN_DIR" "fuzz/artifacts/$1"
  tar -c -C "$(dirname -- "$2")" "$(basename -- "$2")" -C "$root/fuzz/artifacts" "$1" \
    | age -r "$FUZZ_AGE_RECIPIENT" -o "$FUZZ_RETAIN_DIR/fuzz-failure-$1.tar.age"
  echo "The output and the failing input are kept, encrypted, as fuzz-failure-$1.tar.age." >&2
}

# Fills "$2" with the fixed inputs of target "$1".
fixed_inputs() {
  mkdir -p "$2"
  if [ -d "fuzz/regressions/$1" ]; then
    find "fuzz/regressions/$1" -type f -exec cp {} "$2/" \;
  fi
  case "$header_targets" in
    *" $1 "*) header_seeds "$2" ;;
  esac
}

cmd="${1:-}"
case "$cmd" in
  targets)
    targets
    ;;
  build)
    lock
    fuzz build
    ;;
  replay)
    lock
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    target_names | while read -r target; do
      fixed_inputs "$target" "$work/$target"
      count="$(find "$work/$target" -type f | wc -l | tr -d ' ')"
      printf 'replay %s: %s inputs\n' "$target" "$count"
      fuzz run "$target" "$work/$target" -- -runs=0 </dev/null
    done
    ;;
  run)
    target="${2:?usage: fuzz.sh run <target> <seconds>}"
    seconds="${3:?usage: fuzz.sh run <target> <seconds>}"
    require_target "$target"
    case "$seconds" in
      '' | *[!0-9]*)
        echo "seconds must be a whole number, not '$seconds'" >&2
        exit 2
        ;;
    esac
    lock
    fuzz build "$target"
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    fixed_inputs "$target" "$work/fixed"
    mkdir -p "fuzz/corpus/$target"
    set -- "$target" "fuzz/corpus/$target" "$work/fixed" -- \
      "-max_total_time=$seconds" -timeout=120 -print_final_stats=1
    if [ "${FUZZ_WITHHOLD:-0}" != 1 ]; then
      fuzz run "$@"
    elif fuzz run "$@" >"$work/log" 2>&1; then
      grep '^stat::' "$work/log" || true
    else
      echo "fuzz target '$target' failed; its output is withheld from this log." >&2
      retain_failure "$target" "$work/log"
      exit 1
    fi
    ;;
  prune)
    target="${2:?usage: fuzz.sh prune <target>}"
    require_target "$target"
    lock
    mkdir -p "fuzz/corpus/$target"
    fuzz cmin "$target" "fuzz/corpus/$target"
    ;;
  *)
    echo "usage: fuzz.sh targets | build | replay | run <target> <seconds> | prune <target>" >&2
    exit 2
    ;;
esac
