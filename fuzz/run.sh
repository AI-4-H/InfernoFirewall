#!/usr/bin/env bash
# Run every fuzz target for a while: ./fuzz/run.sh [seconds per target] [targets...]
# From the repository root, with a nightly toolchain and cargo-fuzz installed.
# Each target starts from its seeds in fuzz/corpus/<target>; a crash is saved
# under fuzz/artifacts/<target>/ and makes the script exit non-zero after the
# remaining targets have run.
set -u
cd "$(dirname "$0")/.."
secs="${1:-60}"
shift || true
targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  # shellcheck disable=SC2207
  targets=($(cargo +nightly fuzz list))
fi
failed=()
for t in "${targets[@]}"; do
  echo "::group::fuzz $t (${secs}s)"
  args=(-max_total_time="$secs" -timeout=10 -print_final_stats=1)
  if [ -f "fuzz/$t.dict" ]; then
    args+=(-dict="fuzz/$t.dict")
  fi
  if ! cargo +nightly fuzz run "$t" -- "${args[@]}"; then
    failed+=("$t")
  fi
  echo "::endgroup::"
done
if [ ${#failed[@]} -gt 0 ]; then
  echo "fuzz targets that failed: ${failed[*]}" >&2
  exit 1
fi
