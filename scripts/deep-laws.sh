#!/usr/bin/env bash
# Run the engine's law tests at a high example count. Report-only: always exits 0.
#
# Usage:
#   scripts/deep-laws.sh          # 2000 examples per law
#   EXAMPLES=500 scripts/deep-laws.sh
#
# Laws are the tests named test_<letter><digit>_*; each failing one is printed with its example.
set -euo pipefail

cd "$(dirname "$0")/.."

examples="${EXAMPLES:-2000}"
tests_dir=packages/pyvelo/tests/engine

uv sync --all-packages --locked --quiet

mapfile -t laws < <(
    uv run pytest "$tests_dir" -o addopts= -m 'not integration' --collect-only -q | grep -E '::test_[a-z][0-9]+_' || true
)
if [ ${#laws[@]} -eq 0 ]; then
    echo "no law tests found under $tests_dir" >&2
    exit 0
fi

echo "==> ${#laws[@]} laws at $examples examples each"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

(
    ulimit -v 16000000
    HYPOTHESIS_MAX_EXAMPLES="$examples" uv run pytest "${laws[@]}" \
        --tb=short -rf --durations-min=100000 >"$log" 2>&1
) || true

sed -n '/^=* FAILURES =*$/,/^=* short test summary info =*$/p' "$log" |
    grep -vE '^(=+|_+) (FAILURES|short test summary info) ?(=+|_+)?$|durations' || true

echo "==> summary"
grep -E '^FAILED ' "$log" | sed 's/ - .*//' || echo "no law failed"
tail -n 1 "$log"
exit 0
