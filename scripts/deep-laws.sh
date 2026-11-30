#!/usr/bin/env bash
# Run the engine's law tests at a high example count; report only, always exits 0 (EXAMPLES=500 to lower it).
set -uo pipefail

cd "$(dirname "$0")/.." || exit 0

examples="${EXAMPLES:-2000}"
tests_dir=packages/pyvelo/tests/engine

uv sync --all-packages --locked --quiet || echo "uv sync failed; running with the environment as it is"

mapfile -t laws < <(
    uv run pytest "$tests_dir" -o addopts= -m 'not integration' --collect-only -q | grep -E '::test_[a-z][0-9]+_' || true
)
if [ ${#laws[@]} -eq 0 ]; then
    echo "no law tests found under $tests_dir (collection may have failed)"
    exit 0
fi

echo "==> ${#laws[@]} laws at $examples examples each"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

(
    ulimit -v 16000000
    HYPOTHESIS_MAX_EXAMPLES="$examples" uv run pytest "${laws[@]}" --tb=short -rfE >"$log" 2>&1
) || true

sed -n '/^=* \(FAILURES\|ERRORS\) =*$/,/^=* short test summary info =*$/p' "$log" |
    grep -vE '^=+ short test summary info =+$' || true

echo "==> summary"
grep -E '^(FAILED|ERROR) ' "$log" | sed 's/ - .*//' || echo "no law failed or errored"
grep -iE 'errors? (during|in) collection|Interrupted' "$log" || true
tail -n 1 "$log"
exit 0
