#!/usr/bin/env bash
# Run the engine's and the save's law tests at a high example count; report only, always exits 0 (EXAMPLES=500 to lower it).
set -uo pipefail

cd "$(dirname "$0")/.." || exit 0

export PYVELO_UI_SHARE="${PYVELO_UI_SHARE:-0.9}"
examples="${EXAMPLES:-2000}"
tests=(packages/pyvelo/tests/engine packages/pyvelo/tests/test_laws_save.py)

uv sync --all-packages --locked --quiet || echo "uv sync failed; running with the environment as it is"

collected="$(mktemp)"
uv run pytest "${tests[@]}" -o addopts= -m 'not integration' --collect-only -q >"$collected" 2>&1 || true
mapfile -t laws < <(grep -E '::test_[a-z][0-9]+[a-z]?_|::test_sequence_agreement_report' "$collected" || true)
if grep -qE '^ERROR |errors? (during|in) collection' "$collected"; then
    echo "==> collection errors (their laws did not run)"
    grep -E '^ERROR |^E  ' "$collected" || true
fi
rm -f "$collected"
if [ ${#laws[@]} -eq 0 ]; then
    echo "no law tests found under ${tests[*]} (collection may have failed)"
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
