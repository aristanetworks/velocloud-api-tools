#!/usr/bin/env bash
# Run the same checks as CI.
#
# Usage:
#   scripts/check.sh            # run everything
#   scripts/check.sh lint test  # run selected steps
#   scripts/check.sh fix        # apply ruff fixes and formatting
#
# Steps: lint (ruff check + ruff format --check + lint-imports), types (basedpyright),
# test (pytest), slow (the wall-clock scaling tests, in one process)
set -euo pipefail

cd "$(dirname "$0")/.."

lint() {
    uv run ruff check
    uv run ruff format --check
    uv run lint-imports
}

types() {
    uv run basedpyright
}

test() {
    uv run pytest
}

slow() {
    # pytest exits 5 when no test is marked slow.
    uv run pytest -m slow -n0 || [ $? -eq 5 ]
}

fix() {
    uv run ruff check --fix
    uv run ruff format
}

steps=("$@")
if [ ${#steps[@]} -eq 0 ]; then
    steps=(lint types test slow)
fi

uv sync --all-packages --locked --quiet

for step in "${steps[@]}"; do
    case "$step" in
        lint | types | test | slow | fix)
            echo "==> $step"
            "$step"
            ;;
        *)
            echo "unknown step: $step (expected lint, types, test, slow, or fix)" >&2
            exit 2
            ;;
    esac
done
