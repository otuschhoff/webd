#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    printf 'usage: bash scripts/lint.sh <base-revision> <report-directory>\n' >&2
    exit 2
fi

cd "$(git rev-parse --show-toplevel)"
base="$(git rev-parse --verify --end-of-options "$1^{commit}")"
reports="$2"
mkdir -p "$reports"

tools="$(mktemp -d)"
trap 'rm -f "$tools/golangci-lint" "$tools/golangci-lint-report"; rmdir "$tools"' EXIT

# Read the bootstrap version from the custom build recipe to avoid two pins.
version="$(awk '$1 == "version:" { print $2; exit }' .custom-gcl.yml)"
GOBIN="$tools" go install "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$version"
"$tools/golangci-lint" config verify
"$tools/golangci-lint" custom --destination "$tools"

lint="$tools/golangci-lint-report"
common=(--issues-exit-code=10 --max-issues-per-linter=0 --max-same-issues=0)

status=0
"$lint" run "${common[@]}" --output.text.path= \
    --output.json.path="$reports/full.json" ./... || status=$?
if [[ $status != 0 && $status != 10 ]]; then
    exit "$status"
fi
if jq -e 'any(.Issues[]?; .FromLinter == "typecheck")' "$reports/full.json" >/dev/null; then
    printf 'lint could not type-check the project; see %s/full.json\n' "$reports" >&2
    exit 1
fi

{
    go version
    go env GOOS GOARCH CGO_ENABLED
    "$lint" version
    jq -r '(.Issues // []) | ["total\t\(length)"] + (group_by(.FromLinter) |
        map("\(.[0].FromLinter)\t\(length)")) | .[]' "$reports/full.json"
} | tee "$reports/summary.txt"

"$lint" run "${common[@]}" --new-from-rev="$base" ./...
