#!/usr/bin/env sh
# Generate SHA256SUMS for built artifacts without publishing or releasing.
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <artifact> [artifact...]" >&2
    exit 1
fi

out="${SHA256SUMS_OUT:-SHA256SUMS}"

if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@" > "$out"
elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@" > "$out"
else
    echo "error: neither sha256sum nor shasum found" >&2
    exit 1
fi

echo "Wrote $out"
