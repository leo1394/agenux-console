#!/bin/sh
set -eu
export LC_ALL=C

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 check|export [agenux-directory]" >&2
    exit 2
fi
src=$(cd "$(dirname "$0")/../internal/consumersecurity" && pwd -P)
target=${2:-"$src/../../../agenux"}
grep -qx 'module agenux-cli' "$target/go.mod"
dest=$(cd "$target/consumersecurity" && pwd -P)
test "$src" != "$dest"
version=$(cat "$src/VERSION.txt")
test -n "$version"

manifest() (
    cd "$1"
    echo "# agenux-console/internal/consumersecurity $version"
    shasum -a 256 ./*.go
)

case "$1" in
    check) ;;
    export)
        for file in "$dest"/*.go; do
            if [ -e "$file" ] && [ ! -f "$src/${file##*/}" ]; then
                echo "Review obsolete file before exporting: $file" >&2
                exit 1
            fi
        done
        for file in "$src"/*.go "$dest/SNAPSHOT.sha256"; do
            test ! -L "$dest/${file##*/}"
        done
        cp "$src"/*.go "$dest/"
        manifest "$src" > "$dest/SNAPSHOT.sha256"
        ;;
    *) echo "expected check or export" >&2; exit 2 ;;
esac
manifest "$src" | diff - "$dest/SNAPSHOT.sha256"
manifest "$dest" | diff - "$dest/SNAPSHOT.sha256"
