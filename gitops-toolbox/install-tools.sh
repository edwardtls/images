#!/usr/bin/env bash
set -euo pipefail

arch=$1
lock=$2
destination=$3
case "$arch" in amd64|arm64) ;; *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; esac
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
mkdir -p "$destination"

while read -r platform tool format members checksum url; do
    [[ "$platform" == "$arch" ]] || continue
    echo "Installing $tool ($arch)"
    curl --fail --silent --show-error --location --retry 3 --max-time 240 "$url" -o "$work/download"
    printf '%s  %s\n' "$checksum" "$work/download" | sha256sum --check --strict
    if [[ "$format" == binary ]]; then
        install -m 0755 "$work/download" "$destination/$tool"
        continue
    fi
    IFS=, read -ra archive_members <<< "$members"
    for member in "${archive_members[@]}"; do
        case "$format" in
            tar) tar -xOf "$work/download" "$member" > "$work/executable" ;;
            zip) unzip -p "$work/download" "$member" > "$work/executable" ;;
            *) echo "Unsupported archive format: $format" >&2; exit 1 ;;
        esac
        install -m 0755 "$work/executable" "$destination/${member##*/}"
    done
done < "$lock"
