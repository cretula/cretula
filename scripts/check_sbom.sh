#!/bin/sh
# Required-field check for a CycloneDX JSON bill. Exit 0 when the fields
# are present, and non-zero otherwise. This is not a schema validator.
# Usage: sh scripts/check_sbom.sh <bom.json>
set -eu

if [ $# -ne 1 ] || [ ! -f "$1" ]; then
  echo "usage: sh scripts/check_sbom.sh <bom.json>" >&2
  exit 2
fi

body=$(cat "$1") || exit 1
if [ -z "$body" ]; then
  echo "empty bill" >&2
  exit 1
fi

need() {
  case $body in
    *"$1"*) return 0 ;;
    *)
      echo "missing $1" >&2
      return 1
      ;;
  esac
}

need '"bomFormat"'
need 'CycloneDX'
need '"specVersion"'
need '"version"'
need '"metadata"'
need '"component"'
need '"name"'
need '"SHA-256"'
printf '%s\n' "$body" | awk '
  /"content"/ && /[0-9a-fA-F]{64}/ { found=1 }
  END { exit (found ? 0 : 1) }
' || {
  echo "missing a 64-digit hash" >&2
  exit 1
}

echo "sbom fields ok"
