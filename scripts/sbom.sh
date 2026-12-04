#!/bin/sh
# CycloneDX 1.6 SBOM for one cretula .crate.
# Cargo dependencies are empty. git is an optional external program.
# Usage: sh scripts/sbom.sh <file.crate>
set -eu

if [ $# -ne 1 ]; then
  echo "usage: sh scripts/sbom.sh <file.crate>" >&2
  exit 2
fi

crate=$1
if [ ! -f "$crate" ]; then
  echo "not a file: $crate" >&2
  exit 2
fi

base=$(basename "$crate")
case $base in
  cretula-*.crate) ;;
  *)
    echo "expected a file named cretula-<version>.crate" >&2
    exit 2
    ;;
esac

ver=${base%.crate}
ver=${ver#cretula-}
case $ver in
  ""|*[!0-9A-Za-z.+-]*)
    echo "could not read a version from $base" >&2
    exit 2
    ;;
esac

hash_of() {
  _file=$1
  if command -v sha256sum >/dev/null 2>&1; then
    _sum=$(sha256sum "$_file") || return 1
  else
    _sum=$(shasum -a 256 "$_file") || return 1
  fi
  printf '%s\n' "$_sum" | awk 'NR==1 { print $1; exit }'
}

hash=$(hash_of "$crate") || {
  echo "could not hash $crate" >&2
  exit 1
}
printf '%s\n' "$hash" | awk 'length($0)==64 && $0 ~ /^[0-9a-f]+$/ { ok=1 } END { exit (ok ? 0 : 1) }' || {
  echo "hash was not 64 hex digits" >&2
  exit 1
}

# serialNumber is the crate hash in UUID form, so a second run matches.
serial=$(printf '%s\n' "$hash" | awk '{
  print "urn:uuid:" substr($0,1,8) "-" substr($0,9,4) "-" substr($0,13,4) "-" substr($0,17,4) "-" substr($0,21,12)
}')

cat <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "$serial",
  "version": 1,
  "metadata": {
    "component": {
      "type": "library",
      "bom-ref": "cretula",
      "name": "cretula",
      "version": "$ver",
      "purl": "pkg:cargo/cretula@$ver",
      "hashes": [
        {
          "alg": "SHA-256",
          "content": "$hash"
        }
      ]
    }
  },
  "components": [
    {
      "type": "application",
      "bom-ref": "git",
      "name": "git",
      "scope": "optional",
      "description": "Optional external program invoked at run time. Not a Cargo dependency."
    }
  ],
  "dependencies": [
    {
      "ref": "cretula",
      "dependsOn": []
    },
    {
      "ref": "git",
      "dependsOn": []
    }
  ]
}
EOF
