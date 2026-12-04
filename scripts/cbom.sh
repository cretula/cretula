#!/bin/sh
# CycloneDX 1.6 cryptographic bill from docs/security/crypto_assets.txt.
# Usage: sh scripts/cbom.sh [assets.txt]
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
assets=${1:-$root/docs/security/crypto_assets.txt}
if [ ! -f "$assets" ]; then
  echo "not a file: $assets" >&2
  exit 2
fi

ver=$(sed -n 's/^version = "\([^"]*\)".*/\1/p' "$root/Cargo.toml" | sed -n '1p')
if [ -z "$ver" ]; then
  echo "could not read version from Cargo.toml" >&2
  exit 1
fi

hash_of() {
  _file=$1
  if command -v sha256sum >/dev/null 2>&1; then
    _sum=$(sha256sum "$_file") || return 1
  else
    _sum=$(shasum -a 256 "$_file") || return 1
  fi
  printf '%s\n' "$_sum" | awk 'NR==1 { print $1; exit }'
}

hash=$(hash_of "$assets") || {
  echo "could not hash the asset list" >&2
  exit 1
}
# No timestamp. serialNumber is the asset-list hash in UUID form.
serial=$(printf '%s\n' "$hash" | awk '{
  print "urn:uuid:" substr($0,1,8) "-" substr($0,9,4) "-" substr($0,13,4) "-" substr($0,17,4) "-" substr($0,21,12)
}')

json_safe() {
  printf '%s' "$1" | awk '
    /["\\]/ { bad = 1 }
    END { if (NR > 1 || bad) exit 1 }
  ' || {
    echo "field is not safe for JSON" >&2
    exit 1
  }
}

out=$(mktemp) || exit 1
trap 'rm -f "$out"' EXIT

{
  printf '%s\n' '{'
  printf '  "bomFormat": "CycloneDX",\n'
  printf '  "specVersion": "1.6",\n'
  printf '  "serialNumber": "%s",\n' "$serial"
  printf '  "version": 1,\n'
  printf '  "metadata": {\n'
  printf '    "component": {\n'
  printf '      "type": "library",\n'
  printf '      "bom-ref": "cretula",\n'
  printf '      "name": "cretula",\n'
  printf '      "version": "%s"\n' "$ver"
  printf '    }\n'
  printf '  },\n'
  printf '  "components": [\n'
} >"$out"

first=1
provides=""
while IFS= read -r line || [ -n "$line" ]; do
  line=$(printf '%s' "$line" | tr -d '\r')
  firstc=$(printf '%s' "$line" | cut -c1)
  if [ -z "$line" ] || [ "$firstc" = '#' ]; then
    continue
  fi
  IFS='|'
  set -f
  # shellcheck disable=SC2086
  set -- $line
  set +f
  IFS=' '
  code=$1
  name=$2
  primitive=$3
  param=$4
  curve=$5
  padding=$6
  functions=$7
  purpose=$8
  location=$9
  quantum=${10:-}
  state=${11:-}
  oid=${12:-}

  json_safe "$code"
  json_safe "$name"
  json_safe "$primitive"
  json_safe "$param"
  json_safe "$curve"
  json_safe "$padding"
  json_safe "$functions"
  json_safe "$purpose"
  json_safe "$location"
  json_safe "$quantum"
  json_safe "$state"
  json_safe "$oid"

  if [ "$code" = "-" ]; then
    ref=$(printf '%s' "$name" | tr ' +/' '---' | tr -cd 'A-Za-z0-9._-')
    ref="asset-$ref"
  else
    ref="code-$code"
  fi

  if [ "$state" = "implemented" ]; then
    env=software-plain-ram
    plat=generic
    if [ -z "$provides" ]; then
      provides="\"$ref\""
    else
      provides="$provides, \"$ref\""
    fi
  else
    env=unknown
    plat=unknown
  fi

  desc="$state. $purpose. location: $location. quantum weakness: $quantum."
  json_safe "$desc"

  if [ "$first" -eq 0 ]; then
    printf ',\n' >>"$out"
  fi
  first=0

  {
    printf '    {\n'
    printf '      "type": "cryptographic-asset",\n'
    printf '      "bom-ref": "%s",\n' "$ref"
    printf '      "name": "%s",\n' "$name"
    printf '      "description": "%s",\n' "$desc"
    printf '      "cryptoProperties": {\n'
    printf '        "assetType": "algorithm"'
    if [ -n "$oid" ]; then
      printf ',\n        "oid": "%s"' "$oid"
    fi
    printf ',\n        "algorithmProperties": {\n'
    printf '          "primitive": "%s"' "$primitive"
    if [ -n "$param" ]; then
      printf ',\n          "parameterSetIdentifier": "%s"' "$param"
    fi
    if [ -n "$curve" ]; then
      printf ',\n          "curve": "%s"' "$curve"
    fi
    printf ',\n          "executionEnvironment": "%s"' "$env"
    printf ',\n          "implementationPlatform": "%s"' "$plat"
    printf ',\n          "certificationLevel": ["none"]'
    if [ -n "$padding" ]; then
      printf ',\n          "padding": "%s"' "$padding"
    fi
    if [ -n "$functions" ]; then
      printf ',\n          "cryptoFunctions": ["%s"]' "$functions"
    fi
    printf ',\n          "nistQuantumSecurityLevel": 0\n'
    printf '        }\n'
    printf '      }\n'
    printf '    }'
  } >>"$out"
done <"$assets"

if [ "$first" -eq 1 ]; then
  echo "asset list has no rows" >&2
  exit 1
fi

{
  printf '\n  ],\n'
  printf '  "dependencies": [\n'
  printf '    {\n'
  printf '      "ref": "cretula",\n'
  printf '      "dependsOn": [],\n'
  printf '      "provides": [%s]\n' "$provides"
  printf '    }\n'
  printf '  ]\n'
  printf '}\n'
} >>"$out"

cat "$out"
