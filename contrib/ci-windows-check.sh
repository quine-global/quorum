#!/usr/bin/env bash
# The README's Bitcoin Core example, with a given quorum.exe, in a fresh
# trust store: on Windows, GnuPG is found by quorum itself (Git for
# Windows' gpg on the runner). Fails unless the check passes.
set -euo pipefail

exe=$(realpath "$1")
release=32.1
setup=bitcoin-$release-win64-setup.exe
work=$(mktemp -d)
cd "$work"

curl -fsSLO "https://bitcoincore.org/bin/bitcoin-core-$release/$setup"

q() { "$exe" --home "$work/home" "$@"; }
q --version
q project add bitcoin-core --preset bitcoin-core
q trust add achow101 --fingerprint 152812300785C96444D3334D17565732E08E5E41 --yes
q trust add fanquake --fingerprint E777299FC265DD04793070EB944D35F9AC3DB76A --yes
q trust add hebasto  --fingerprint D1DBF2C4B96F2DEBF4C16654410108112E7EA81F --yes
q check "$setup"
