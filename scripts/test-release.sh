# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Check the release assets as a new, unprivileged consumer without Go.
# SPDX-AI-Date: 2026-12-25

set -euo pipefail
umask 077
dist=$(realpath "$1")
revision=$2
name=mapsim-v0.1.0-linux-amd64
sandbox=$(mktemp -d)
trap 'rm -rf -- "$sandbox"' EXIT
(cd "$dist" && sha256sum -c SHA256SUMS)
cd "$sandbox"
mkdir empty tools
ln -s "$(command -v python3)" tools/python3
tar -xzf "$dist/$name.tar.gz"
cmp "$dist/$name.manifest.json" "$name/manifest.json"
test -z "$(find "$name" \( -name '*.go' -o -name .git -o -name go.mod \) -print -quit)"
export MAPSIM_HOME="$sandbox/$name"
cd empty
verify() {
    env -i HOME="$sandbox/empty" PATH="$sandbox/tools" MAPSIM_HOME="$MAPSIM_HOME" \
        python3 -IB "$MAPSIM_HOME/scripts/verify-install.py" --revision "$1" --smoke
}
verify "$revision"
verify "$revision"
if verify 0000000000000000000000000000000000000000 >wrong.log 2>&1; then exit 1; fi
grep -F 'FAIL manifest mismatch' wrong.log
echo changed >> "$MAPSIM_HOME/scripts/ta_memory.py"
if verify "$revision" >corrupt.log 2>&1; then exit 1; fi
grep -F 'FAIL payload mismatch' corrupt.log
echo 'PASS repeat installation checks and both negative controls'
