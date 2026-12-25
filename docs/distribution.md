<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Binary installation, runtime contract and recovery.
SPDX-AI-Date: 2026-12-25
-->

# mapsim v0.1.0 · Linux x86-64

Install with an ordinary account. The two executables are static. Python 3.11+
and its standard library are needed for the optional verification scripts.
No Go installation, checkout or module cache is needed at runtime.

## Install

Use a fresh directory. Obtain all three files from the [same release](https://github.com/skill215/mapsim/releases/tag/v0.1.0).
For an offline deployment transfer the files first. Check the trusted release
origin independently and retain its approved checksums.

```sh
set -eu
version=v0.1.0
name=mapsim-$version-linux-amd64
url=https://github.com/skill215/mapsim/releases/download/$version
for file in "$name.tar.gz" "$name.manifest.json" SHA256SUMS; do
  curl -fL --retry 3 -o "$file" "$url/$file"
done
sha256sum -c SHA256SUMS
test ! -e "$name"
tar -xzf "$name.tar.gz"
cmp "$name.manifest.json" "$name/manifest.json"
export MAPSIM_HOME="$PWD/$name"
"$MAPSIM_HOME/bin/mapsim" --version
python3 -IB "$MAPSIM_HOME/scripts/verify-install.py" --smoke
```

Expect `PASS private Memory acceptance`. Pass `--revision` and a full approved
commit ID to check the build revision as well. Run `"$MAPSIM_HOME/bin/mapsim"`
to start the default service on `127.0.0.1:8080`. Follow the
[REST walkthrough](https://github.com/skill215/mapsim/blob/v0.1.0/docs/rest-api.md#run-the-example)
in the extracted directory. Stop with Ctrl+C.

## Files

| Path | Purpose |
| --- | --- |
| `bin/mapsim` | Default Memory service and optional isolated loopback SIGTRAN |
| `bin/mapsim-guest` | Additional single-peer listener restricted to a pinned guest setup |
| `examples/` | Synthetic profiles, rules, endpoint settings and requests |
| `scripts/` | Local verification, message waiting, delivery and lookups |
| `manifest.json` | Revision, version, build flags, contract, dependencies and file digests |
| `licenses/` | Third-party notices and licensing terms |

Use the versioned `/sim/v1` API and the `mapsim.ta.v1` automation contract.
Check that `buildId` is the SHA-256 of the actual executable. Verify boot
identity, profile, binding ownership and direction before each operation.
Keep the version directory read-only and store journals outside it.
The API is unauthenticated. Use loopback inside an isolated environment,
synthetic data and a separate guest kernel for signaling.

## Upgrade and recovery

Install each version separately. Verify the new files and run the local smoke
suite. Drain outstanding operations, retain the old records, then switch the
executable path and the approved manifest digest together. Confirm the new boot
ID and grants. If verification fails, keep or restore the previous binding.
After a restart the old in-memory ledger is unavailable. Reconcile unresolved
submissions against independent evidence before starting new work.

The archive adds no services or global configuration. To uninstall, stop the
process and remove only the inactive installation directory.
