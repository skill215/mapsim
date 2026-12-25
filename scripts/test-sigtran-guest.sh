# SPDX-AI-Disclosure: ai-generated
# SPDX-AI-Model: GPT-6
# SPDX-AI-Provider: OpenAI
# SPDX-AI-Scope: Isolated QEMU TCG race suite with no host mounts, disks or network devices.
# SPDX-AI-Date: 2026-12-22

# Run from the repository root on Linux amd64. No host SCTP operations.
set -euo pipefail
: "${KERNEL:?guest bzImage}" "${SCTP_MODULE:?matching guest sctp.ko}" "${BUSYBOX:?static busybox}"
export GOWORK=off GOTOOLCHAIN=local
tags=mapkit_sctp
groups=(Lookup LookupObserver Pair Negative Pressure Processes IPSP MT GMSC MTProcesses MO IWMSC MOProcesses Alert AlertProcesses Report ReportProcesses ReportNodes ReportNodeProcesses Ready ReadyIMS ReadyProcesses Automation)
if (($#)); then
  exit 2
fi
test "$(go env GOOS)/$(go env GOARCH)" = linux/amd64
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
root=$work/root
mkdir -p "$root"/{bin,proc,dev,tmp,sys,examples,internal/sim}
cp "$BUSYBOX" "$root/bin/busybox"
cp "$SCTP_MODULE" "$root/sctp.ko"
if [[ -n "${SCTP_DEPS:-}" ]]; then
  cp "$SCTP_DEPS"/{udp_tunnel,ip6_udp_tunnel}.ko "$root/"
fi
cp examples/{sigtran-gmsc,sigtran-hlr,hlr-rules,sri-sm}.json "$root/examples/"
cp examples/ipsp-hlr-cs.json "$root/examples/"
cp examples/{ipsp-mt,mt-profile,msc-rules}.json "$root/examples/"
cp examples/{gmsc-profile,ipsp-gmsc,gmsc-sri,gmsc-mt}.json "$root/examples/"
cp examples/{mo-profile,ipsp-mo,ipsp-m6,m6-profile,mo}.json "$root/examples/"
cp examples/{iwmsc-profile,ipsp-iwmsc,iwmsc-rules,iwmsc-gateway-rules}.json "$root/examples/"
cp examples/{alert-profile,ipsp-alert-hlr,ipsp-alert-iwmsc,alert,alert-rules}.json "$root/examples/"
cp examples/{report-profile,ipsp-report-gmsc,ipsp-report-hlr,report,report-rules}.json "$root/examples/"
cp examples/{report-nodes-profile,ipsp-report-nodes-gmsc,ipsp-report-nodes-hlr,report-nodes,report-nodes-rules}.json "$root/examples/"
cp examples/{ready-profile,ready,ready-rules,waiting-profile,ipsp-waiting-services,ipsp-waiting-hlr}.json "$root/examples/"
cp examples/{ready-ims-profile,ipsp-ready-ims-hlr}.json "$root/examples/"
go build -mod=readonly -tags "$tags" -race -o "$root/mapsim" ./cmd/mapsim
go test -mod=readonly -tags "$tags" -overlay=scripts/guest-overlay.json -race -c -o "$root/sim.test" ./internal/sim
for file in "$root/mapsim" "$root/sim.test"; do
  while read -r dep; do
    cp --parents "$dep" "$root"
  done < <(ldd "$file" | awk '/=> \// { print $3 } /^[[:space:]]*\// { print $1 }')
done
cat >"$root/init" <<'INIT'
#!/bin/busybox sh
set -eu
test "$$" = 1
export PATH=/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
grep -qw 'mapsim.sctp_lab=1' /proc/cmdline
test "$(ls /sys/class/net)" = lo
uname -r
if test -f /udp_tunnel.ko; then
  insmod /udp_tunnel.ko
  insmod /ip6_udp_tunnel.ko
fi
insmod /sctp.ko
test -r /proc/net/sctp/assocs
ip link set lo up
echo "Isolated guest boot $(cat /proc/sys/kernel/random/boot_id) interfaces=$(ls /sys/class/net) SCTP=loaded"
export MAPSIM_SCTP_GUEST=1 GOMAXPROCS=2 GORACE='atexit_sleep_ms=0 halt_on_error=1'
cd /internal/sim
if /sim.test -test.v -test.timeout=600s -test.shuffle=on -test.run='^TestSIGTRANGuest' &&
   test "$(wc -l </proc/net/sctp/assocs)" -eq 1; then
  echo 'MAPSIM SCTP associations remaining: 0'
  echo 'MAPSIM GUEST PASS'
else
  echo 'MAPSIM GUEST FAIL'
fi
poweroff -f
INIT
chmod +x "$root/init"
(cd "$root" && find . -print0 | "${CPIO:-cpio}" --null -o -H newc --quiet) > "$work/lab.img"
firmware=()
if [[ -n "${QEMU_SHARE:-}" ]]; then
  firmware=(-L "$QEMU_SHARE/qemu" -bios "$QEMU_SHARE/seabios/bios-256k.bin")
fi
qemu=(qemu-system-x86_64)
if [[ -n "${TCG_RUNTIME:-}" ]]; then
  qemu=("$TCG_RUNTIME/lib/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$TCG_RUNTIME/lib" "$TCG_RUNTIME/qemu")
  firmware=(-L "$TCG_RUNTIME/firmware" -bios "$TCG_RUNTIME/bios")
fi
timeout 660 "${qemu[@]}" "${firmware[@]}" -accel tcg -cpu max -smp 2 -m 1536 \
  -no-reboot -nodefaults -nic none -display none -serial stdio \
  -kernel "$KERNEL" -initrd "$work/lab.img" \
  -append 'console=ttyS0 loglevel=3 panic=-1 random.trust_cpu=on mapsim.sctp_lab=1' \
  2>&1 | tee "$work/console"
grep -q 'MAPSIM GUEST PASS' "$work/console"
for group in "${groups[@]}"; do
  grep -q -- "--- PASS: TestSIGTRANGuest$group " "$work/console"
done
if grep -Eq 'SKIP|FAIL|no tests to run|WARNING: DATA|panic:' "$work/console"; then exit 1; fi
