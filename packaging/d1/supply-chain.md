<!--
SPDX-AI-Disclosure: ai-generated
SPDX-AI-Model: GPT-6
SPDX-AI-Provider: OpenAI
SPDX-AI-Scope: Offline architecture, reproduce procedure, dependencies, licensing and release gates.
SPDX-AI-Date: 2026-12-26
-->

# Offline supply chain · 离线构建与发布边界

## Asset graph

```mermaid
flowchart TD
  A["Approved v0.1.0 archive + manifest + checksums"] --> B["Exact file set and release identity"]
  B --> C["Memory executable + restricted controller"]
  C --> D["scratch / Memory"]
  B --> E["Official guest executable + PID 1 + synthetic endpoints"]
  E --> F["Core initramfs + TCG manager"]
  F --> G["Standalone Guest core"]
  F --> H["scratch / SIGTRAN core"]
  I["Reviewed Ubuntu package lock"] --> J["Kernel + drivers + firmware + QEMU + runtime libraries"]
  J -. "digest-pinned local mount" .-> G
  J -. "read-only mount" .-> H
  G --> K["Separate kernel via TCG"]
  H --> K
```

The public images use a scratch base. Ubuntu runtime binaries are excluded. Each public SIGTRAN image supplies its own preparation scripts through the runtime-kit action. The program build tags are `mapkit_sctp` and `mapkit_sctp,mapsim_guest_lab`. Only the first binary is in Memory, with a fixed loopback command line. The second is inside the Guest cpio, never the container entry point. The full signed-off file inventory belongs to the unmodified release. Each reduced asset set has a separate manifest. The controller embeds its digest. The enclosing image or tar digest covers the controller. Verify from the outside in. The separate verification image uses the complete archive.

The SIGTRAN entrypoint embeds the supervisor digest and forwards the original lifecycle commands. The immutable image digest and OCI label identify the additional peer binary. The supervisor manifest includes a separately checked tar of automation helpers and fixed synthetic examples. Neither QEMU binaries nor site files enter the public image. The peer entrypoint and two helper scripts share the SIGTRAN image revision. See [integrated operation](integrated.md).

## Build locally from the repository

Use Go 1.27.5, a verified local module cache, Python 3.11+, Linux amd64, Docker with BuildKit and a local engine. `R` is the directory with exactly the three required original inputs. Use a new output path. Local builds use no registry credentials. Only the explicit fetch command below needs the Ubuntu archive if the checked packages are absent. Run at the root of a reviewed checkout.

```bash
set -eu
export GOWORK=off GOPROXY=off GOTOOLCHAIN=local MAPSIM_SCTP_GUEST=0
R=/path/to/approved-release
O=/path/to/new-output
P=packaging/d1
go mod verify
go mod tidy -diff
go build -mod=readonly ./...
go test -mod=readonly -count=1 ./...
go test -mod=readonly -race -count=1 -tags mapkit_sctp -overlay=scripts/guest-overlay.json ./...
go test -mod=readonly -race -count=1 -tags mapkit_sctp,mapsim_guest_lab ./...
for mode in d1memory d1init d1sigtran; do go vet -tags "$mode" ./packaging/d1; done
python3 -B "$P/build.py" memory "$R" "$O/memory"
python3 -B "$P/build.py" sigtran "$R" "$O/guest"
python3 -B "$P/verify_release.py" "$R"
python3 -B "$P/test_memory.py" "$R" "$O/memory"
python3 -B "$P/test_upgrade.py" "$R" "$O/memory"
python3 -B "$P/measure.py" "$R" "$O/memory"
python3 -B "$P/audit.py" "$R" "$O"
python3 -B "$P/test_integrated.py" "$O"
python3 -B "$P/fetch.py" "$O/debs"
python3 -B "$P/runtime.py" "$O/debs" "$O/runtime"
python3 -B "$P/test_guest.py" "$R" "$O/guest" --runtime "$O/runtime"
python3 -B "$P/test_guest_upgrade.py" "$R" "$O/guest" "$O/runtime"
mkdir -p "$O/standalone"
tar xzf "$O/guest/mapsim-guest-1.0.1-linux-amd64.tar.gz" -C "$O/standalone"
cp -a "$O/runtime" "$O/standalone/"
python3 -B "$P/test_faults.py" "$O/standalone" mapsim:0.1.0-r2-sigtran
python3 -B "$P/bundle.py" "$R" "$O" "$O/offline-local.tar" "$O/runtime"
```

`verify_release.py` needs a preloaded `python@sha256:a5a7017efc5969e00ae2b91c8eb0631049a569652aa4ffc4501769049ae45c72`. Only this test container uses executable tmpfs for the full distribution. Never point a Docker build at a checkout. `build.py` streams a canonical tar of the Dockerfile and a closed dictionary of approved bytes, with normalized permissions, no absolute paths, hidden segments, symlinks or implicit copies. The ignore files deny ad hoc directory builds. Both Docker targets use `FROM scratch` with zero parent layers. No package manager, interpreter, build command, shell, port or daemon socket enters the generated runtime image. After Docker save the builder checks the only filesystem layer against every expected file hash. Release files come solely from the digest-pinned tar. Packaging helpers compile from named files with CGO disabled and trimmed paths.

Rebuild into another empty path. Compare both SHA256SUMS and inspect the actual image IDs. Docker exporters can differ across engine versions. Pin Docker/BuildKit and Python versions for a byte-for-byte replay. Refuse a mismatched local tag. Manage program and packaging versions in [versions.json](versions.json). Change the image revision before shipping different content, change guestVersion when guest bits change, and record verified IDs in [images.lock.json](images.lock.json). Always verify a remote manifest digest separately. Docker Hub tags and digests are recorded in images.lock.json. Local-only kits including runtime binaries must stay off the registry.

## Guest runtime preparation

[ubuntu.json](ubuntu.json) pins 53 candidate packages from the Ubuntu resolute/main amd64 index. `lock_ubuntu.py` checks the local InRelease signature and the signed Packages hash. It generates a candidate list for review with no network access. The candidate list does not certify security maintenance, availability, complete dependencies, module ABI or redistribution readiness. Reassess the kernel and all packages for the eventual release. Collect exact archives in a separate approved process and retain signed index evidence. No installer, host modprobe, host SCTP probe or service changes are used.

`runtime.py` reads only approved deb payloads via dpkg-deb and derives the dynamic library closure via ELF metadata. It prepares a private loader and library directory, SeaBIOS, QEMU firmware, a Linux image, static BusyBox and a second cpio containing modules in dependency order. The guest kernel release and module vermagic must match. A module or library absent from the reviewed set blocks qualification. The target never needs a compiler. All 53 archives were verified. Two independent runtime assemblies produced identical files and the same runtime manifest, `39b9bb58cc6a1a54340fe1c668ace9341c2e0a74d1f13df0f3b79a2c476373f4`. The package list includes candidates. Only the closure actually needed by the selected binaries enters the local runtime. The manifest enumerates 48 providers and exact distribution hashes. No Ubuntu binaries enter the Docker context.

The release tests use the commands above. To reproduce the separate source-level race suite in the same dedicated kernel, use the following from the checkout after preparing runtime/. The dependency modules are loaded by Guest PID 1 only. The temporary cpio with race binaries is never distributed.

```bash
mkdir "$O/drivers"
(cd "$O/drivers" && bsdcpio -id < "$O/runtime/drivers.cpio")
KERNEL="$O/runtime/kernel" SCTP_MODULE="$O/drivers/sctp.ko" \
BUSYBOX="$O/drivers/busybox" SCTP_DEPS="$O/drivers" CPIO=bsdcpio \
TCG_RUNTIME="$O/runtime" bash scripts/test-sigtran-guest.sh
```

Use no host SCTP sockets, shared kernel modules, tap adapters or host network. The TCG pair uses an inherited anonymous socket pair and a fixed synthetic /32 on each isolated kernel. Container networking remains disabled throughout testing.

## Third-party notices and release policy

| Component | Evidence and obligations to review |
| --- | --- |
| mapsim, mapkit | Apache-2.0. Preserve LICENSE, disclosures, notices and modification records. |
| Go, go-sctp | Preserve Go BSD terms. go-sctp includes Apache-2.0, GO_LICENSE and NOTICE. |
| go-asn1 and go-ctxsync | Apache-2.0. Preserve included licenses. |
| go-asn1-gsmmap, go-asn1-tcap, go-m3ua, go-pointcode, go-sccp, go-sms, go-tbcd | MIT texts and attribution bundled from the official archive. |
| [Kernel and modules](https://docs.kernel.org/process/license-rules.html) | GPL-2.0-only with the Linux syscall exception. Retain matching source, packaging, patches, config and build scripts for each ABI. |
| [BusyBox](https://busybox.net/license.html) | GPLv2. Prepare corresponding source including the exact configuration, changes and build scripts. |
| [QEMU](https://www.qemu.org/docs/master/about/license.html) | GPLv2 with component-specific terms. Preserve LICENSE and applicable notices, match binary and source packages. |
| SeaBIOS, firmware, loader and dynamic libraries | Review each exact package copyright, upstream license, patches and required corresponding sources. Preserve any LGPL relinking rights. Block redistribution of unresolved components. |

**Public layer decision.** Both images carry the original license and notice files for the published program, Go, mapkit and the ten other modules. The audit compares these to the module cache and checks dependency versions in the actual binaries. [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0), [Go BSD](https://go.dev/LICENSE) and [MIT](https://opensource.org/license/mit) notices travel with the corresponding programs. The image SBOM lists software components. The file-level manifests cover the core and the preparation tools. The audit checks every layer member, including the contents of the nested initramfs and toolkit. One public filesystem layer per image, no Ubuntu runtime, module, firmware or dynamic library.

**Local-only decision.** The kernel and SCTP modules, BusyBox, QEMU, SeaBIOS and the exact ELF dependency closure are assembled from the signed-index pin on the user's staging host. Intermediates and the assembled runtime are private. The QEMU executable package references qemu-system-common and libatomic1 references gcc-16-base for their license texts. Those supporting packages are outside the approved input set. No separate public redistribution of those binaries is authorized by this packaging design. The local review.json records both unresolved notice links. Do not publish the local kit. A future all-in-one distribution must first collect the exact notices, review firmware and all linked libraries and meet corresponding-source obligations including configs, patches and build scripts. URLs and hashes alone do not satisfy these obligations.

### Registry

[Docker Hub](https://hub.docker.com/r/skill215/mapsim/tags) is the primary channel. The two fixed tags `0.1.0-r2-memory` and `0.1.0-r2-sigtran` were uploaded after the gates passed. Docker CLI pulls using an empty client configuration and remote manifest inspection confirmed the manifest digests. The daemon reused the verified local layers. Repeated Memory, one-VM and two-VM runs used the registry digests. No latest tag, source repository push or automatic promotion.

[GitHub Container Registry documentation](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) supports a second destination under `ghcr.io/<owner>/mapsim`. Link the source label and package to the right repository. For a future separately approved manual workflow, use repository-scoped GITHUB_TOKEN with contents read and packages write only in the protected publish job. Verify visibility explicitly. Record the registry manifest digest, pull by digest into a clean local store and repeat the offline smoke before promotion. No upload or tag workflow is enabled here.

### 中文操作要点

构建机按上方命令使用批准的原包、原清单和 SHA256SUMS。运行镜像采用空基础层，单独的 Python 容器只负责正式发行包全量验收。禁止将工作树作为构建上下文。仅传输明确列入字典的发行文件和命名构建产物，导出后逐文件核对唯一镜像层。程序、镜像和 Guest 版本分别维护。正式包内容和发行标签均保持原样。

本地签名索引锁定的 53 个 deb 均已验证，提取程序根据模块依赖和 ELF 依赖生成最小运行时，使用同一批已验证文件重复生成，摘要一致。两份公开镜像只包含再分发条件已核对的程序、声明及公开工具。公开 SIGTRAN 镜像通过 runtime-kit 提供准备工具，固定本地运行时摘要，只读挂载。独立 Guest 与容器共用一份运行时。

完整离线套件和整合 Guest 只供本地使用。QEMU 与 libatomic 的独立版权文本由锁外的关联包提供，当前也没有配齐 GPL 组件对应源码。因此未向 Docker Hub 上传 Ubuntu 二进制、固件、内核或完整套件。后续若要公开整合版必须先单独完成这些义务。当前仅发布 Docker Hub 两个固定版本。GHCR 仍为可选方案。
