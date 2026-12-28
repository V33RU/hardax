<h1 align="center">HARDAX</h1>


<p align="center">
  <a href="https://pypi.org/project/hardax/">
    <img src="https://img.shields.io/pypi/v/hardax.svg?label=pypi&color=blue" alt="PyPI">
  </a>
  <a href="https://pypi.org/project/hardax/">
    <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12-blue.svg" alt="Python 3.11 | 3.12">
  </a>
  <img src="https://img.shields.io/badge/checks-873-orange.svg" alt="Checks">
  <img src="https://img.shields.io/badge/categories-29-purple.svg" alt="Categories">
  <a href="https://github.com/V33RU/hardax/blob/main/LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-red.svg" alt="License">
  </a>
  <a href="https://github.com/V33RU/hardax/actions/workflows/ci.yml">
    <img src="https://github.com/V33RU/hardax/actions/workflows/ci.yml/badge.svg" alt="CI">
  </a>
  <a href="https://github.com/V33RU/hardax/wiki">
    <img src="https://img.shields.io/badge/wiki-documentation-lightgrey.svg" alt="Wiki">
  </a>
</p>

<p align="center">
  <a href="https://pypi.org/project/hardax/"><strong>pip install hardax</strong></a>
</p>

<p align="center">
</p>

![HARDAX overview: Android security configuration auditor](https://raw.githubusercontent.com/V33RU/hardax/main/.github/assets/hardax-overview.png)

---

## Overview

**HARDAX** (Hardening Audit eXaminer) is a comprehensive security configuration auditor for Android-based devices. It performs **873 security checks** across **29 categories** to identify misconfigurations, vulnerabilities, and security weaknesses.

HARDAX is designed for:
- **Security Researchers** - Penetration testing and vulnerability assessment
- **IoT Security Teams** - Auditing Android-based IoT devices
- **POS Security Auditors** - PCI-DSS compliance verification for payment terminals
- **Enterprise Security** - MDM compliance verification
- **Developers** - Pre-release security validation

See [COVERAGE.md](COVERAGE.md) for what each check can and cannot
measure, how verdicts are reached, transport reachability per category,
and the known gaps.

---

## Installation

### Prerequisites

- Python 3.11 or higher
- ADB (Android Debug Bridge) installed and in PATH
- USB Debugging enabled on target device

### Install with pip (recommended)

```bash
pip install hardax
```

paramiko, pyserial, and cryptography are pulled in automatically so all four modes (ADB, SSH, UART, certificate audit) work out of the box.

The `[ssh]`, `[uart]`, `[certs]`, `[all]` extras still exist for backward compat with any script that used them; they are now no-ops since the deps are required.

After installation the `hardax` console command is available:

```bash
adb devices
hardax
```

### Install from source (development)

```bash
git clone https://github.com/V33RU/hardax.git
cd hardax
pip install -e '.[all]'

# Or run without installing
python3 -m hardax
```

---

## Usage

### Basic Usage (ADB)

```bash
# Auto-detect connected device
hardax

# Show commands being executed
hardax --show-commands

# Load all check files from commands/ directory
hardax --json-dir commands

# Specify device by serial
hardax --serial DEVICE_SERIAL

# Custom output directory
hardax --out ./my_reports

# Skip certificate audit
hardax --skip-certs

# Analysis is on by default. Weight prioritisation for a device profile:
hardax --profile pos        # or: medical, kiosk, automotive, iot, generic

# Disable the analysis layer entirely
hardax --no-analyze
```

### Analysis Engine

After the checks run, HARDAX adds a deterministic analysis layer that reasons
**only over the findings it already confirmed** - it runs no extra commands,
makes no network calls, and never invents a finding. It produces:

- a **risk score (0-100)** and letter grade,
- **attack chains** correlated from confirmed findings (a chain only appears
  when every supporting finding is actually present),
- a **prioritised "fix in this order"** list (chain members and
  profile-relevant categories are weighted up),
- a **VERIFY triage** grouping the manual-review items.

It is fully offline and deterministic (no LLM), so it is safe to run against
POS, medical, and other sensitive devices. The output appears in the terminal
summary, the HTML report, the TXT report, and under the `analysis` key of the
JSON report (`--json-out`).

### Optional AI Narrative (`--ai`)

On top of the deterministic engine you can add an **opt-in** LLM narrative that
explains the findings in plain language. It is off by default and never
replaces the deterministic analysis - it only re-phrases and connects the
findings the engine already confirmed, and is instructed never to introduce a
vulnerability that was not in the data.

```bash
# Local, fully offline (recommended for sensitive devices) - needs Ollama running
hardax --ai --ai-provider ollama --ai-model llama3

# Anthropic (key from ANTHROPIC_API_KEY env var, or --ai-key)
hardax --ai --ai-provider anthropic

# OpenAI
hardax --ai --ai-provider openai --ai-model gpt-4o-mini
```

Privacy model:

- Only the **redacted structured analysis** is sent (risk score, finding
  labels, categories, statuses, remediation text). The **raw output of each
  check is never sent** - so serials, PHI strings, IPs and ports do not leave
  the machine. A redaction backstop also scrubs IP/MAC/hex tokens.
- **Ollama runs locally** and sends nothing off-machine.
- Cloud providers (Anthropic/OpenAI) print a one-time data-egress warning and
  require consent (interactive, or `--ai-yes` for CI).
- API keys are read from env vars or `--ai-key` and are never stored, logged,
  or written to the report.
- If the model is unavailable or errors, the audit still completes on the
  deterministic engine alone.

The narrative appears as a clearly-labelled, visually distinct block in the
CLI, HTML and TXT reports, and under `analysis.ai_narrative` in JSON. It is not
a HARDAX finding and is marked as such.

### SSH Mode (Network)

```bash
hardax --mode ssh --host 192.168.1.100 --ssh-user root --ssh-pass password
```

The target host's SSH key must be in `~/.ssh/known_hosts` first, otherwise the connection is refused (strict host-key checking, the safe default). Populate it once with:

```bash
ssh-keyscan -H -t ed25519,rsa 192.168.1.100 >> ~/.ssh/known_hosts
```

For CI / lab environments auditing many fresh devices where pre-population is impractical, pass `--ssh-tofu` to silently accept unknown host keys on first contact. A clear warning is printed each time:

```bash
hardax --mode ssh --host 192.168.1.100 --ssh-user root --ssh-pass "$AUDIT_PASS" --ssh-tofu
```

The SSH password can also come from the `HARDAX_SSH_PASS` environment variable, which keeps it out of `ps` and shell history.

### UART Mode (Serial Console)

```bash
# Auto-detect baud rate
hardax --mode uart --uart-port /dev/ttyUSB0

# Specify baud rate
hardax --mode uart --uart-port /dev/ttyUSB0 --baud 115200

# Windows
hardax --mode uart --uart-port COM3 --baud 115200
```

### Network ADB

```bash
adb connect 192.168.1.100:5555
hardax --json-dir commands
```

### Baseline / Tamper Detection

Integrity values such as the AVB **VBMeta digest**, **VBMeta size**, and the
**adbd SHA-256** are device- and build-specific, so there is no universal
"safe" value to hard-code. Instead, capture a known-good baseline on a trusted
device and compare future audits against it. Any check carrying a
`baseline_key` participates automatically.

```bash
# 1. Capture a known-good baseline on a trusted, freshly-flashed device
hardax --save-baseline baseline.json

# 2. On later audits, compare against it. A changed value is reported CRITICAL (tamper)
hardax --baseline baseline.json

# Gate CI on tampering (exit 2 when any baseline value changed)
hardax --baseline baseline.json --exit-code
```

The baseline file records the device fingerprint, so HARDAX warns if you compare
against a baseline captured on a different build (where the values legitimately
differ). Connection/transport errors mark a check SKIPPED, and a key absent from
the baseline is reported VERIFY (nothing to compare). But a value that the
baseline recorded yet the device fails to return on the same build is treated as
a CRITICAL tamper/evasion indicator (fail closed), so an attacker cannot silence
the check by making it return nothing.

### All Options

```
usage: hardax [OPTIONS]

Options:
  --version             Show version
  --mode {adb,ssh,uart} Connection mode (default: adb)
  --serial SERIAL       ADB device serial number
  --host HOST           SSH hostname/IP
  --port PORT           SSH port (default: 22)
  --ssh-user USER       SSH username
  --ssh-pass PASS       SSH password (also accepts HARDAX_SSH_PASS env var)
  --ssh-tofu            SSH trust-on-first-use: silently accept unknown
                        host keys (CI / lab convenience; weakens MITM
                        protection on first connection). Default off.
  --uart-port PORT      UART serial port (e.g. /dev/ttyUSB0, COM3)
  --baud RATE           UART baud rate (0 = auto-detect, default: 0)
  --json FILE           Path to a single check bundle (.toml or .json)
  --json-dir DIR        Directory with check bundles (*.toml, *.json)
  --out DIR             Output directory (default: hardax_output)
  --progress-numbers    Show numeric progress counter
  --show-commands       Display each command being executed
  --skip-certs          Skip certificate audit
  --save-baseline FILE  Capture a known-good baseline of integrity values
                        (checks with a baseline_key) for later comparison
  --baseline FILE       Compare integrity values against a saved baseline;
                        a changed value is reported CRITICAL (tamper)

Hidden debug flags (prefix before other args):
  --net-debug           Verbose network check output
  --net-strict          Strict network check mode
  --cert-debug          Verbose certificate audit output
  --cert-limit N        Limit certificate files scanned (default: 50)
```

---

## Roadmap

### Shipped

- [x] `--category` flag to run specific categories (v5.0.0)
- [x] `--severity` flag to filter by level (v5.0.0)
- [x] `--json-out` for machine-readable JSON output (v5.0.0)
- [x] `--exit-code` for CI/CD integration, exit 0/1/2 (v5.0.0)
- [x] Branch-protected `main` with PR workflow (v5.0.0)
- [x] CI workflow validates every `commands/*.json` regex (v5.0.0)
- [x] 20 new checks: mount-flag hardening, Restricted Settings, Allow 2G, Hotspot WPA, kernel entropy, Widevine DRM level, SELinux policy version, APK signature scheme, app permission audits, WebView SafeBrowsing and debug (v5.1.0)
- [x] Lock Screen Timeout false-positive fix (v5.1.0)
- [x] Pip-installable Python package, `pip install hardax` (v5.2.0)
- [x] PyPI Trusted Publishing on every GitHub release (v5.2.1)
- [x] 5 new SELinux checks from the 8ksec internals audit (v5.3.0)
- [x] Supply-chain hardening: SHA-pinned actions + Sigstore attestations on every wheel (v5.3.1)
- [x] Python 3.10 support (v5.3.3)
- [x] Safe SSH host-key default restored, `--ssh-tofu` opt-in for CI / lab convenience (v5.3.3)
- [x] 6 AVB metadata-integrity checks - VBMeta digest, hash algorithm, size, required libavb version, managed dm-verity error-mode policy, and CONFIG_DM_VERITY_AVB kernel support (v5.12.0)
- [x] dm-verity `eio`/`panicking` false-positive fix: the AVB-recommended MANAGED_RESTART_AND_EIO mode is no longer flagged CRITICAL (v5.12.0)
- [x] Baseline tamper detection: `--save-baseline` / `--baseline` compare integrity values (VBMeta digest/size, adbd SHA-256) and flag any change CRITICAL (v5.13.0)
- [x] Android 17 Local Network Access (`ACCESS_LOCAL_NETWORK`) grant audit; dm-verity `restart` mode accepted; `/proc/bootconfig` (Android 12+) fallback on cmdline readers; verifiedbootstate=yellow (custom root of trust) surfaced as a distinct warning (v5.14.0)
- [x] Dedicated `BIOMETRIC` category: fingerprint/face/strength/keyguard/auto-lock checks split out of `PRIVACY` into `biometric.json` (v5.15.0)
- [x] Deterministic risk score (0-100) with grade, correlated attack chains and prioritised remediation, plus a `--profile` weighting flag (generic/pos/medical/kiosk/automotive/iot) (v5.10.0)
- [x] pytest suite (engine, analysis, AI redaction, helpers, reporters) + formal `hardax/commands.schema.json` validated in CI (v5.16.0)
- [x] Detailed XLSX report (Summary / Findings / Certificates / Analysis sheets) and richer HTML/CSV surfacing per-check technical context: why it matters, risk if failed, expected secure state, NIST/CIS mappings and tags (v5.17.0)
- [x] Fix a Windows-only stdout/stderr encoding crash, a CSV unbounded-result bug, 9 `binary_hardening.json` shell-precedence bugs (PIE/canary/RELRO/NX/FORTIFY checks), and CLI visibility for redirected/logged runs and narrow terminals - all found by running HARDAX end-to-end against a real device (v5.18.0)
- [x] CLI visual redesign: one rounded-corner box family reserved for panels that print once or redraw in place (banner, live HUD, final summary, final analysis), boxless hairline-rule category headers instead of a 3-line box repeated per category, a `❯_ HARDAX` wordmark, a strict two-role colour discipline (structure vs. severity), a guaranteed space between every status icon and its count (some terminal fonts render icons like ⚠ at double width), and terminal-width-aware truncation for `--show-commands` command/remediation lines so nothing needs horizontal scrolling - chosen from an independently-judged panel of 3 redesign directions and verified on both native Windows console and git-bash/mintty (v5.19.0)
- [x] 10 new checks from a 2025-2026 Android security feature gap analysis: null cipher protection (A14+) and cellular identifier disclosure notifications (A16+) - the first cellular-security checks in `network.json`; Certificate Transparency platform flags (A16+); Private Space profile (A15+); Intrusion Logging / Advanced Protection service state (A16+); Advanced Protection subfeature audit and KeyMint post-quantum readiness (A17+); io_uring restriction and 16KB page-size build (kernel); pKVM/AVF protected-VM support (v5.20.0)
- [x] 3 new exploited-in-the-wild CVE indicators: LANDFALL Samsung spyware chain (CVE-2025-21042/21043, CISA KEV, zero-click via DNG images, Samsung-gated), the December 2025 Framework zero-day pair (CVE-2025-48633/48572), and the June 2026 zero-interaction remote privesc (CVE-2025-48595); plus a fix to the Screenshot Prevention check which mistakenly read the unrelated `screensaver_enabled` setting instead of the DevicePolicyManager screen-capture-disabled policy (v5.21.0)
- [x] 8 new detections for uncovered surfaces: hardware-backed keystore / KeyMint HAL presence (the root every other ATTESTATION claim depends on), remote key provisioning, Scudo/GWP-ASan allocator hardening, GKI kernel and module-loading restriction, Credential Manager / passkey provider, eSIM/eUICC provisioning, Sandboxed SDK Runtime, Health Connect (v5.22.0)
- [x] Attestation spoofing detection: TrickyStore framework and its target/patch config, keybox key material on disk, KernelSU and APatch root frameworks, plus verified-boot state consistency (`ro.boot.verifiedbootstate` compared against `/proc/cmdline` and `/proc/bootconfig`, which `resetprop` cannot rewrite, so a mismatch is proof of forgery) (v6.0.0)
- [x] New `KERNEL_DRIVERS` category (29th): non-standard world-writable device nodes, DSP/FastRPC exposure (the CVE-2024-43047 CISA KEV surface), DMA-BUF and legacy ION heaps, GPU and binder node permissions. Plus tracefs, procfs hidepid, native daemon capability sets, binder service inventory, hidden API enforcement, system-UID packages, priv-app allowlist, dalvik-cache writability, abstract unix and netlink socket inventories, and RPMB availability. `CVE-033` now probes the FastRPC node instead of reading only a patch date (v6.0.1)
- [x] 16 kernel, filesystem and network hardening sysctls: unprivileged eBPF, SUID core dumps, protected FIFOs and regular files, magic SysRq, panic-on-oops, SGID binaries, world-writable executables, ICMP redirects (v4 and v6), source routing, SYN cookies, broadcast echo, reverse path filtering and IPv6 router advertisement acceptance (v6.0.1)
- [x] 29 duplicate and dead checks removed, 7 false positives fixed. Three scored CRITICAL on every device: `$((` parsed as arithmetic expansion so the ADB loopback script never ran, three kernel checks turned a `zcat` error into a finding, and the patch-currency check failed a current patch wherever `date -d` was unavailable. Plus `grep '/system'` matching `/system_ext`, and `CONFIG_SECCOMP=Y` which could never match a lowercase kernel config (v6.0.1)
- [x] `tests/test_command_hygiene.py`: 10 invariants pinning defect classes that shipped, including `sh -n` on every command, stderr redirected on optional path reads, failable checks must be capable of failing, no shared commands, no confusable labels, and config.gz checks must declare `NOT_OBSERVABLE` (v6.0.1)
- [x] Engine reworked so a verdict carries its evidence. `ShellResult` keeps stdout, stderr and the exit status apart on all four transports; `safe_pattern` is matched against stdout only; a failed probe is routed to VERIFY and can no longer reach `empty_is_safe`; every result carries `evidence{stdout, stderr, exit_code, basis}`. On a real device SAFE verdicts fell from 524 to 351, and the 59 that had been produced by an error message fell to 0 (v6.2.0)
- [x] Transport capability gate. A shell in a vendor SELinux domain can be root and still reach no binder service, which made every `dumpsys`/`pm`/`settings` check fail identically. Those are now reported NOT APPLICABLE with the reason, and checks carrying a non-binder fallback declare `binder_optional` so they still run (v6.2.0)
- [x] Device-confirmed defect classes fixed: GNU regex extensions that bionic treats as literals (`\|` 31 checks, `\b` 14, `\s` 2), `ps -A` unsupported by BusyBox which silently disabled 12 critical malware detections, `find` over a tree it cannot fully read passing as clean, `grep -c` doubling its own count, `-exec grep` timing out the transport, counting checks treating empty as safe, unanchored port patterns, and a `#` comment inside a one-line `sh -c` script that never parsed (v6.2.0)
- [x] Root and privilege inventory: init services configured to run as root with their binaries, Linux capabilities granted to init services, kernel taint state, unprivileged userfaultfd, kexec loading, ASLR entropy bits (v6.2.0)
- [x] Hardware identity: SoC vendor and model, storage chip part number and firmware revision, UFS/eMMC wear and end-of-life state, dynamic partition inventory (v6.2.0)
- [x] Report header carries the platform profile: kernel, ABI, build type, security patch, SELinux mode, verified boot state, bootloader lock, dm-verity mode, RAM and storage. The text, XLSX and HTML writers now share one field list, so a collected field cannot go unrendered (v6.2.0)
- [x] Package install chain and remaining surfaces: exported components without permission, secret-code dialer receivers (OEM service menus), split APK and staged install sessions, APK signature scheme distribution, package rollback, biometric template storage, Gatekeeper lockout state, APEX active versions, filesystem repair tool permissions, eBPF network policy maps, Wi-Fi chipset firmware, USB-C port roles, secure boot fuse state, cgroup hierarchy, crash artifact accumulation, OTA signing certificates (AOSP test key detection), radio DIAG/AT interface exposure, property context labelling, boot mode and fastbootd, UWB, sensor privacy toggles, bugreport artifacts and metadata encryption (v6.1.0)
- [x] Key material and algorithm reporting rather than presence alone. Verified boot now reports the signing algorithm, the root public key size read from the key blob itself, the hash-tree digest algorithm per vbmeta partition, and where the root of trust is held. File-based encryption reports the contents cipher separately from the filenames cipher, each scored by exactly one check. APK signature scheme v1-only packages are detected by parsing the ZIP central directory on the device, with no framework access required (v6.3.1)
- [x] Configuration levers behind seven CISA-catalogued exploited vulnerabilities, scored as configuration rather than as patch level: `CONFIG_WATCH_QUEUE`, the bridge netfilter ebtables targets, the AF_ALG crypto socket family, the in-kernel TLS record layer, the USB video and USB audio class drivers, and the cgroup v1 `release_agent` file. Each reads the kernel config, the loaded module list and the module files on disk, so a driver that autoloads on first use is still reported (v6.4.0)
- [x] Device node modes scored against the published AOSP baseline rather than against a guess. `system/core/rootdir/ueventd.rc` states the mode, user and group for every node the platform creates, which splits them into nodes AOSP makes world-writable on purpose (`/dev/kvm`, `/dev/vhost-vsock`, `/dev/dri/*`, the binder and ashmem family) and nodes it confines to a group. Only a departure from the second set is scored: the HID nodes `/dev/uhid`, `/dev/uinput` and `/dev/hidraw*`, and the wider sweep over `/dev/input/*`, `/dev/snd/*`, `/dev/graphics/*`, `/dev/dma_heap/*`, `/dev/bus/usb/*`, `tun`, `ppp`, `rtc0`, `hw_random` and `tty0`. The hypervisor guest-node check added in v6.4.0 is demoted to an inventory for the same reason, because AOSP ships `/dev/kvm` at 0666 by design and a check that failed on it reported a finding on every device supporting the Android Virtualization Framework. The world-writable node inventory's exclusion list was corrected to match the same source, so it no longer hides a loosened `/dev/uinput`, `/dev/snd/*` or `/dev/tty0`, and no longer fills with expected GPU nodes on Imagination and Vivante parts (v6.5.0)
- [x] IOMMU DMA translation enforcement, covering seven issues across the 2026 bulletins under the Kernel IOMMU, Iommu, pKVM SMMU and pKVM SMMUv3 subcomponents. Passthrough gives every DMA-capable peripheral and accelerator the whole of physical memory. Read from four sources, naming which answered: the kernel command line, which overrides the compiled-in default at boot; the kernel config; the bound groups under `/sys/kernel/iommu_groups`, which is the runtime proof that translation is in effect rather than merely compiled in; and the strict or lazy TLB invalidation mode, reported as detail. A kernel with no IOMMU support reads clean, because absent SMMU hardware is not a configuration decision (v6.5.0)
- [x] Platform inventory separated from the bill-of-materials claim it could not support. `pm list packages -f | wc -l` counts installed APKs and reaches no native component, so the two checks labelled SBOM are renamed for what they actually measure (`Installed Package Count`, `Native Library File Count`) and three checks were added for the version records the device genuinely publishes: installed package versionCodes, the VINTF vendor interface (manifest target-level, declared and registered HAL counts, VNDK and vendor API levels, which is the one versioned native component record Treble requires on device), and the conscrypt APEX version. Android ships BoringSSL rather than OpenSSL and BoringSSL carries no release version, so the APEX versionCode is the version of record for the TLS stack; scraping a version string out of `libcrypto.so` was tested and rejected, since the same probe returns nothing for zlib and wrong values for libcrypto. `PART-APEXVER-001` no longer truncates the apexservice reply to twelve lines, which had dropped conscrypt from the active version list on current builds, and now reports every module updated away from the factory build (v6.5.0)
- [x] Verdicts that pass on no evidence, found by running every check twice: once against a tree it could read and once with the same paths at mode 000. Eleven reported a finding in the first case and SAFE in the second, on identical device state, purely because the read was refused. The mechanism is `safe_pattern: "^$"` plus `2>/dev/null`: the pattern is an undeclared equivalent of `empty_is_safe`, so every policy keyed on that flag exempted it, and the redirect had already discarded the stderr the engine needed to route the probe to VERIFY. 46 checks converted across seven probe shapes, each given the discriminator its own enumeration allows: a captured `ps` listing, a netstat or ss header, `Permission denied` separated from `No such file`, counted refusals during a tree walk, `mount` with `/proc/mounts` as a second source, a getprop liveness probe, and the existing binder-reply idiom. No verdict changes on a device that answers. Five dead checks were found in the process: `grep ':5555([^0-9]|$)'` is ERE syntax handed to a BRE grep, where `(` and `|` are literals, so Network ADB, Telnet, FTP, SSH and UPnP could not match an open port at all. The `netstat ... || ss ...` fallback also ran `ss` whenever `grep` found nothing, since grep exits 1 on no match, so it fired on the clean case rather than on a missing tool (v6.5.0)
- [x] Check bundles moved from JSON to TOML. The 873 checks were unchanged: every value round-trips byte-identical, and the loader produces the same check list from either format, verified by comparing the SHA256 of the loaded objects. The reason is that shell and regex do not survive a JSON string intact: the bundles carried 5,494 escaped quotes and 360 commands over 200 characters on a single unbreakable line, so what a reviewer read was not what the device ran. TOML multi-line literal strings take both verbatim. `tomllib` is in the standard library, so this adds no dependency, but it raises the floor to Python 3.11; 3.10 reached end of life on 2026-10-01. YAML was rejected for this corpus because `safe_load` coerces values the checks depend on: a node mode of `0771` becomes the integer 505, and `no` and `off` become booleans. The loader still reads `*.json`, so an external `--json-dir` written for an earlier release keeps working (v6.5.0)

### Open

Grouped by theme. Order within a group is rough priority.

#### Verification (highest priority)
- [ ] **Run against a device with framework access.** 67 checks have never executed anywhere and 316 are gated on a transport without binder. A shell confined to a vendor SELinux domain reaches no binder service, so `dumpsys`, `pm`, `cmd` and `settings` cannot answer and those checks are reported NOT APPLICABLE rather than scored
- [ ] Extend `tests/fixtures/device_outputs.json` with output captured from real devices across several OEMs, not only from reasoning about the shell

#### Check metadata completeness
- [ ] The remaining 70 checks on `EMPTY_IS_SECURE_BACKLOG` in `tests/test_command_hygiene.py`, 61 warning and 9 critical. Each still has the shape: it reads no output as secure while a `2>/dev/null` appears somewhere in the command. The list is deliberately conservative, because it costs nothing (it only gates new checks) while an optimistic list would hide real cases. Measuring them individually puts the genuinely blind count lower: all 9 of the criticals are `find` hunts that leave the walk's own stderr visible, so the engine already sees `Permission denied` and routes them to VERIFY. Confirm each before converting rather than converting on the shape alone, since the static signal does not distinguish a redirect on the enumeration from one on a later filter stage
- [ ] Stable `id` on every check. Only 38% carry one, so reports are keyed on labels and a rename breaks downstream consumers
- [ ] `baseline_key` on the boot and identity checks. Only 7 of 873 carry one, so `--save-baseline` watches almost nothing
- [ ] `why` and `risk_if_fail` beyond the current 8%. The XLSX and HTML reports fall back to `description` for the rest
- [ ] `expected_secure_state` beyond the current 2%, which is the field a Test ID / Component / Expected State methodology format needs
- [ ] Collapse the seven severity levels. `low`, `medium` and `high` are historical and map onto the same three buckets as `info`, `warning` and `critical`

#### Analysis features
- [ ] Full scan-to-scan diff (compare two complete audits, surface all finding regressions; integrity-value baselines already shipped via `--baseline` in v5.13.0)
- [ ] CVE correlation (map findings to relevant CVE IDs automatically)
- [ ] Extend the CVE checks that read only a patch date to also probe the reachable attack surface, as `CVE-033` now does for FastRPC

#### Additional security checks
- [ ] TLS protocol minimum / cipher policy on the device
- [ ] Wi-Fi Protected Management Frames (PMF) state
- [ ] TrustZone / TEE OS specific version (beyond presence detection)
- [ ] Hidden SSID hotspot detection
- [ ] Samsung Knox Container / Workspace state
- [ ] Deepen the domains still at a single check: eSIM/LPA, SMS/MMS, GNSS, Thread/Matter, HDCP, IMS/VoLTE, Bluetooth controller firmware

#### Compliance mappings
- [ ] CIS Android Benchmark v1.6.0: fill the remaining 11% to 100% coverage. The current claim is not independently verified
- [ ] OWASP MASVS / MSTG mapping per check
- [ ] NIST 800-53 / 800-171 mapping per check (31 of 873 checks carry one today)
- [ ] PCI-DSS 4.0 detailed mapping (POS terminals)

#### Tooling and ergonomics
- [ ] Inline remediation suggestions in the HTML report
- [ ] Multi-device parallel scanning
- [ ] Plugin architecture for custom check loaders
- [ ] Official Docker image with adb / paramiko / pyserial pre-installed
- [ ] Web dashboard (Flask / FastAPI) for centralised audit storage and history

#### Code quality
- [ ] Split the 3200-line `hardax/__init__.py` into modules (transports, engine, reporters, cli). `ai.py` and `analysis.py` are already separate; the core is not
- [ ] Type hints throughout, clean under `mypy --strict`
- [ ] macOS CI job. Windows was added in the pytest matrix; `pyproject.toml` also advertises macOS

#### External integration
- [ ] APK static analysis (apktool / jadx integration)
- [ ] SARIF output (for GitHub code scanning and similar tools)
