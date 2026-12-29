<h1 align="center">HARDAX</h1>


<p align="center">
  <a href="https://pypi.org/project/hardax/">
    <img src="https://img.shields.io/pypi/v/hardax.svg?label=pypi&color=blue" alt="PyPI">
  </a>
  <a href="https://pypi.org/project/hardax/">
    <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12-blue.svg" alt="Python 3.11 | 3.12">
  </a>
  <img src="https://img.shields.io/badge/checks-880-orange.svg" alt="Checks">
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

**HARDAX** (Hardening Audit eXaminer) is a comprehensive security configuration auditor for Android-based devices. It performs **880 security checks** across **29 categories** to identify misconfigurations, vulnerabilities, and security weaknesses.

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
- [x] CI workflow validates every bundle regex (v5.0.0)
- [x] 20 checks: mount flags, Restricted Settings, Allow 2G, Hotspot WPA, entropy, Widevine, SELinux policy version, APK signatures, WebView (v5.1.0)
- [x] Lock Screen Timeout false-positive fix (v5.1.0)
- [x] Pip-installable package, `pip install hardax` (v5.2.0)
- [x] PyPI Trusted Publishing on every GitHub release (v5.2.1)
- [x] 5 SELinux checks from the 8ksec internals audit (v5.3.0)
- [x] SHA-pinned actions and Sigstore attestations on every wheel (v5.3.1)
- [x] Python 3.10 support (v5.3.3, floor raised to 3.11 in v6.5.0)
- [x] Safe SSH host-key default restored, `--ssh-tofu` opt-in (v5.3.3)
- [x] Deterministic risk score with grade, attack chains and `--profile` weighting (v5.10.0)
- [x] 6 AVB metadata-integrity checks: VBMeta digest, hash algorithm, size, libavb version, error-mode policy, kernel support (v5.12.0)
- [x] dm-verity `eio`/`panicking` false-positive fix: MANAGED_RESTART_AND_EIO is the AVB-recommended mode, no longer CRITICAL (v5.12.0)
- [x] Baseline tamper detection: `--save-baseline` / `--baseline` flag any changed integrity value CRITICAL (v5.13.0)
- [x] Android 17 Local Network Access grant audit, `/proc/bootconfig` fallback, verifiedbootstate=yellow surfaced separately (v5.14.0)
- [x] Dedicated `BIOMETRIC` category split out of `PRIVACY` (v5.15.0)
- [x] pytest suite and formal `commands.schema.json` validated in CI (v5.16.0)
- [x] XLSX report with Summary, Findings, Certificates and Analysis sheets, plus per-check context in HTML and CSV (v5.17.0)
- [x] Windows encoding crash, CSV unbounded-result bug and 9 binary-hardening shell-precedence bugs, all found by running against a real device (v5.18.0)
- [x] CLI redesign: one box family for panels that redraw in place, hairline category rules, two-role colour discipline (v5.19.0)
- [x] 10 checks from a 2025-2026 feature gap analysis: null cipher protection, cellular identifier disclosure, Certificate Transparency, Private Space, Advanced Protection (v5.20.0)
- [x] 3 exploited-in-the-wild CVE indicators: LANDFALL chain, the December 2025 Framework pair, the June 2026 zero-interaction privesc (v5.21.0)
- [x] 8 detections: KeyMint HAL, remote key provisioning, Scudo/GWP-ASan, GKI and module loading, Credential Manager, eSIM, SDK Runtime, Health Connect (v5.22.0)
- [x] Attestation spoofing detection: TrickyStore, keybox material on disk, KernelSU, APatch, and verified-boot state compared against cmdline and bootconfig (v6.0.0)
- [x] New `KERNEL_DRIVERS` category: world-writable nodes, FastRPC, DMA-BUF and ION, GPU and binder node permissions, tracefs, hidepid, capability sets (v6.0.1)
- [x] 16 kernel, filesystem and network sysctls: unprivileged eBPF, SUID dumps, SysRq, panic-on-oops, SGID, ICMP redirects, rp_filter, IPv6 RA (v6.0.1)
- [x] 29 duplicate and dead checks removed, 7 false positives fixed, 3 of which scored CRITICAL on every device (v6.0.1)
- [x] `tests/test_command_hygiene.py`: 10 invariants pinning defect classes that had already shipped (v6.0.1)
- [x] Engine reworked so a verdict carries its evidence: stdout, stderr and exit status kept apart, a failed probe routed to VERIFY. SAFE fell from 524 to 351 on a real device (v6.2.0)
- [x] Transport capability gate: a shell with no binder service reports NOT APPLICABLE with the reason instead of failing every `dumpsys` check identically (v6.2.0)
- [x] Device-confirmed defect classes fixed: GNU regex extensions bionic treats as literals, `ps -A` unsupported by BusyBox, `grep -c` doubling its own count (v6.2.0)
- [x] Root and privilege inventory: init services running as root, granted capabilities, taint state, userfaultfd, kexec, ASLR entropy (v6.2.0)
- [x] Hardware identity: SoC vendor and model, storage part number and firmware, UFS/eMMC wear, dynamic partition inventory (v6.2.0)
- [x] Report header carries the platform profile, with one shared field list across the text, XLSX and HTML writers (v6.2.0)
- [x] Package install chain surfaces: exported components, secret-code receivers, split APKs, signature schemes, rollback, APEX versions, eBPF policy maps (v6.1.0)
- [x] Key material and algorithm reporting rather than presence alone: signing algorithm, root key size read from the blob, per-partition digest algorithm (v6.3.1)
- [x] Configuration levers behind seven CISA-catalogued exploited vulnerabilities, scored as configuration rather than as patch level (v6.4.0)
- [x] Device node modes scored against `ueventd.rc`, the published AOSP baseline, so only a departure from it is a finding (v6.5.0)
- [x] IOMMU DMA translation enforcement across seven 2026 bulletin issues, read from four sources that each name which answered (v6.5.0)
- [x] Platform inventory separated from the bill-of-materials claim it could not support, and the two SBOM-labelled checks renamed for what they measure (v6.5.0)
- [x] Check bundles moved from JSON to TOML, every value round-tripped byte-identical, so shell and regex no longer pass through JSON escaping (v6.5.0)
- [x] 35 checks that hit ARG_MAX capturing a 1,914-entry mount table and reported SAFE from empty stdout, 12 of them critical (v6.5.0)
- [x] 60 warning-level checks that read no output as secure, of which 5 had never run on any Android device (v6.5.0)
- [x] 9 critical checks hunting keys, credentials, PHI and cardholder data reported SAFE while the walk was refused at 132 paths (v6.5.0)
- [x] 24 socket probes moved to one awk pass over `netstat -an`: toybox ignores `-l`, and `grep`'s exit status fired the `||` fallback on the clean case (v6.5.0)
- [x] 16 SELinux observability checks counted denials out of logs the shell cannot open; a zero is now qualified by `ro.logd.auditd` (v6.5.0)
- [x] 3 kernel checks that read nothing and called it clean, now separating a refused read from a file that is absent (v6.5.0)
- [x] The netstat fallback executor no longer discards a check's filter, which was silently returning the raw table to 17 checks (v6.5.0)
- [x] `-xdev` removed from the three recursive privilege walks, where it pruned any nested mount and hid whole partitions (v6.5.0)
- [x] Firmware partition coverage completed across 20 checks, from the four a phone mounts to all nine, for OEM POS, IoT and automotive layouts (v6.5.0)
- [x] Mount-table integrity: tmpfs or overlayfs grafts inside a firmware partition, the CA trust store overlaid, a source device named after a root framework (v6.5.0)
- [x] `/dev` checked against the AOSP first-stage baseline for nosuid, filesystem type and mode (v6.5.0)
- [x] Hardware bus and node checks score node mode instead of presence, enumerating 14 serial nodes where the old filter matched 2 (v6.5.0)
- [x] 4 checks that could not measure what they claimed, including `Writable System Partition` on a system-as-root device (v6.5.0)
- [x] Bluetooth profile exposure read from the `Enabled Profile Services` block instead of a three-letter grep over the whole dump (v6.5.0)
- [x] MediaTek detection moved off `ro.mediatek.platform`, which is empty on some MediaTek builds, onto `ro.board.platform` (v6.5.0)
- [x] 3 warning checks that fired on every device, one of them matching three letters inside unrelated process names (v6.5.0)
- [x] 3 checks whose verdict depended on which records were at the top of a dump, which moved the verdict between audits (v6.5.0)
- [x] Dependency floors raised to paramiko 5.0 and cryptography 50.0, off CVE-2023-48795 and twenty-one other advisories (v6.5.0)
- [x] 11 checks that reported a finding on a readable tree and SAFE on the same paths at mode 000, found by running every check twice (v6.5.0)
- [x] The no-evidence invariant keyed on its own level set, widening the guarded population from 69 to 116 (v6.5.0)

### Open

Grouped by theme. Order within a group is rough priority.

#### Verification (highest priority)
- [ ] Run against a device with framework access. 333 of the 880 need a binder service and only 20 declare a non-binder fallback, so a shell in a vendor SELinux domain reports them NOT APPLICABLE rather than scoring them
- [ ] Capture `tests/fixtures/device_outputs.json` output from real devices across several OEMs, not from one phone and reasoning about the shell

#### Check metadata completeness
- [x] Clear the critical and warning tiers of `EMPTY_IS_SECURE_BACKLOG`, which held 9 critical and 61 warning entries (v6.5.0)
- [ ] The 23 that remain on that backlog, 22 info and 1 verify, each confirmed individually rather than converted on the static shape alone
- [ ] The 30 on `RECAPTURED_DUMP_BACKLOG`, 6 critical and 4 warning, which recapture a dump large enough to hit ARG_MAX on a bigger device
- [ ] 11 critical socket probes still pass `-l` to netstat, which toybox ignores, so they grep the whole connection table and cannot tell a listener from an outbound connection. They also recapture that table through `printf`, the ARG_MAX shape. No invariant covers the flag
- [ ] Stable `id` on every check. 368 of 880 carry one, so reports are keyed on labels and a rename breaks downstream consumers
- [ ] `baseline_key` on the boot and identity checks. 7 of 880 carry one, so `--save-baseline` watches almost nothing
- [ ] `why` and `risk_if_fail` beyond the current 11%. The XLSX and HTML reports fall back to `description` for the rest
- [ ] `expected_secure_state` beyond the current 24 checks, which is the field a Test ID / Component / Expected State format needs
- [ ] Collapse the seven severity levels. `low`, `medium` and `high` map onto the same three buckets as `info`, `warning` and `critical`
- [ ] Drop or implement the metadata the engine never reads: `requires_manual_review` (41), `nist_800_121` (30), `requires_root` (26), `type` (24), `platforms` (24), `cis_level` (17), `fail_pattern` (8), `notes` (4)

#### Analysis features
- [ ] Full scan-to-scan diff across two complete audits, surfacing every finding regression rather than only the baselined integrity values
- [ ] CVE correlation, mapping findings to CVE IDs automatically
- [ ] Extend the CVE checks that read only a patch date to probe the reachable surface, as `CVE-033` now does for FastRPC

#### Additional security checks
- [ ] TLS protocol minimum and cipher policy on the device
- [ ] Wi-Fi Protected Management Frames state
- [ ] TrustZone / TEE OS version beyond presence detection
- [ ] Hidden SSID hotspot detection
- [ ] Samsung Knox container and workspace state
- [ ] `/dev/watchdog` node mode, which no check covers and which is a reset primitive when writable
- [ ] Deepen the domains still at a single check: eSIM/LPA, SMS/MMS, GNSS, Thread/Matter, HDCP, IMS/VoLTE, Bluetooth controller firmware

#### Compliance mappings
- [ ] CIS Android Benchmark v1.6.0. 17 checks carry a `cis_id`; no coverage percentage is independently verified
- [ ] OWASP MASVS / MSTG mapping per check
- [ ] NIST 800-53 / 800-171 mapping per check. 39 of 880 carry one today
- [ ] PCI-DSS 4.0 detailed mapping for POS terminals

#### Tooling and ergonomics
- [ ] Inline remediation suggestions in the HTML report
- [ ] Multi-device parallel scanning
- [ ] Plugin architecture for custom check loaders
- [ ] Official Docker image with adb, paramiko and pyserial pre-installed
- [ ] Web dashboard for centralised audit storage and history

#### Code quality
- [ ] Split the 3,920-line `hardax/__init__.py` into transports, engine, reporters and cli. `ai.py` and `analysis.py` are already separate
- [ ] Type hints throughout, clean under `mypy --strict`
- [ ] macOS CI job. The pytest matrix covers Ubuntu and Windows; `pyproject.toml` also advertises macOS

#### External integration
- [ ] APK static analysis via apktool or jadx
- [ ] SARIF output for GitHub code scanning
