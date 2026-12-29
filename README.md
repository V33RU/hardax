# HARDAX

[![PyPI](https://img.shields.io/pypi/v/hardax.svg?label=pypi&color=blue)](https://pypi.org/project/hardax/) [![Python 3.11 | 3.12](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue.svg)](https://pypi.org/project/hardax/) ![Checks](https://img.shields.io/badge/checks-880-orange.svg) ![Categories](https://img.shields.io/badge/categories-29-purple.svg) [![License](https://img.shields.io/badge/license-MIT-red.svg)](https://github.com/V33RU/hardax/blob/main/LICENSE) [![CI](https://github.com/V33RU/hardax/actions/workflows/ci.yml/badge.svg)](https://github.com/V33RU/hardax/actions/workflows/ci.yml) [![Wiki](https://img.shields.io/badge/wiki-documentation-lightgrey.svg)](https://github.com/V33RU/hardax/wiki)

`pip install hardax`

![HARDAX overview: Android security configuration auditor](https://raw.githubusercontent.com/V33RU/hardax/main/.github/assets/hardax-overview.png)

---

Security configuration auditor for Android devices. 880 checks, 29 categories, read-only.

Built for phones, POS terminals, IoT, automotive, medical and kiosk devices. See [COVERAGE.md](COVERAGE.md) for what each check can and cannot measure.

---

## Install

```bash
pip install hardax
```

Needs Python 3.11+ and `adb` in PATH. All transports work out of the box.

```bash
adb devices
hardax
```

From source:

```bash
git clone https://github.com/V33RU/hardax.git && cd hardax && pip install -e .
```

---

## Usage

```bash
hardax                                  # auto-detect device, run everything
hardax --category SELINUX               # one category
hardax --severity critical              # filter by level
hardax --profile pos                    # weight for pos/medical/kiosk/automotive/iot
hardax --out ./reports                  # output directory
hardax --json-out report.json           # machine-readable
hardax --exit-code                      # CI: exit 0 clean, 1 findings, 2 tamper
hardax --show-commands                  # print each command as it runs
hardax --skip-certs                     # skip the certificate audit
hardax --no-analyze                     # raw checks only, no analysis layer
```

### Transports

```bash
hardax --mode adb                                       # default
hardax --mode ssh --host 10.0.0.5 --ssh-user root       # password via HARDAX_SSH_PASS
hardax --mode uart --uart-port /dev/ttyUSB0 --baud 0    # 0 = auto-detect
adb connect 10.0.0.5:5555 && hardax                     # network adb
```

SSH uses strict host-key checking. Add the key first with `ssh-keyscan -H 10.0.0.5 >> ~/.ssh/known_hosts`, or pass `--ssh-tofu` to accept on first contact in a lab.

### Baseline (tamper detection)

Integrity values like the VBMeta digest are build-specific, so there is no universal safe value. Capture one on a trusted device and compare later.

```bash
hardax --save-baseline baseline.json    # on a trusted, freshly-flashed device
hardax --baseline baseline.json         # any changed value is reported CRITICAL
```

A value the baseline recorded but the device no longer returns is also CRITICAL, so a check cannot be silenced by making it return nothing.

---

## What it produces

- Reports in TXT, HTML, CSV, XLSX and JSON, every verdict carrying the stdout, stderr and exit status it was decided from
- A risk score 0-100 with a letter grade
- Attack chains, each shown only when every supporting finding is present
- A prioritised fix order, weighted by `--profile`
- A VERIFY bucket for anything that could not be measured, kept separate from SAFE

The analysis layer is offline and deterministic. It runs no extra commands, makes no network calls, and never invents a finding.

### Optional AI narrative

`--ai` adds a plain-language summary on top. Off by default, never replaces the deterministic result.

```bash
hardax --ai --ai-provider ollama --ai-model llama3   # local, nothing leaves the machine
hardax --ai --ai-provider anthropic                  # key from ANTHROPIC_API_KEY
hardax --ai --ai-provider openai                     # key from OPENAI_API_KEY
```

- Only the redacted analysis summary is sent: labels, categories, statuses, remediation
- Raw check output never leaves the machine, so serials, PHI, IPs and ports do not
- Cloud providers require explicit consent, and refuse to send in a non-interactive session without `--ai-yes`
- Keys come from env vars or `--ai-key`, never stored, logged or written to a report
- If the model fails, the audit still completes on the deterministic engine

---

## Options

| Flag | Meaning |
|---|---|
| `--mode {adb,ssh,uart}` | Transport, default adb |
| `--serial SERIAL` | Target a specific ADB device |
| `--host` / `--port` / `--ssh-user` / `--ssh-pass` | SSH target, password also from `HARDAX_SSH_PASS` |
| `--ssh-tofu` | Accept unknown SSH host keys on first contact |
| `--uart-port` / `--baud` | Serial console, baud 0 auto-detects |
| `--category` / `--severity` | Filter what runs |
| `--profile` | generic, pos, medical, kiosk, automotive, iot |
| `--json` / `--json-dir` | Load check bundles from a path instead of the package |
| `--out` / `--json-out` | Report directory, machine-readable output |
| `--save-baseline` / `--baseline` | Capture and compare integrity values |
| `--skip-certs` / `--no-analyze` | Skip the certificate audit, skip the analysis layer |
| `--show-commands` / `--progress-numbers` | Print each command, numeric progress |
| `--exit-code` | Exit 0 clean, 1 findings, 2 tamper |
| `--ai` and `--ai-*` | Optional narrative, see above |
| `--version` / `--help` | |

Debug flags, prefix before other args: `--net-debug`, `--cert-debug`, `--cert-limit N`.

---

## Roadmap

### Open

#### Verification
- [ ] Run against a device with framework access; 333 of the 880 need a binder service and only 20 declare a fallback
- [ ] Capture fixtures from real devices across several OEMs, not one phone

#### Check correctness
- [ ] 23 checks left on `EMPTY_IS_SECURE_BACKLOG`, confirmed individually rather than on the static shape
- [ ] 30 on `RECAPTURED_DUMP_BACKLOG` that recapture a dump large enough to hit ARG_MAX
- [ ] `/dev/watchdog` node mode, a reset primitive when writable, covered by no check

#### Metadata
- [ ] Stable `id` on every check; 368 of 880 carry one, so reports are keyed on labels
- [ ] `baseline_key` on boot and identity checks; 7 carry one, so `--save-baseline` watches almost nothing
- [ ] `why` and `risk_if_fail` beyond 11%; reports fall back to `description`
- [ ] `expected_secure_state` beyond 24 checks
- [ ] Collapse seven severity levels into three
- [ ] Gate on `requires_root` instead of letting a refused probe be the only signal

#### Analysis
- [ ] Scan-to-scan diff across two full audits, not only baselined integrity values
- [ ] CVE correlation, mapping findings to CVE IDs
- [ ] Extend patch-date CVE checks to probe the reachable surface, as `CVE-033` does

#### New checks
- [ ] TLS minimum version and cipher policy
- [ ] Wi-Fi Protected Management Frames state
- [ ] TEE OS version beyond presence detection
- [ ] Hidden SSID hotspot detection
- [ ] Samsung Knox container state
- [ ] Deepen single-check domains: eSIM, SMS, GNSS, Thread/Matter, HDCP, VoLTE, BT firmware

#### Compliance
- [ ] CIS Android Benchmark v1.6.0; 17 checks carry a `cis_id`, no percentage verified
- [ ] NIST 800-53 and 800-171 per check; 39 of 880 carry one
- [ ] OWASP MASVS mapping per check
- [ ] PCI-DSS 4.0 mapping for POS terminals

#### Tooling
- [ ] Inline remediation in the HTML report
- [ ] Multi-device parallel scanning
- [ ] Plugin architecture for custom check loaders
- [ ] Official Docker image
- [ ] Web dashboard for audit history

#### Code
- [ ] Split the 3,920-line `hardax/__init__.py` into transports, engine, reporters, cli
- [ ] Type hints throughout, clean under `mypy --strict`
- [ ] macOS CI job; the matrix covers Ubuntu and Windows
- [ ] APK static analysis via apktool or jadx
- [ ] SARIF output for GitHub code scanning

### Shipped

<details>
<summary>70 items, v5.0.0 to v6.5.0</summary>

#### v6.5.0
- [x] Check bundles moved from JSON to TOML, so shell and regex skip JSON escaping
- [x] 35 checks hit ARG_MAX on a 1,914-entry mount table and read empty stdout as SAFE, 12 critical
- [x] 60 warning checks read no output as secure; 5 had never run on any Android device
- [x] 9 critical checks hunting keys, credentials, PHI and card data passed while the walk was refused at 132 paths
- [x] 11 checks reported a finding on a readable tree and SAFE on the same paths at mode 000
- [x] 36 socket probes read listeners from the local-address column in one awk pass over `netstat -an`
- [x] 11 critical port checks matched the foreign address column, scoring an outbound connection as an exposed listener
- [x] toybox parses `netstat -l` and ignores it, so those 11 read the whole connection table; two invariants now fail the build on either shape
- [x] 16 SELinux checks counted denials from logs the shell cannot open; a zero is now qualified
- [x] 3 kernel checks read nothing and called it clean; a refused read is now separate from an absent file
- [x] 4 checks could not measure what they claimed, including Writable System Partition on system-as-root
- [x] 3 warning checks fired on every device, one matching three letters inside unrelated process names
- [x] 3 checks whose verdict depended on what sat at the top of a dump
- [x] The netstat fallback executor silently returned the raw table to 17 checks, discarding their filter
- [x] `-xdev` removed from three recursive walks where it pruned nested mounts and hid partitions
- [x] Trust-store checks left no row at all when `cryptography` was unimportable, killing the audit after a full sweep
- [x] Device node modes scored against `ueventd.rc`, the AOSP baseline, so only a departure is a finding
- [x] `/dev` checked against the AOSP first-stage baseline for nosuid, type and mode
- [x] Hardware bus checks score node mode, not presence, finding 14 serial nodes where the filter matched 2
- [x] Firmware partition coverage from the four a phone mounts to all nine, for OEM layouts
- [x] Mount-table integrity: grafts inside a firmware partition, an overlaid CA store, root-framework source devices
- [x] IOMMU DMA translation across seven 2026 bulletin issues, read from four sources
- [x] Platform inventory split from the SBOM claim it could not support; two checks renamed
- [x] Bluetooth profile exposure read from the Enabled Profile Services block, not a three-letter grep
- [x] MediaTek detection moved to `ro.board.platform`, empty on some MediaTek builds
- [x] 54 NIST 800-121 mappings under two key spellings reached no report; normalized and wired
- [x] 102 lines of metadata no code read removed, plus an invariant that fails the build on any new one
- [x] Dependency floors raised to paramiko 5.0 and cryptography 50.0
- [x] The no-evidence invariant widened its guarded population from 69 to 116

#### v6.0.0 to v6.4.0
- [x] Engine reworked so a verdict carries its evidence; SAFE fell from 524 to 351 on a real device
- [x] Transport capability gate: no binder service reports NOT APPLICABLE with a reason
- [x] Device-confirmed defects: GNU regex bionic treats as literal, `ps -A` on BusyBox, `grep -c` double counting
- [x] Configuration levers behind seven CISA-catalogued exploited vulnerabilities
- [x] Key material reporting: signing algorithm, root key size read from the blob, per-partition digest
- [x] Attestation spoofing: TrickyStore, keybox material, KernelSU, APatch, boot state vs cmdline
- [x] New `KERNEL_DRIVERS` category: world-writable nodes, FastRPC, DMA-BUF, GPU and binder permissions
- [x] 16 kernel, filesystem and network sysctls
- [x] Package install chain: exported components, secret-code receivers, split APKs, APEX versions
- [x] Root and privilege inventory: init services as root, capabilities, taint, kexec, ASLR entropy
- [x] Hardware identity: SoC, storage part and firmware, UFS/eMMC wear, dynamic partitions
- [x] Report header carries the platform profile from one shared field list
- [x] 29 duplicate and dead checks removed, 7 false positives fixed, 3 scoring CRITICAL on every device
- [x] `test_command_hygiene.py`: 10 invariants pinning defect classes that had shipped

#### v5.0.0 to v5.22.0
- [x] `--category`, `--severity`, `--json-out`, `--exit-code`
- [x] Branch-protected `main`, CI validating every bundle regex
- [x] `pip install hardax`, PyPI Trusted Publishing, SHA-pinned actions, Sigstore attestations
- [x] Deterministic risk score with grade, attack chains and `--profile` weighting
- [x] Baseline tamper detection via `--save-baseline` and `--baseline`
- [x] 6 AVB metadata-integrity checks, and the dm-verity `eio` false positive fixed
- [x] pytest suite and formal `commands.schema.json` validated in CI
- [x] XLSX report with Summary, Findings, Certificates and Analysis sheets
- [x] CLI redesign: one box family, hairline rules, two-role colour discipline
- [x] Windows encoding crash, CSV unbounded result, 9 binary-hardening precedence bugs
- [x] 8 detections: KeyMint HAL, key provisioning, Scudo, GKI, Credential Manager, eSIM, SDK Runtime
- [x] 10 checks from a 2025-2026 feature gap analysis
- [x] 3 exploited-in-the-wild CVE indicators
- [x] 20 checks: mount flags, Restricted Settings, Allow 2G, Hotspot WPA, Widevine, APK signatures
- [x] 5 SELinux checks from the 8ksec internals audit
- [x] Android 17 Local Network Access audit, `/proc/bootconfig` fallback
- [x] Dedicated `BIOMETRIC` category split out of `PRIVACY`
- [x] Safe SSH host-key default, `--ssh-tofu` opt-in
- [x] Lock Screen Timeout false positive fixed

</details>

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities per [SECURITY.md](SECURITY.md).

MIT licensed.
