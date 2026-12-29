"""Shell-level hygiene invariants for the bundled check commands.

Each test here encodes a defect class that shipped in a real release and had
to be found by hand. They are cheap to run and they stop the same shape of
bug coming back.
"""
import re
import shutil
import subprocess
from collections import Counter, defaultdict

import pytest

from conftest import load_all_checks

# Levels whose checks are meant to be able to fail. An info-level inventory is
# not in the list on purpose: it reports what it found and has no failing
# verdict to reach, so an always-match pattern is correct there.
FAILABLE = ("critical", "high", "warning", "medium")

#: Levels whose output a reader takes for a measurement. Wider than FAILABLE,
#: because "0 open ports" from a probe that could not look is wrong whatever
#: the level, while an always-match pattern on the same check is not. Only the
#: no-evidence invariant uses this; the rest key on FAILABLE.
EVIDENCE_LEVELS = FAILABLE + ("low", "info", "verify")

# safe_patterns that match any non-empty output. Legitimate on an evidence
# collector (info / verify), a bug on a check that is supposed to fail.
ALWAYS_MATCH = {".", ".*", "^.*$", "(?s).*", ".+", "^.+$"}


def _fmt(checks):
    return "\n".join(f"  {c['_file']} [{c['level']}] {c['label']}" for c in checks)


# Commands that would be a subshell, not an arithmetic operand, if they appear
# straight after "$((". Matching known command names rather than guessing at
# operand names keeps `$((N+1))` and `$((PY * 12))` out of the results.
SUBSHELL_COMMANDS = (
    "ps", "netstat", "ss", "cat", "ls", "find", "grep", "dumpsys", "getprop",
    "readelf", "awk", "sed", "pm", "settings", "cmd", "service", "mount",
)


@pytest.mark.skipif(not shutil.which("sh"), reason="POSIX sh not available")
def test_every_command_parses_under_posix_sh():
    """`$((cmd ...)` is read as arithmetic expansion, not a subshell, so the
    whole script fails to parse and the shell error becomes the check result.
    That shipped in ADB-* and scored CRITICAL on every device."""
    broken = []
    for c in load_all_checks():
        proc = subprocess.run(["sh", "-n"], input=c["command"],
                              capture_output=True, text=True)
        if proc.returncode != 0:
            broken.append(f"  {c['_file']} [{c['label']}]: {proc.stderr.strip()}")
    assert not broken, "commands that do not parse under POSIX sh:\n" + "\n".join(broken)


def test_tree_searches_do_not_hide_an_incomplete_walk():
    """A `find` over a directory tree must not combine stderr suppression with
    empty_is_safe.

    The engine keeps stdout and stderr apart, so a walk that produced no hits
    and a page of "Permission denied" is reported as a failed probe rather than
    a clean result. Suppressing that stderr throws the distinction away, and
    the check passes on a device where the tree was never fully searched. This
    was observed on an Android 13 device whose shell could read only part of
    /system: every SUID, world-writable and credential hunt reported clean.

    Note the inverse rule still applies to *existence* checks: for `ls /path`
    asking whether one bad file is present, "No such file or directory" is the
    answer, so those keep their redirect.
    """
    tree = re.compile(r"\bfind\s+(?:/\S+\s+)+")
    offenders = []
    for c in load_all_checks():
        cmd = c["command"]
        # empty_is_safe and a safe_pattern that matches the empty string are
        # the same policy decision, one declared and one not. The flag version
        # was covered here from the start; the pattern version was the way
        # round it, and is how checks kept passing a tree they never read.
        if not tree.search(cmd) or not (c.get("empty_is_safe")
                                        or accepts_empty_output(c)):
            continue
        head = cmd.partition("|")[0]
        if "2>/dev/null" in head:
            offenders.append(f"  {c['_file']} [{c['label']}]")
    assert not offenders, (
        "find-over-tree checks where a partial walk passes silently:\n"
        + "\n".join(offenders))


def test_failable_checks_are_capable_of_failing():
    """A check at critical/high/warning/medium whose safe_pattern matches any
    output can never produce a finding. It inflates the check count and tells
    the auditor nothing."""
    dead = [c for c in load_all_checks()
            if c["level"] in FAILABLE and c["safe_pattern"] in ALWAYS_MATCH]
    assert not dead, "failable checks that can never fail:\n" + _fmt(dead)


def test_no_two_checks_share_a_command():
    """Two checks running the identical command are the same check twice."""
    by_cmd = defaultdict(list)
    for c in load_all_checks():
        by_cmd[c["command"]].append(c)
    dups = {k: v for k, v in by_cmd.items() if len(v) > 1}
    msg = "\n\n".join(f"  command: {k[:100]}\n" + _fmt(v) for k, v in dups.items())
    assert not dups, "checks sharing an identical command:\n" + msg


def test_labels_are_not_confusable():
    """'Paired Device Count' and 'Paired Devices Count' both shipped, running
    the same pipeline. Labels are the report's primary key, so near-identical
    ones are indistinguishable to a reader."""
    norm = defaultdict(list)
    for c in load_all_checks():
        key = re.sub(r"[^a-z0-9]", "", c["label"].lower())
        key = re.sub(r"s$", "", key)
        norm[key].append(c)
    dups = {k: v for k, v in norm.items() if len(v) > 1}
    msg = "\n\n".join(f"  normalised: {k}\n" + _fmt(v) for k, v in dups.items())
    assert not dups, "labels that normalise to the same string:\n" + msg


def test_kernel_config_patterns_use_lowercase_y():
    """Kernel config values are lowercase. `CONFIG_SECCOMP=Y` shipped and
    could never match, so the check silently never passed."""
    bad = [c for c in load_all_checks()
           if re.search(r"CONFIG_[A-Z0-9_]+=Y\b", c["safe_pattern"])]
    assert not bad, "safe_patterns matching an uppercase =Y:\n" + _fmt(bad)


def test_config_gz_checks_report_when_unobservable():
    """/proc/config.gz needs CONFIG_IKCONFIG_PROC and is absent on most
    production Android builds. A check that reads it must say so explicitly
    rather than returning empty.

    The engine now routes an UNMEASURED / NOT_OBSERVABLE declaration to VERIFY
    regardless of the safe_pattern, so the declaration is what matters here,
    not whether the pattern accepts it. Keeping the token in the pattern is
    still required so the intent is readable at the check definition.
    """
    missing = []
    for c in load_all_checks():
        if "config.gz" not in c["command"] or c["level"] not in FAILABLE:
            continue
        # either an explicit NOT_OBSERVABLE verdict the safe_pattern accepts,
        # or a readability guard that branches to its own worded fallback
        declares = ("NOT_OBSERVABLE" in c["command"]
                    and "NOT_OBSERVABLE" in c["safe_pattern"])
        guards = re.search(r"\[\s+!?\s*-[re]\s+/proc/config\.gz\s+\]", c["command"])
        if not declares and not guards:
            missing.append(c)
    assert not missing, (
        "config.gz checks that do not report NOT_OBSERVABLE:\n" + _fmt(missing))


def test_every_check_has_remediation_text():
    missing = [c for c in load_all_checks() if not c.get("remediation", "").strip()]
    assert not missing, "checks without remediation:\n" + _fmt(missing)


def test_no_em_dashes_in_check_text():
    """House style: hyphens, never em dashes."""
    bad = []
    for c in load_all_checks():
        for field in ("label", "description", "remediation", "why", "risk_if_fail"):
            if "\u2014" in (c.get(field) or ""):
                bad.append(f"  {c['_file']} [{c['label']}]: em dash in {field}")
    assert not bad, "em dashes found:\n" + "\n".join(bad)


def test_category_set_is_intact():
    """The exact check total is already pinned by the README badge test, so
    this guards the shape instead: no category may silently empty out, and a
    category must not shrink to a single check without being noticed."""
    counts = Counter(c["category"] for c in load_all_checks())
    assert len(counts) == 29, f"category count changed: {sorted(counts)}"
    thin = {cat: n for cat, n in counts.items() if n < 3}
    assert not thin, f"categories reduced to almost nothing: {thin}"


def test_no_count_and_list_pairs_of_the_same_probe():
    """Three pairs shipped where one check ran a probe and a second ran the
    identical probe piped to `wc -l`. Both fired on the same condition, so a
    single planted artifact or injected CA produced two findings.

    Report the count and the detail from one check instead of splitting them.
    """
    def strip_count(cmd):
        c = re.sub(r"\s*\|\s*wc\s+-l\s*$", "", cmd.strip())
        return re.sub(r"\s+", " ", c.replace("2>/dev/null", "")).strip()

    by_file = defaultdict(list)
    for c in load_all_checks():
        by_file[c["_file"]].append(c)

    pairs = []
    for fname, checks in by_file.items():
        seen = {}
        for c in checks:
            key = strip_count(c["command"])
            prev = seen.get(key)
            if prev is not None and prev["command"] != c["command"]:
                # An info/verify evidence collector paired with a failable
                # check is fine: one reports the value, the other decides.
                # Two failable checks on one probe raise two findings for one
                # condition, which is the defect.
                if prev["level"] in FAILABLE and c["level"] in FAILABLE:
                    pairs.append(f"  {fname}: {prev['label']!r} and {c['label']!r}\n"
                                 f"      both {prev['level']}/{c['level']} on: {key[:80]}")
            seen.setdefault(key, c)
    assert not pairs, (
        "two failable checks running the same probe, one counting one listing:\n"
        + "\n".join(pairs))


def test_no_subshell_opened_as_arithmetic_expansion():
    """`$((` opens arithmetic expansion, not a command substitution wrapping a
    subshell. A command written as `$((cmd_a || cmd_b) | filter)` is parsed by
    POSIX sh as arithmetic on a command name and the whole check fails.

    This has bitten twice: once on a netstat alternation, and once when the
    ps/BusyBox fallback was introduced. `sh -n` catches it, but only if the
    surrounding syntax happens to be invalid, so pin it directly.
    """
    pattern = re.compile(
        r"\$\(\(\s*(?:/\w[\w/.-]*/)?(" + "|".join(SUBSHELL_COMMANDS) + r")\b")
    offenders = []
    for c in load_all_checks():
        for m in pattern.finditer(c["command"]):
            offenders.append(f"  {c['_file']} [{c['label']}]: $(({m.group(1)} ...")
    assert not offenders, (
        "subshell opened as arithmetic expansion, write '$( (' instead:\n"
        + "\n".join(offenders))


def test_counting_checks_do_not_treat_empty_as_safe():
    """A check whose command always prints a number (`wc -l`, `grep -c`, or a
    `|| echo 0` fallback) cannot legitimately produce empty output. If it does,
    the command failed outright, so empty_is_safe can only mask a failed probe.

    Found on a device where /proc/cmdline was unreadable: the critical
    dm-verity check returned empty and was reported SAFE.
    """
    counting = re.compile(r"\|\s*wc\s+-l|grep\s+(?:-\w*\s+)*-\w*c\w*\s|\|\|\s*echo\s+0")
    offenders = []
    for c in load_all_checks():
        if not c.get("empty_is_safe") or c["level"] not in FAILABLE:
            continue
        if counting.search(c["command"]):
            offenders.append(f"  {c['_file']} [{c['label']}]: {c['safe_pattern']}")
    assert not offenders, (
        "counting checks where empty output is scored SAFE:\n" + "\n".join(offenders))


@pytest.mark.skipif(not shutil.which("sh"), reason="POSIX sh not available")
def test_inner_sh_c_scripts_also_parse():
    """`sh -n` on `sh -c '<script>'` only validates the outer wrapper, so a
    broken inner script passes the syntax gate and fails on the device instead.

    That happened to "No Individual Permissive Domains", which carried a '#'
    comment inside a single-line script. The comment swallowed the rest of the
    line including `else` and `fi`, and the device answered
    "sh: syntax error: unmatched 'if'" while CI stayed green.
    """
    inner = re.compile(r"^\s*sh\s+-c\s+'(.*)'\s*$", re.DOTALL)
    broken = []
    for c in load_all_checks():
        m = inner.match(c["command"])
        if not m:
            continue
        script = m.group(1)
        proc = subprocess.run(["sh", "-n"], input=script,
                              capture_output=True, text=True)
        if proc.returncode != 0:
            broken.append(f"  {c['_file']} [{c['label']}]: {proc.stderr.strip()}")
    assert not broken, (
        "inner sh -c scripts that do not parse:\n" + "\n".join(broken))


def test_no_comment_inside_single_line_script():
    """A '#' comment in a one-line command comments out everything after it,
    including the terminators of any open if/for/while block."""
    offenders = []
    for c in load_all_checks():
        cmd = c["command"]
        if "\n" in cmd:
            continue
        # a '#' that starts a word, is not inside a character class, and is not
        # a shell special like ${#x} or $#
        for m in re.finditer(r"(?:^|\s)#\s", cmd):
            offenders.append(f"  {c['_file']} [{c['label']}]: ...{cmd[max(0,m.start()-30):m.start()+40]}...")
    assert not offenders, (
        "single-line commands containing a '#' comment:\n" + "\n".join(offenders))


def test_grep_patterns_use_no_gnu_regex_extensions():
    """bionic's regcomp is OpenBSD-derived and implements POSIX only. GNU
    extensions silently become literals rather than erroring, so the check runs,
    matches nothing, and reports a clean device.

    Confirmed on an Android 13 device:
      grep -Ec "\\bselinuxfs\\b" /proc/mounts -> 0   (the line is there)
      printf "a b" | grep -Ec "a\\sb"         -> 0
    \\| cost 31 checks, \\b cost 14, \\s cost 2. Use POSIX classes and explicit
    boundaries instead: [[:space:]], [[:alnum:]_], ([^0-9]|$).

    Note safe_pattern is evaluated by Python, where these DO work, so this
    applies only to patterns handed to the device's grep.
    """
    gnu = {r"\b": "word boundary", r"\<": "word start", r"\>": "word end",
           r"\w": r"\w", r"\s": r"\s", r"\d": r"\d", r"\|": "alternation"}
    offenders = []
    for c in load_all_checks():
        for m in re.finditer(r"""grep\s+(?:-\w+\s+)*(['"])(.*?)\1""", c["command"]):
            pat = m.group(2)
            for esc, name in gnu.items():
                if esc in pat:
                    offenders.append(f"  {c['_file']} [{c['label']}]: {name} in {pat[:50]}")
    assert not offenders, (
        "GNU regex extensions in device grep patterns:\n" + "\n".join(sorted(set(offenders))))


def test_grep_c_does_not_double_its_count():
    """`grep -c` prints 0 AND exits 1 when nothing matches, so a `|| echo 0`
    fallback appends a SECOND zero:

        $ printf 'abc\\n' | { grep -c '^zzz' || echo 0; }
        0
        0

    That reached the report as `nf_tables_loaded=0\\n0` on a critical CVE check.
    Use `| head -1` and default the variable instead, which also covers the
    genuinely-empty case where the file is missing and grep exits 2.
    """
    pat = re.compile(r"grep\s+(?:-\w*\s+)*-\w*c\w*\s[^|;)]*?\|\|\s*echo\s+0")
    offenders = [f"  {c['_file']} [{c['label']}]"
                 for c in load_all_checks() if pat.search(c["command"])]
    assert not offenders, (
        "grep -c with a redundant '|| echo 0' fallback:\n" + "\n".join(offenders))


def test_count_emitting_checks_can_still_pass():
    """A check that prints `count=N` must have a safe_pattern that can match
    SOME count value, otherwise it reports a finding on every device forever.

    Introduced while adding evidence to verdict-only checks: the output format
    changed from a bare number to `count=N` and three safe_patterns were left
    as `^[0-5]$` / `^0$`, which no `count=N` string can ever satisfy.

    The assertion is deliberately not "must match count=0". For a count of bad
    things zero is the clean state, but for a count of good things (partitions
    protected by dm-verity, say) zero is the finding. Requiring count=0 to pass
    would forbid that second, legitimate shape.
    """
    offenders = []
    for c in load_all_checks():
        if 'echo "count=' not in c["command"]:
            continue
        try:
            ok = any(re.search(c["safe_pattern"], f"count={n}", re.I | re.M)
                     for n in (0, 1, 2, 5, 9, 42, 999))
        except re.error:
            ok = False
        if not ok:
            offenders.append(f"  {c['_file']} [{c['label']}]: {c['safe_pattern']}")
    assert not offenders, (
        "checks emitting count=N whose safe_pattern can never match any count:\n"
        + "\n".join(offenders))


# tokens a check prints when its probe could not answer. The engine only routes
# hardax.UNMEASURED_TOKENS to VERIFY; anything else here is scored as a real
# measurement, so a failed probe becomes a finding on evidence never collected.
_CANNOT_DETERMINE = (
    "UNKNOWN", "NA", "N/A", "NO_FILE", "MISSING", "NOT_FOUND", "NOTSUPPORTED",
    "ABSENT", "SDK_UNKNOWN", "NOT_MOUNTED", "UNAVAILABLE", "UNSUPPORTED",
    "NOT_PRESENT", "NOT_SET", "UNDETERMINED", "NO_DATA", "UNREADABLE",
)


def test_cannot_determine_tokens_have_an_unmeasured_branch():
    """A probe that could not answer must not be reported as a bad state.

    Found by running all 827 checks with every Android tool failing: checks
    printed their own word for "I could not tell" (UNKNOWN, NA, NO_FILE,
    MISSING, NOT_FOUND, NotSupported, ABSENT, SDK_UNKNOWN, NOT_MOUNTED) which
    no safe_pattern matches, so an unreadable device scored identically to a
    broken one. The worst case declared SELinux "Permissive" when neither
    getenforce nor selinuxfs was reachable.

    These words are legitimate when the probe DID answer: `bootctl Present`
    reporting ABSENT is a real determination. What is not legitimate is having
    no way to say "the probe failed". So the rule is structural: a check that
    can print one of these words, and whose safe_pattern rejects it, must also
    carry a branch that emits one of hardax.UNMEASURED_TOKENS.
    """
    # `command -v X` cannot fail to measure: X is either on PATH or it is not,
    # so "absent" there is a determination, not an unanswered probe.
    ALLOW = {"bootctl Present", "avbctl Present"}
    import hardax
    offenders = []
    for c in load_all_checks():
        cmd = c["command"]
        if c["label"] in ALLOW:
            assert "command -v" in cmd, c["label"]
            continue
        if any(t in cmd for t in hardax.UNMEASURED_TOKENS):
            continue                      # has a failure branch
        for tok in _CANNOT_DETERMINE:
            if not re.search(r"echo\s+[\"\']?%s\b" % re.escape(tok), cmd, re.I):
                continue
            try:
                if re.search(c["safe_pattern"], tok, re.I | re.M):
                    continue              # the pattern accounts for it
            except re.error:
                pass
            offenders.append("  %s [%s]: can print %r (a finding) but has no "
                             "UNMEASURED branch" % (c["_file"], c["label"], tok))
            break
    assert not offenders, (
        "checks that cannot distinguish a failed probe from a bad state:\n"
        + "\n".join(sorted(set(offenders))))


# find predicates that exist in GNU findutils but not in toybox, which is what
# ships as /system/bin/find and /vendor/bin/find on Android. toybox rejects the
# whole invocation with "find: bad arg '-X'", so the check produces nothing and,
# with empty_is_safe, reports the directory clean without ever reading it.
_GNU_ONLY_FIND = ("-executable", "-readable", "-writable", "-printf", "-newermt",
                  "-regextype", "-daystart", "-lname", "-ilname", "-fprintf",
                  "-anewer", "-cnewer", "-samefile", "-empty")


def test_find_uses_no_gnu_only_predicates():
    """Confirmed on an Android 13 device: `find /data/local/tmp -type f
    -executable` returns "find: bad arg '-executable'" and exit 1 against
    /vendor/bin/find (toybox). The check had empty_is_safe, so it reported
    SAFE on every scan and had never looked in the directory.

    Caught only because the evidence record now keeps stderr: the result was
    one of 112 SAFE-on-silence rows, and the single one whose stderr was
    non-empty. Use POSIX predicates instead, e.g. `-perm -u+x` for -executable.
    """
    offenders = []
    for c in load_all_checks():
        cmd = c["command"]
        if "find" not in cmd:
            continue
        for pred in _GNU_ONLY_FIND:
            if re.search(r"\bfind\b[^|;&]*" + re.escape(pred) + r"\b", cmd):
                offenders.append("  %s [%s]: find %s"
                                 % (c["_file"], c["label"], pred))
    assert not offenders, (
        "GNU-only find predicates; toybox rejects the whole command:\n"
        + "\n".join(sorted(set(offenders))))


def test_binder_output_is_not_counted_without_a_guard():
    """A failed binder call must never be counted as a measurement.

    Observed on an Android 13 device whose shell has no binder access:
    `pm list users | wc -l` printed one error line, wc counted it, and the
    check reported "1 user profile". Same shape gave "WiFi Networks Saved 1",
    "User-installed Apps 1", "System Packages Total Count 1", and best of all
    "Registered Binder Service Inventory -> binder_services=1" on a device with
    zero services, because `grep -c ':'` matched the "Found 0 services:" header.

    33 checks had this. `2>/dev/null` made it invisible: the error was
    suppressed, the count came back 0, and it looked like a clean measurement.

    A check may still count binder output, but it must first capture that
    output and refuse to count it when the service did not answer.
    """
    import hardax
    counting = re.compile(r"\|\s*(wc\s+-l|grep\s+-[a-zA-Z]*c[a-zA-Z]*\s)")
    offenders = []
    for c in load_all_checks():
        cmd = c["command"]
        if not counting.search(cmd):
            continue
        head = hardax.splitUnquotedPipes(cmd, limit=1)[0]
        if not hardax.commandNeedsBinder(head):
            continue
        if any(t in cmd for t in hardax.UNMEASURED_TOKENS):
            continue          # captures the output and guards it
        offenders.append("  %s [%s]: counts %s output with no guard"
                         % (c["_file"], c["label"], head.strip()[:40]))
    assert not offenders, (
        "binder output counted without checking the service answered:\n"
        + "\n".join(sorted(set(offenders))))


def accepts_empty_output(check):
    """True when the check's safe_pattern matches no output at all.

    `safe_pattern: "^$"` and `empty_is_safe: true` say the same thing, that
    producing nothing is the secure result. Only the second is a declared
    flag, so every policy written against the flag silently exempted the
    first. That is how this class survived the v6.2.0 engine rework.
    """
    pat = check.get("safe_pattern", "")
    if not pat:
        return False
    try:
        return bool(re.search(pat, "", re.IGNORECASE | re.MULTILINE | re.DOTALL))
    except re.error:
        return False


def _suppresses_stderr(cmd):
    return "2>/dev/null" in cmd or "2>&1" in cmd


def _declares_unmeasured(cmd):
    return bool(re.search(
        r"UNMEASURED|NOT_OBSERVABLE|NOT_DETERMINED|NOT_APPLICABLE", cmd))


def _has_shape(c):
    return (c["level"] in EVIDENCE_LEVELS
            and accepts_empty_output(c)
            and not _declares_unmeasured(c["command"])
            and _suppresses_stderr(c["command"]))


# Checks that still accept no output as secure while discarding the stderr
# that would have said whether the probe ran. This list may only shrink. It
# is not an exemption: it is the backlog, written down so the number is
# visible and so a NEW check cannot join it.
#
# A check leaves the list by giving its enumeration a discriminator. Which one
# depends on the probe, and there is one per shape:
#
#   process table   capture `ps -A` once; empty means no listing was obtained
#   socket table    netstat and ss always print a header, so empty means the
#                   tool did not run
#   directory       keep stderr: "No such file" is genuinely clean,
#                   "Permission denied" is not
#   tree walk       keep stderr and count the refusals, as SUID Binaries does
#   mount table     empty from both `mount` and /proc/mounts means no table
#   property        probe a property every build sets; a dead getprop cannot
#                   be read as "unset"
#   framework tool  the `case "$D" in ""|*"Can't find service"*` idiom
#
# A per-property SELinux denial stays indistinguishable from an unset
# property, because getprop prints nothing and exits 0 either way. That is a
# platform limit, not a backlog item.
EMPTY_IS_SECURE_BACKLOG = frozenset([
    # Exposed by widening FAILABLE to info and verify. Same shape, same
    # remedy, lower severity: each reports a count or an inventory that a
    # reader takes for a measurement.
    ("apps.toml", "Apps Installed Last 7 Days"),
    ("boot_security.toml", "app_process Filesystem Attributes"),
    ("boot_security.toml", "dm-verity Managed Error-Mode Policy"),
    ("certificate_audit.toml", "System CA Certificate List (/apex/com.android.conscrypt/cacerts/)"),
    ("certificate_audit.toml", "System CA Certificate List (/apex/com.android.conscrypt/etc/security/cacerts/)"),
    ("certificate_audit.toml", "System CA Certificate List (/product/etc/security/cacerts/)"),
    ("certificate_audit.toml", "System CA Certificate List (/system/etc/security/cacerts/)"),
    ("certificate_audit.toml", "System CA Certificate List (/system/etc/security/cacerts_google/)"),
    ("certificate_audit.toml", "System CA Certificate List (/vendor/etc/security/cacerts/)"),
    ("cve_indicators.toml", "Mali GPU Driver (CVE-2023-26083 / CVE-2022-46891)"),
    ("cve_indicators.toml", "Vulnerable Kernel Modules Loaded"),
    ("input.toml", "Physical Keyboard Layout Overrides"),
    ("medical.toml", "Cardiac Implant / Pacemaker Telemetry App"),
    ("medical.toml", "Insulin Pump / CGM BLE Bonding Required"),
    ("network.toml", "All Network Connections (Root)"),
    ("pos_security.toml", "Debug Log Level"),
    ("pos_security.toml", "Keymaster HAL Version"),
    ("pos_security.toml", "Logcat Buffer Size"),
    ("pos_security.toml", "POS Vendor Properties"),
    ("pos_security.toml", "Payment App Permissions"),
    ("pos_security.toml", "Secure Element HAL"),
    ("privacy.toml", "Location Data Stored"),
    ("storage.toml", "Hidden or Extra Partitions"),
])


def test_empty_output_is_not_accepted_as_secure_without_a_discriminator():
    """A failable check must not read "no output" as "nothing wrong" unless it
    established that the probe ran.

    Found by running every check twice: once against a tree it could read and
    once with the same paths at mode 000. Eleven reported a finding in the
    first case and SAFE in the second, on identical device state, purely
    because the read was refused. `ADB Network Port (5555)` was worse than
    blind: `grep ':5555([^0-9]|$)'` is ERE syntax handed to a BRE grep, where
    `(` and `|` are literals, so it could not match an open 5555 at all.

    The rule is not "empty is never safe". For most of these, empty genuinely
    is the right answer most of the time, and the conversions changed no
    verdict on a device that answers. The rule is that emptiness counts as
    evidence only once the enumeration is known to have happened.
    """
    offenders = ["  %s [%s] %s" % (c["_file"], c["level"], c["label"])
                 for c in load_all_checks()
                 if _has_shape(c)
                 and (c["_file"], c["label"]) not in EMPTY_IS_SECURE_BACKLOG]
    assert not offenders, (
        "%d check(s) accept no output as secure while suppressing the stderr "
        "that would say whether the probe ran.\nGive the enumeration a "
        "discriminator (see the shape table above EMPTY_IS_SECURE_BACKLOG), "
        "or if the probe cannot fail, drop the redirect:\n\n%s"
        % (len(offenders), "\n".join(offenders)))


def test_the_backlog_has_no_stale_entries():
    """Converting a check must remove it from the backlog.

    Without this the list keeps its original length for ever and stops being
    a measure of anything. A name here that no longer has the shape is a
    conversion that was done but not recorded.
    """
    live = set((c["_file"], c["label"]) for c in load_all_checks()
               if _has_shape(c))
    stale = sorted(EMPTY_IS_SECURE_BACKLOG - live)
    assert not stale, (
        "%d backlog entry(ies) no longer have the shape. Remove them from "
        "EMPTY_IS_SECURE_BACKLOG so the count stays honest:\n%s"
        % (len(stale), "\n".join("  %s / %s" % e for e in stale)))


# ----------------------------------------------------------------------------
# Re-emitting a captured dump
# ----------------------------------------------------------------------------

#: Commands whose output can be far larger than a shell argument may be. The
#: mount table on a phone with per-app storage bind mounts measured 1,914
#: entries and 214 KB; `dumpsys package` measured 104,246 lines. `find` is in
#: the list because a walk that is NOT refused returns every match: the
#: reference device hid that, since its shell could not read most of the
#: trees, so the walk-based checks stayed small there by accident.
LARGE_SOURCE = (
    r"(?:timeout\s+\d+\s+)?(?:dumpsys\b|pm\s+list\s+packages\b|logcat\b|"
    r"cat\s+/proc/mounts\b|mount\s+2|service\s+list\b|find\b|"
    r"(?:zcat|gzip\s+-dc)\s+/proc/config\.gz)"
)


def _recaptured_large_sources(cmd):
    """Variables that hold an unbounded large source and go back to printf.

    A substitution that pipes through `head -N` or `tail -N` is excluded: the
    capture is bounded by N lines there, so it cannot grow past a shell
    argument however large the source is."""
    held = set()
    for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=\$\(\s*" + LARGE_SOURCE, cmd):
        depth, i = 1, m.end()
        while i < len(cmd) and depth:
            if cmd.startswith("$(", i):
                depth += 1
                i += 1
            elif cmd[i] == ")":
                depth -= 1
            i += 1
        if not re.search(r"\|\s*(?:head|tail)\s+-", cmd[m.end():i]):
            held.add(m.group(1))
    emitted = set(re.findall(r"printf\s+'%s\\?n?'\s+\"\$([A-Za-z_][A-Za-z0-9_]*)\"", cmd))
    return sorted(held & emitted)


# Checks that still capture a large source into a shell variable and re-emit it
# with printf. This list may only shrink. It is not an exemption: it is the
# backlog, written down so the number is visible and so a NEW check cannot join
# it.
#
# A check leaves the list by piping the source straight into its filter, so the
# bytes never become an argument. The liveness guard that the capture used to
# provide moves into the same pass:
#
#   awk 'NR<=5 && /Can.t find service|Failed transaction/{d=1; exit}
#        ...filter...
#        END{if (d || NR==0) print "UNMEASURED <service> did not answer"; else ...}'
#
# NR==0 is the discriminator: awk read nothing, so the probe did not run. That
# is the same rule as EMPTY_IS_SECURE_BACKLOG, applied to a different cause.
#
# The entries below did not fail on the reference device because their source
# is smaller than the mount table or the package dump. They are latent, not
# measured broken: a device with more packages can still trip them.
RECAPTURED_DUMP_BACKLOG = frozenset([
    # Walks /dev/input, /dev/snd, /dev/graphics, /dev/dma_heap and
    # /dev/bus/usb one directory at a time, so each capture holds one
    # directory. Measured on the reference device: 901 bytes for the largest
    # (/dev/snd, 49 entries). Bounded by what the kernel exposes under /dev
    # rather than by a head, which is why it is filed and not rewritten.
    ("kernel_drivers.toml", "AOSP Device Node Mode Baseline"),
    ("apps.toml", "Package Rollback and Downgrade Protection"),
    ("attestation.toml", "Remote Key Provisioning (Attestation Key Certification)"),
    ("certificate_audit.toml", "Certificate Pinning Bypass Apps"),
    ("cis_benchmark.toml", "CIS 1.16 - Device Admin Apps (Remote Wipe)"),
    ("device_management.toml", "Sync Accounts"),
    ("forensic_indicators.toml", "ANR Events Count"),
    ("forensic_indicators.toml", "Active VoIP Telecom Calls"),
    ("forensic_indicators.toml", "Active Window Overlays"),
    ("forensic_indicators.toml", "Corporate MDM Accounts"),
    ("forensic_indicators.toml", "Data Usage Anomaly Check"),
    ("forensic_indicators.toml", "Email Accounts Count"),
    ("forensic_indicators.toml", "Kernel Panic History"),
    ("forensic_indicators.toml", "Non-Standard System Services"),
    ("forensic_indicators.toml", "Recent System Crashes"),
    ("forensic_indicators.toml", "Suspicious Logcat Keywords"),
    ("forensic_indicators.toml", "System Services Total Count"),
    ("forensic_indicators.toml", "Work Profile Present"),
    ("malware.toml", "PixPirate Banking Trojan Packages"),
    ("malware.toml", "Root Cloaking Apps"),
    ("malware.toml", "Root Management Apps (SuperSU)"),
    ("malware.toml", "Xposed/LSPosed Modules"),
    ("mdm_policy.toml", "Managed Device State (Device/Profile Owner)"),
    ("medical.toml", "Health Connect Data Store Present"),
    ("pos_security.toml", "Payment Apps Installed"),
    ("system.toml", "Installed Package Count"),
    ("system.toml", "Installed Package Version Inventory"),
    ("system.toml", "Registered Binder Service Inventory"),
    ("system.toml", "System Packages Total Count"),
    ("system.toml", "User-installed Apps"),
])


def test_a_large_dump_is_not_captured_and_re_emitted():
    """A check must not hand a whole dump back to printf as an argument.

    Found by auditing a real Android 13 phone: 35 checks wrote
    "/system/bin/sh: /system/bin/printf: Argument list too long" to stderr and
    nothing to stdout. Twelve of them were critical-level and reported SAFE,
    because an empty stdout matched safe_pattern "^$" or satisfied
    empty_is_safe. Among them were Writable System Partition and the Product,
    ODM, System_ext and Vendor partition checks: a device could have had any of
    those partitions mounted rw and every one of them would still have passed.

    The cause is not permissions and not the device. The mount table on that
    phone was 1,914 entries because Android bind-mounts per-app storage, and
    Android's sh refuses a single argument that large. Capturing the table to
    prove the probe ran is what broke the probe.
    """
    offenders = []
    for c in load_all_checks():
        if (c["_file"], c["label"]) in RECAPTURED_DUMP_BACKLOG:
            continue
        held = _recaptured_large_sources(c["command"])
        if held:
            offenders.append("  %s [%s] %s -> $%s"
                             % (c["_file"], c["level"], c["label"], ", $".join(held)))
    assert not offenders, (
        "%d check(s) capture a large source into a shell variable and re-emit "
        "it with printf. On a real device that fails with 'Argument list too "
        "long', stdout is empty, and an empty-is-safe verdict passes the "
        "device.\nPipe the source straight into the filter and move the "
        "liveness guard into the same pass (see the comment above "
        "RECAPTURED_DUMP_BACKLOG):\n\n%s" % (len(offenders), "\n".join(offenders)))


def test_the_recaptured_dump_backlog_has_no_stale_entries():
    """Converting a check must remove it from the backlog."""
    live = {(c["_file"], c["label"]) for c in load_all_checks()
            if _recaptured_large_sources(c["command"])}
    stale = sorted(RECAPTURED_DUMP_BACKLOG - live)
    assert not stale, (
        "%d backlog entry(ies) no longer match the defect shape. Remove them "
        "so the list keeps shrinking:\n%s"
        % (len(stale), "\n".join("  %s [%s]" % e for e in stale)))


#: find predicates Android's find does not implement. Measured against toybox
#: 0.8.6-android: `-uid 0` and `-gid 0` both answer `find: bad arg '0'` and the
#: walk never runs. `-user` and `-group` are the spellings it accepts, and
#: `-perm`, `-newer`, `-size`, `-empty`, `-nouser`, `-name` and `-iname` all
#: parse. `-regex` and `-iregex` are rejected the same way, which is how
#: `Sensitive/Malicious Files (Recursive)` came to never run either.
TOYBOX_REJECTS = ("-uid", "-gid", "-regex", "-iregex")


def test_find_uses_predicates_toybox_accepts():
    """A find predicate Android rejects makes the whole walk a no-op.

    `Orphaned Files in /data` shipped `find /data -maxdepth 3 -type f -uid 0
    ! -user system`. Android's find answers `find: bad arg '0'` and exits, so
    the walk never ran on any device using toybox, and the check reported
    orphaned=0, read as clean, from a command that failed to parse. Nothing
    caught it because the failure went to stderr and the empty stdout matched.
    """
    offenders = []
    for c in load_all_checks():
        for pred in TOYBOX_REJECTS:
            if re.search(r"find\b[^|;]*\s" + re.escape(pred) + r"\s", c["command"]):
                offenders.append("  %s [%s] %s uses %s"
                                 % (c["_file"], c["level"], c["label"], pred))
    assert not offenders, (
        "%d check(s) pass a predicate Android's find rejects with \"bad arg\", "
        "which makes the walk a no-op whose empty output reads as clean. Use "
        "-user/-group instead of -uid/-gid:\n%s"
        % (len(offenders), "\n".join(offenders)))


#: Pipeline stages applyFilters() re-implements in Python. Everything else in a
#: netstat/ss pipeline is silently discarded, and the raw tool output is
#: returned in its place.
EMULATED_STAGES = ("grep", "head", "tail")


def _enters_net_executor(cmd):
    """Mirror of executeWithFallback's own gate, in hardax/__init__.py.

    isNetOrSs() matches "netstat" or a standalone "ss" anywhere in the command,
    then splitAlternatives() keeps only blocks that begin with the tool itself.
    A block that begins with "{" or any other wrapper is left alone, which is
    how a check opts out."""
    if not re.search(r"netstat|\bss\b", cmd, re.I):
        return False
    block = re.split(r"\n\s*\n+", cmd.strip())[0].strip()
    block = re.sub(r"^\(\s*", "", block)
    block = re.sub(r"^su\s+-c\s+(['\"])", "", block)
    block = re.sub(r"^(?:/system/bin/|/bin/)?", "", block.strip())
    return bool(re.match(r"(netstat|ss)\b", block, re.I))


def test_network_checks_do_not_rely_on_a_dropped_pipeline_stage():
    """A netstat/ss pipeline stage that is not grep, head or tail is discarded.

    executeWithFallback splits the command at the first "|", runs the netstat
    part on the device through a chain of candidates (su, then -p dropped, then
    netstat swapped for ss), and re-applies the rest of the pipeline LOCALLY
    with applyFilters(), which emulates only grep, head and tail. An awk, sed,
    sort, cut, tr or wc stage is therefore dropped without a word and the raw
    table is returned as the check's stdout.

    Found by rewriting the 13 socket checks to filter in one awk pass: every
    one reported its raw netstat table and scored WARNING, while the identical
    command run straight through `adb shell` answered correctly. A check opts
    out by wrapping the tool so the block does not begin with it, as in
    `{ netstat -an 2>/dev/null; } | awk '...'`.

    The pipe split uses hardax's own splitUnquotedPipes so that a "|" inside a
    regex alternation such as :(53|80) is not mistaken for a pipeline stage.
    """
    import hardax

    offenders = []
    for c in load_all_checks():
        cmd = c["command"]
        if not _enters_net_executor(cmd):
            continue
        parts = hardax.splitUnquotedPipes(cmd, limit=1)
        if len(parts) < 2:
            continue
        for stage in hardax.splitUnquotedPipes(parts[1]):
            words = stage.strip().split()
            if not words:
                continue
            tool = words[0].rsplit("/", 1)[-1]
            if tool not in EMULATED_STAGES:
                offenders.append("  %s [%s] %s -> stage %r is dropped"
                                 % (c["_file"], c["level"], c["label"], tool))
                break
    assert not offenders, (
        "%d network check(s) pipe into a stage applyFilters() cannot emulate, "
        "so it is discarded and the raw table becomes the verdict. Wrap the "
        "tool to opt out of the fallback executor, e.g. "
        "`{ netstat -an 2>/dev/null; } | awk ...`:\n%s"
        % (len(offenders), "\n".join(offenders)))


# Every Android firmware partition. A check that enumerates paths across
# several of these is making a claim about where platform content lives, and
# that claim has to hold on an OEM IoT board, a POS terminal and a head unit,
# not only on a phone. A partial list is how a critical check goes blind: the
# su binary on the bench device sits in /system_ext/bin, which the shared
# executable-directory list did not name.
FIRMWARE_PARTITIONS = (
    "system", "system_ext", "vendor", "product", "odm", "oem",
    "vendor_dlkm", "system_dlkm", "odm_dlkm",
)

# Checks that enumerate a deliberate subset. Each entry names exactly which
# partitions are out of scope and why, so the test still fails if a different
# partition is dropped later. Each reason names where AOSP itself puts the
# content, so a wrong entry is falsifiable against the platform source rather
# than against a hunch. A new check may not join this list without a reason of
# the same kind.
DLKM = frozenset({"vendor_dlkm", "system_dlkm", "odm_dlkm"})
NO_MODULE_PATH = frozenset({"product", "oem", "system_ext"})

PARTITION_SCOPE = {
    # The dlkm images carry kernel modules only. They have no bin, app or etc
    # directory, so an executable, APK or config walk has nothing to find.
    ("adb_security.toml", "ADB Keys Present"):
        (DLKM, "dlkm images hold modules, not etc"),
    ("adb_security.toml", "System Debug Binaries"):
        (DLKM, "dlkm images hold modules, not bin"),
    ("apps.toml", "Privileged App Permission Allowlist"):
        (DLKM, "dlkm images hold modules, not etc"),
    ("apps.toml", "Packages Without a v2 or Newer APK Signature"):
        (DLKM, "dlkm images hold modules, not app"),
    ("boot_security.toml", "Firmware Flashing Tools Present on the Running System"):
        (DLKM, "dlkm images hold modules, not bin"),
    ("malware.toml", "Renamed su Binary (su variants) and Their Permissions"):
        (DLKM, "dlkm images hold modules, not bin"),
    ("malware.toml", "Factory, FTM and Diagnostic Test Binaries Present"):
        (DLKM, "dlkm images hold modules, not bin"),
    ("malware.toml", "Network and Exfiltration Binaries Present on Disk"):
        (DLKM, "dlkm images hold modules, not bin"),
    ("malware.toml", "On-Device Compiler or Interpreter Present"):
        (DLKM, "dlkm images hold modules, not bin"),
    # Kernel modules load from the system, vendor and odm partitions and the
    # three dlkm images. AOSP defines no module path under product, oem or
    # system_ext, so naming them would add paths that cannot exist.
    ("kernel_drivers.toml", "Bridge Netfilter ebtables Target Surface"):
        (NO_MODULE_PATH, "no module path under product, oem or system_ext"),
    ("kernel_drivers.toml", "AF_ALG Crypto User API Socket Surface"):
        (NO_MODULE_PATH, "no module path under product, oem or system_ext"),
    ("kernel_drivers.toml", "Kernel TLS Offload Receive Path Surface"):
        (NO_MODULE_PATH, "no module path under product, oem or system_ext"),
    ("kernel_drivers.toml", "TIPC Cluster Protocol Surface"):
        (NO_MODULE_PATH, "no module path under product, oem or system_ext"),
    ("usb_security.toml", "USB Video Class Driver Binding Surface"):
        (NO_MODULE_PATH, "no module path under product, oem or system_ext"),
    ("usb_security.toml", "USB Audio Class Driver Binding Surface"):
        (NO_MODULE_PATH, "no module path under product, oem or system_ext"),
    # fs_mgr reads the fstab from /odm/etc, /vendor/etc, /system/etc and the
    # first-stage ramdisk, and from nowhere else.
    ("partition.toml", "fstab Encryption Required"):
        (frozenset({"system_ext", "product", "oem"}) | DLKM,
         "fs_mgr reads odm, vendor, system and the ramdisk only"),
    # VINTF manifests live under system, system_ext, vendor, odm, product and
    # the APEX payloads. There is no oem or dlkm manifest directory.
    ("system.toml", "VINTF HAL Interface Versions"):
        (frozenset({"oem"}) | DLKM,
         "no vintf directory under oem or the dlkm images"),
}


def _named_partitions(cmd):
    return {p for p in FIRMWARE_PARTITIONS
            if re.search(r"/" + p + r"(/|\b)", cmd)}


def test_multi_partition_checks_cover_every_firmware_partition():
    """A path list spanning several firmware partitions must span all of them.

    Writing the list from the partitions one device happens to mount is the
    bug this pins. It is not theoretical: the executable-directory list stopped
    at /odm/bin, so `Renamed su Binary` reported su_variants=0 on a device
    whose /system_ext/bin held su, magisk and supolicy.
    """
    offenders = []
    for c in load_all_checks():
        named = _named_partitions(c["command"])
        if len(named) < 3 or len(named) == len(FIRMWARE_PARTITIONS):
            continue
        exempt, _reason = PARTITION_SCOPE.get(
            (c["_file"], c["label"]), (frozenset(), ""))
        missing = [p for p in FIRMWARE_PARTITIONS
                   if p not in named and p not in exempt]
        if missing:
            offenders.append("  %s [%s] %s -> never looks at: %s"
                             % (c["_file"], c["level"], c["label"],
                                " ".join(missing)))
    assert not offenders, (
        "%d check(s) enumerate some firmware partitions but not all of them. "
        "Either name every partition, or add the check to PARTITION_SCOPE with "
        "the partitions left out and the reason AOSP puts no such content "
        "there:\n%s" % (len(offenders), "\n".join(offenders)))


def test_partition_scope_list_has_no_stale_entries():
    """PARTITION_SCOPE may only hold checks that exist and still need it."""
    live = {(c["_file"], c["label"]): c for c in load_all_checks()}
    stale = []
    for key, (exempt, reason) in sorted(PARTITION_SCOPE.items()):
        c = live.get(key)
        if c is None:
            stale.append("  %s | %s -> no such check" % key)
            continue
        if not reason:
            stale.append("  %s | %s -> entry carries no reason" % key)
        named = _named_partitions(c["command"])
        if len(named) < 3:
            stale.append("  %s | %s -> no longer a multi-partition list" % key)
            continue
        over = sorted(exempt & named)
        if over:
            stale.append("  %s | %s -> exempts partitions it already names: %s"
                         % (key[0], key[1], " ".join(over)))
    assert not stale, (
        "PARTITION_SCOPE is out of date:\n%s" % "\n".join(stale))


# Sources an unprivileged shell cannot read on a stock Android user build.
# `dmesg` needs CAP_SYSLOG, `/proc/kmsg` and `/dev/kmsg` are root-owned,
# `/sys/fs/pstore` is mounted root-only, and `/var/log/audit` is 0700 on every
# distribution that ships auditd. Measured on the reference device: all four
# of dmesg, /proc/kmsg, /sys/fs/pstore and ls /sys/fs/pstore return
# "Permission denied" to uid 2000.
PRIVILEGED_LOG_SOURCES = (
    "dmesg", "/proc/kmsg", "/dev/kmsg", "/sys/fs/pstore", "/var/log/audit",
)

_COUNTS = re.compile(r"grep -[a-z]*c\b|wc -l|\{\s*\w+\+\+")


def _counts_a_source_it_never_proved_readable(cmd):
    if _declares_unmeasured(cmd):
        return None
    hit = [s for s in PRIVILEGED_LOG_SOURCES if s in cmd]
    if not hit or not _COUNTS.search(cmd):
        return None
    return hit[0]


def test_a_refused_read_is_not_counted_as_zero():
    """A probe must not turn a read it was refused into a literal zero.

    This is the sibling of EMPTY_IS_SECURE_BACKLOG and the invariant above it
    could not see it. That one looks for a check whose *output* is empty. These
    checks produce output: they pipe a source they were denied into a counter
    and print the count, so stdout reads `AVC_DMESG_COUNT=0` or
    `crash_files=0`, which satisfies a safe_pattern and is indistinguishable
    from a genuine measurement of zero.

    Found by reading the SELinux category against the reference device, where
    `dmesg` fails with "klogctl: Permission denied" for uid 2000. Six checks
    counted denials out of a kernel log they could not open. Two reported SAFE
    on that fabricated zero rather than INFO: `No per-domain permissive
    denials recorded in dmesg`, whose whole purpose is to detect permissive
    domains, and `Crash Artifact Accumulation Beyond Tombstones`, which
    surveyed five crash directories, was refused four of them, counted the two
    files it could see and passed.

    The remedy is the shape the tree walks already use: keep stderr, branch on
    the refusal, and say UNMEASURED. A count is evidence only once the source
    is known to have been read.
    """
    offenders = []
    for c in load_all_checks():
        src = _counts_a_source_it_never_proved_readable(c["command"])
        if src:
            offenders.append("  %s [%s] %s  <- counts %s"
                             % (c["_file"], c["level"], c["label"], src))
    assert not offenders, (
        "%d check(s) count a privileged log source without establishing that "
        "it was readable, so a refused read is reported as zero:\n\n%s\n\n"
        "Keep stderr, branch on the refusal and emit UNMEASURED."
        % (len(offenders), "\n".join(offenders)))


def test_no_socket_probe_relies_on_netstat_listen_flag():
    """toybox netstat parses -l and ignores it, so a command that filters
    listeners with the flag alone reads the whole connection table, and an
    outbound ESTABLISHED row is scored as an exposed listener. Listeners must
    be selected from the state column instead."""
    offenders = []
    for chk in load_all_checks():
        cmd = chk.get("command", "")
        if "netstat" not in cmd:
            continue
        for part in re.findall(r"netstat\s+(-[a-zA-Z]+)", cmd):
            if "l" in part:
                offenders.append(f"{chk.get('_file')}: {chk.get('label')}: netstat {part}")
    assert not offenders, (
        "netstat -l is ignored by toybox; select LISTEN from the state column:\n  "
        + "\n  ".join(offenders)
    )


def test_port_matching_reads_the_local_address_column():
    """Grepping a port out of a whole netstat or ss line also matches the
    foreign address column, so an outbound connection to a flagged port is
    reported as a local listener."""
    offenders = []
    for chk in load_all_checks():
        cmd = chk.get("command", "")
        if "netstat" not in cmd and "ss -" not in cmd:
            continue
        # a port-set grep applied to the raw table, with no awk column select
        if re.search(r"grep -E ['\"]?:\(\d+(\|\d+)+\)", cmd) and "awk" not in cmd:
            offenders.append(f"{chk.get('_file')}: {chk.get('label')}")
    assert not offenders, (
        "match the port on the local-address column, not the whole line:\n  "
        + "\n  ".join(offenders)
    )
