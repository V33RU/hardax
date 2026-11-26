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

FAILABLE = ("critical", "high", "warning", "medium")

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
    return (c["level"] in FAILABLE + ("low",)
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
    ("adb_security.json", "USB Debugging User Notification (persist.adb.notify)"),
    ("apps.json", "Apps Not From Play Store"),
    ("apps.json", "Apps Requesting QUERY_ALL_PACKAGES"),
    ("apps.json", "Apps Requesting REQUEST_INSTALL_PACKAGES"),
    ("apps.json", "Backup-Enabled Apps (allowBackup)"),
    ("apps.json", "Debuggable Apps (Strict)"),
    ("apps.json", "Overlay Permission (SYSTEM_ALERT_WINDOW)"),
    ("apps.json", "System Apps Signed with v1-only Signature Scheme"),
    ("apps.json", "Third-party Shared UID Packages"),
    ("apps.json", "Unapproved APKs in /data/local/tmp"),
    ("apps.json", "Web Server Process"),
    ("apps.json", "Xposed Framework"),
    ("automotive.json", "Bluetooth OBD Adapters"),
    ("automotive.json", "OBD-II Service Running"),
    ("automotive.json", "Third-Party OBD Apps"),
    ("boot_security.json", "Boot Mode Status"),
    ("certificate_audit.json", "Global Proxy Host"),
    ("cryptography.json", "API Keys in Files"),
    ("cryptography.json", "Credential Strings in Local Databases"),
    ("cryptography.json", "Default Credential Files"),
    ("cryptography.json", "Hardcoded Passwords in Config"),
    ("cryptography.json", "Hardcoded URLs with Credentials"),
    ("cryptography.json", "Private Keys Exposed"),
    ("cve_indicators.json", "Qualcomm msm_perf / perf Privilege Escalation (CVE-2019-10567)"),
    ("cve_indicators.json", "WebView Debugging Enabled (debug.webview)"),
    ("device_management.json", "Guest Account Exists"),
    ("input.json", "Enabled IMEs Holding INTERNET Permission"),
    ("input.json", "No 3rd party keyboards installed"),
    ("malware.json", "APatch Root Framework"),
    ("malware.json", "KernelSU Root Framework"),
    ("malware.json", "Sensitive/Malicious Files (Recursive)"),
    ("medical.json", "IEEE 11073 PHD Bluetooth Pairing Mode"),
    ("medical.json", "Log Files with PHI Risk"),
    ("medical.json", "Unencrypted PHI Indicators"),
    ("modern_android.json", "Foreground Service Type Declared (Android 14+)"),
    ("modern_android.json", "Granular Media Permissions Granted (READ_MEDIA_*)"),
    ("modern_android.json", "Local Network Access Permission Grants (Android 17+)"),
    ("network.json", "AWS SDK/Config"),
    ("network.json", "Active External Connections (ESTABLISHED)"),
    ("network.json", "Azure IoT Config"),
    ("network.json", "CoAP Service (5683/5684)"),
    ("network.json", "Common TCP Ports Exposed (IPv4)"),
    ("network.json", "Common TCP Ports Exposed (IPv6, Warning)"),
    ("network.json", "HTTP Server Running"),
    ("network.json", "High Port Listeners (3000+)"),
    ("network.json", "MQTT Broker (1883/8883)"),
    ("network.json", "Remote Management Ports"),
    ("network.json", "SSH Service"),
    ("network.json", "UDP Ports 123, 161, 162, 5353 Open (IPv4)"),
    ("network.json", "UDP Ports 123, 161, 162, 5353 Open (IPv6)"),
    ("network.json", "UPnP Service (1900)"),
    ("nfc_security.json", "NFC Tag Write Protection Default"),
    ("partition.json", "Persist Partition Writable"),
    ("partition.json", "Sideloading Partition (ota_package)"),
    ("pos_security.json", "Clipboard Manager Apps"),
    ("pos_security.json", "Dangerous Permission - CAMERA"),
    ("pos_security.json", "Log Files with Card Patterns"),
    ("pos_security.json", "PAN Data in SQLite Databases"),
    ("privacy.json", "Sensitive Data in Logs"),
    ("storage.json", "Swap Partition Active"),
    ("system.json", "Emulator Detection (QEMU)"),
    ("system.json", "High CPU Usage Processes"),
    ("system.json", "KASLR (Kernel Address Space Layout Randomization)"),
    ("system.json", "Listening on All Interfaces"),
    ("system.json", "Manufacturer Default Unchanged"),
    ("system.json", "Third-Party App Stores"),
    ("system.json", "Unusual Files in /sdcard/"),
    ("system.json", "Virtual Hardware Detection"),
    ("system.json", "Wi-Fi Direct Disabled (WFD)"),
    ("usb_security.json", "Kernel Console Enabled"),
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
