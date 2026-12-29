"""Regression tests for the evidence, probe-failure and capability work.

Each test here exists because the behaviour it pins was observed to be wrong
against a real Android 13 device over SSH. The comment on each one records
what went wrong, so a future change that reintroduces the bug fails loudly
instead of quietly reporting a device secure.
"""

import os
import shutil

import pytest

import hardax
from conftest import FakeDevice, make_check


# ── stream separation ────────────────────────────────────────────────────────

def test_shell_result_keeps_streams_apart():
    """Both transports used to concatenate stdout and stderr and drop the exit
    code, leaving the engine to guess whether text was evidence or a failure."""
    r = hardax.ShellResult("data", "boom", 3)
    assert r.out == "data"
    assert r.err == "boom"
    assert r.code == 3
    assert r.merged == "data\nboom"


def test_shell_falls_back_to_merged_view():
    dev = FakeDevice(default="hello")
    assert dev.shell("anything") == "hello"


# ── probe failure detection ──────────────────────────────────────────────────

def test_binder_failure_on_stdout_is_a_probe_failure():
    """Observed on device: `cmd package list packages -3` prints
    "cmd: Failure calling service package: Failed transaction" to STDOUT with
    exit 2. It was being scored as evidence, and on checks with empty_is_safe
    it became SAFE."""
    res = hardax.ShellResult(
        "cmd: Failure calling service package: Failed transaction (2147483646)", "", 2)
    assert hardax.probeFailure(res)


def test_permission_denied_on_stderr_is_a_probe_failure():
    res = hardax.ShellResult("", "/proc/1/mem: Permission denied", 1)
    assert hardax.probeFailure(res)


def test_empty_output_is_not_a_probe_failure():
    """A command that ran and found nothing is a real result, not a failure.
    Conflating the two is what made 240 checks able to pass without evidence."""
    assert not hardax.probeFailure(hardax.ShellResult("", "", 0))


def test_real_findings_mentioning_an_error_word_are_not_discarded():
    """A check grepping a log for "Permission denied" must keep its findings.
    probeFailure only fires when EVERY line looks like a device failure."""
    res = hardax.ShellResult(
        "avc: denied { read } for comm=app\n"
        "Permission denied\n"
        "10 more violations follow", "", 0)
    assert not hardax.probeFailure(res)


def test_long_denial_list_is_evidence_not_failure():
    """Bounded to a few lines so a genuine list of denied paths survives."""
    res = hardax.ShellResult("\n".join(["Permission denied"] * 12), "", 1)
    assert not hardax.probeFailure(res)


# ── stdout-only scoring ──────────────────────────────────────────────────────

def test_stderr_cannot_satisfy_a_safe_pattern():
    """stderr used to be merged into the matched text, so a failure message
    could satisfy a safe_pattern and score the device as secure."""
    dev = FakeDevice()
    dev.shellEx = lambda cmd: hardax.ShellResult("", "Enforcing", 0)
    rows, _ = hardax.runChecks(
        dev, [make_check(label="selinux", safe_pattern="Enforcing", level="critical")])
    assert rows[0]["status"] != "SAFE"


def test_probe_failure_never_reaches_empty_is_safe():
    """The exact shape of the bug: a failed probe on a check with
    empty_is_safe was reported SAFE."""
    dev = FakeDevice()
    dev.shellEx = lambda cmd: hardax.ShellResult(
        "cmd: Failure calling service settings: Failed transaction", "", 2)
    rows, _ = hardax.runChecks(dev, [make_check(
        label="s", safe_pattern="^$", empty_is_safe=True, level="critical")])
    assert rows[0]["status"] == "VERIFY"
    assert "probe failed" in rows[0]["evidence"]["basis"]


# ── unmeasured declarations ──────────────────────────────────────────────────

def test_unmeasured_token_routes_to_verify_not_a_finding():
    """A check that cannot measure a property must not assert a bad state.
    Four critical checks were printing "Disabled"/"NotEnforced" when their
    probe failed, reporting the device insecure on evidence never collected."""
    for token in ("UNMEASURED", "NOT_OBSERVABLE", "NOT_DETERMINED", "NOT_APPLICABLE"):
        dev = FakeDevice()
        dev.shellEx = lambda cmd, t=token: hardax.ShellResult(t, "", 0)
        rows, _ = hardax.runChecks(dev, [make_check(
            label="k", safe_pattern="^Enabled$", level="critical")])
        assert rows[0]["status"] == "VERIFY", token


def test_unmeasured_token_does_not_hijack_real_output():
    dev = FakeDevice()
    dev.shellEx = lambda cmd: hardax.ShellResult("UNMEASURED_BY_DESIGN=1", "", 0)
    assert not hardax.isUnmeasured("UNMEASURED_BY_DESIGN=1")


# ── evidence record ──────────────────────────────────────────────────────────

def test_every_row_carries_an_evidence_record():
    dev = FakeDevice(default="value")
    rows, _ = hardax.runChecks(dev, [make_check(safe_pattern="value")])
    ev = rows[0]["evidence"]
    assert ev["stdout"] == "value"
    assert ev["exit_code"] == 0
    assert "matched safe_pattern" in ev["basis"]


# ── transport capability gate ────────────────────────────────────────────────

def test_binder_dependent_commands_are_recognised():
    for cmd in ("dumpsys battery", "pm list packages", "settings get global x",
                "cmd package list", "appops get pkg OP",
                "getprop x; dumpsys wifi", "service list"):
        assert hardax.commandNeedsBinder(cmd), cmd


def test_non_binder_commands_are_not_gated():
    """These must keep running on a transport without framework access."""
    for cmd in ("getprop ro.build.version.sdk", "cat /proc/cmdline",
                "ls -la /dev/mem", "mount | grep ' /data '",
                "grep -c nosuid /proc/mounts"):
        assert not hardax.commandNeedsBinder(cmd), cmd


def test_found_zero_services_counts_as_no_binder():
    """Observed on device: a vendor SELinux domain answers `service list` with
    "Found 0 services:", which is as unusable as no answer at all."""
    dev = FakeDevice(responses={"service list": "Found 0 services:"}, default="")
    assert probe_binder(dev) is False


def test_populated_service_list_counts_as_binder():
    dev = FakeDevice(responses={"service list": "Found 210 services:\n0 activity"},
                     default="")
    assert probe_binder(dev) is True


def probe_binder(dev):
    return hardax.probeCapabilities(dev)["binder"]


def test_gated_check_is_skipped_and_says_why():
    dev = FakeDevice(default="")
    rows, counts = hardax.runChecks(
        dev, [make_check(label="bt", command="dumpsys bluetooth_manager | grep x",
                         level="critical")],
        capabilities={"binder": False})
    assert rows[0]["status"] == "SKIPPED"
    assert "NOT APPLICABLE" in rows[0]["result"]
    assert dev.calls == [], "a gated check must not be executed"


def test_gate_is_inactive_when_binder_is_available():
    dev = FakeDevice(default="ok")
    rows, _ = hardax.runChecks(
        dev, [make_check(command="dumpsys x", safe_pattern="ok")],
        capabilities={"binder": True})
    assert rows[0]["status"] == "SAFE"


# ── pipeline emulation ───────────────────────────────────────────────────────

def test_quoted_pipe_does_not_split_a_filter_stage():
    """applyFilters used a naive split("|"), which tore
    `grep -vE '127.0.0.1|::1|localhost'` into four stages. The grep stage was
    left with an unterminated quote, matched nothing, and being inverted kept
    every line, so loopback traffic was reported as an external connection."""
    cmd = ("netstat -tunp | grep ESTABLISHED | grep -vE '127.0.0.1|::1|localhost' "
           "| head -20 || ss -tunp | grep ESTAB | head -20")
    stages = hardax.splitUnquotedPipes(hardax.splitUnquotedPipes(cmd, limit=1)[1])
    assert [s.strip() for s in stages] == [
        "grep ESTABLISHED",
        "grep -vE '127.0.0.1|::1|localhost'",
        "head -20",
    ]


def test_loopback_is_actually_filtered_out():
    out = ("tcp 0 0 127.0.0.1:6379 127.0.0.1:26404 ESTABLISHED 4789/redis\n"
           "tcp 0 0 192.0.2.10:22 192.0.2.44:51234 ESTABLISHED 9001/sshd\n"
           "tcp 0 0 127.0.0.1:26270 127.0.0.1:6379 ESTABLISHED 4457/app")
    cmd = "netstat -tunp | grep ESTABLISHED | grep -vE '127.0.0.1|::1|localhost' | head -20"
    result = hardax.applyFilters(out, cmd)
    assert "127.0.0.1" not in result
    assert "192.0.2.10" in result


def test_double_pipe_branch_is_not_treated_as_a_filter():
    cmd = "netstat -lntp | grep LISTEN || ss -lntp | grep -v ESTAB"
    stages = hardax.splitUnquotedPipes(hardax.splitUnquotedPipes(cmd, limit=1)[1])
    assert [s.strip() for s in stages] == ["grep LISTEN"]


def test_unmeasured_token_may_carry_detail():
    """A declaration must be able to say how far the probe got. The dalvik-cache
    check reports `UNMEASURED dirs_checked_clean enumeration_denied=82`, which
    tells the reader the directory modes WERE verified and only the file walk
    was blocked. Requiring the token to stand alone would throw that away."""
    assert hardax.isUnmeasured("UNMEASURED dirs_checked_clean enumeration_denied=82") == "UNMEASURED"
    assert hardax.isUnmeasured("NOT_OBSERVABLE /proc/config.gz absent") == "NOT_OBSERVABLE"
    assert hardax.isUnmeasured("UNMEASURED") == "UNMEASURED"
    # a value that merely starts with similar text is not a declaration
    assert hardax.isUnmeasured("UNMEASUREDX foo") == ""
    assert hardax.isUnmeasured("count=UNMEASURED") == ""


def test_binder_optional_checks_still_run_without_binder():
    """A check that carries a non-binder fallback must not be gated away.

    Several package and policy checks can answer from /data/system/packages.xml
    or device_policies.xml when the framework is unreachable. Gating them on the
    mere presence of `pm` in the command would discard a working probe.
    """
    dev = FakeDevice(default="ok")
    chk = make_check(command="pm list packages | grep x", safe_pattern="ok")
    chk["binder_optional"] = True
    rows, _ = hardax.runChecks(dev, [chk], capabilities={"binder": False})
    assert rows[0]["status"] == "SAFE"
    assert dev.calls, "a binder_optional check must still be executed"


def test_binder_required_checks_are_still_gated():
    dev = FakeDevice(default="ok")
    rows, _ = hardax.runChecks(
        dev, [make_check(command="pm list packages | grep x")],
        capabilities={"binder": False})
    assert rows[0]["status"] == "SKIPPED"
    assert dev.calls == []


# ── overlayfs mount-point awareness ──────────────────────────────────────────

import contextlib
import io
import re
import subprocess
import tempfile
import pathlib
import sys
from conftest import load_all_checks, REPO_ROOT


def _overlay_check(label):
    for c in load_all_checks():
        if c["label"] == label:
            return c
    raise AssertionError("check not found: " + label)


def _skip_without_posix_shell():
    """These helpers execute the check's real command against a real filesystem.

    On Windows `sh` can exist via Git Bash while path and permission semantics
    differ, so the commands run but produce meaningless results. Skip rather
    than assert on a platform the check was never written for.
    """
    import sys as _sys
    import shutil as _shutil
    if _sys.platform == "win32" or not _shutil.which("sh"):
        pytest.skip("needs a POSIX shell and filesystem semantics")


def _run_against(check, table, tmp_path):
    """Run a check's real command with /proc/mounts swapped for a fixture."""
    _skip_without_posix_shell()
    f = tmp_path / "mounts"
    f.write_text(table)
    cmd = check["command"].replace("cat /proc/mounts 2>/dev/null",
                                   "cat %s" % f)
    p = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    out = p.stdout.strip()
    return out, bool(re.search(check["safe_pattern"], out, re.M))


CONTAINER_TABLE = (
    "/dev/block/dm-15 /system_ext ext4 ro,seclabel 0 0\n"
    "/dev/block/dm-17 /vendor ext4 ro,seclabel 0 0\n"
    "overlay /data/rt/containers/a/overlay_rootfs overlay "
    "rw,lowerdir=/mnt/vendor/rt/containers/a/ro,"
    "upperdir=/data/rt/containers/a/overlay_rootfs,"
    "workdir=/data/rt/containers/a/work 0 0\n"
    "overlay /data/rt/containers/b/overlay_rootfs overlay rw,lowerdir=/x 0 0\n"
    "overlay /data/rt/containers/c/overlay_rootfs overlay rw,lowerdir=/x 0 0\n"
)

REMOUNT_TABLE = (
    "overlay /system overlay rw,lowerdir=/system,"
    "upperdir=/mnt/scratch/overlay/system/upper 0 0\n"
    "overlay /vendor overlay rw,lowerdir=/vendor 0 0\n"
    "/dev/block/by-name/userdata /mnt/scratch ext4 rw,seclabel 0 0\n"
)


def test_container_overlays_are_not_an_adb_remount(tmp_path):
    """Observed on an Android 13 device running containerised services: three
    overlay mounts under a container runtime's writable layer were
    reported CRITICAL as "adb remount active, dm-verity bypassed".

    The old command was `mount | grep -c '^overlay'`, which counts overlays
    anywhere and never looks at the mount point. Every firmware partition on
    that device was mounted ro and no overlay sat on one.
    """
    chk = _overlay_check("OverlayFS Active (adb remount)")
    out, safe = _run_against(chk, CONTAINER_TABLE, tmp_path)
    assert safe, out
    assert "firmware_overlays=0" in out
    assert "other_overlays=3" in out, "container overlays must still be counted"


def test_real_adb_remount_is_still_critical(tmp_path):
    """Narrowing the check must not blind it to the thing it exists to catch."""
    chk = _overlay_check("OverlayFS Active (adb remount)")
    out, safe = _run_against(chk, REMOUNT_TABLE, tmp_path)
    assert not safe, out
    assert "firmware_overlays=2" in out
    assert "/system" in out and "/vendor" in out, "must name the partitions"


def test_leftover_remount_scratch_is_caught(tmp_path):
    """A gap the bare count missed entirely: adb remount leaves /mnt/scratch
    behind. With no overlay currently mounted the old check scored count=0 and
    reported the device clean."""
    chk = _overlay_check("OverlayFS Active (adb remount)")
    table = ("/dev/block/by-name/userdata /mnt/scratch ext4 rw,seclabel 0 0\n"
             "/dev/block/dm-17 /vendor ext4 ro 0 0\n")
    out, safe = _run_against(chk, table, tmp_path)
    assert not safe, out
    assert "remount_scratch=[/mnt/scratch" in out


def test_toybox_on_type_mount_format_is_parsed(tmp_path):
    """`mount` prints "src on /mnt type fs (opts)" on some builds and
    "src /mnt fs opts" on others. Both must resolve to the same mount point."""
    chk = _overlay_check("OverlayFS Active (adb remount)")
    out, safe = _run_against(
        chk, "overlay on /vendor type overlay (rw,lowerdir=/vendor)\n", tmp_path)
    assert not safe, out
    assert "firmware_overlays=1" in out


def test_clean_device_reports_no_overlays(tmp_path):
    chk = _overlay_check("OverlayFS Active (adb remount)")
    out, safe = _run_against(chk, "/dev/block/dm-17 /vendor ext4 ro 0 0\n", tmp_path)
    assert safe, out
    assert "firmware_overlays=0 other_overlays=0" in out


def test_inventory_lists_where_each_overlay_sits(tmp_path):
    """The severity check reports counts; this one must preserve the paths so
    an analyst can confirm the classification instead of trusting it."""
    chk = _overlay_check("OverlayFS Mount Inventory")
    out, safe = _run_against(chk, CONTAINER_TABLE, tmp_path)
    assert safe, out
    assert out.count("overlay_at ") == 3
    assert "/data/rt/containers/a/overlay_rootfs" in out
    assert "count=3" in out


APEX_LOOP_TABLE = (
    "/dev/block/dm-17 /vendor ext4 ro,seclabel 0 0\n"
    "/dev/block/loop0 /apex/com.android.adbd@330000000 ext4 ro,seclabel 0 0\n"
    "/dev/block/loop1 /apex/com.android.art@330000000 ext4 ro,seclabel 0 0\n"
    "/dev/block/loop2 /apex/com.android.conscrypt@330000000 ext4 ro,seclabel 0 0\n"
)


def test_apex_loop_mounts_are_not_unexpected(tmp_path):
    """APEX Mainline modules are loop mounts on every Android 10+ device. The
    check's own description said "outside of APEX" but the command counted all
    of them, so widening its anchor would have fired on every modern device."""
    chk = _overlay_check("Unexpected Loop Device Mounts")
    out, safe = _run_against(chk, APEX_LOOP_TABLE, tmp_path)
    assert safe, out
    assert "apex_loop=3" in out, "APEX mounts must still be counted as evidence"


def test_side_loaded_loop_image_is_caught(tmp_path):
    """The original anchor was `^/dev/loop`, but Android names the source
    /dev/block/loopN, so the check matched nothing and reported every device
    clean regardless of what was loop-mounted."""
    chk = _overlay_check("Unexpected Loop Device Mounts")
    table = APEX_LOOP_TABLE + \
        "/dev/block/loop9 /data/local/tmp/rogue ext4 rw,seclabel 0 0\n"
    out, safe = _run_against(chk, table, tmp_path)
    assert not safe, out
    assert "non_apex_loop=1" in out
    assert "/data/local/tmp/rogue" in out, "must name the mount point"


def test_bare_dev_loop_source_is_still_matched(tmp_path):
    """Some builds report /dev/loopN rather than /dev/block/loopN."""
    chk = _overlay_check("Unexpected Loop Device Mounts")
    out, safe = _run_against(chk, "/dev/loop7 /mnt/hidden ext4 rw 0 0\n", tmp_path)
    assert not safe, out
    assert "/mnt/hidden" in out


# ── fstab encryption policy ──────────────────────────────────────────────────

def _run_fstab(tmp_path, files=None, dt_flags=None):
    """Run the fstab check with its search paths pointed at a fixture dir."""
    _skip_without_posix_shell()
    chk = _overlay_check("fstab Encryption Required")
    root = tmp_path / "etc"
    root.mkdir()
    for name, body in (files or {}).items():
        (root / name).write_text(body)
    dt = tmp_path / "dt_flags"
    if dt_flags is not None:
        dt.write_bytes(dt_flags.encode() + b"\x00")
    cmd = chk["command"]
    cmd = cmd.replace(
        "/vendor/etc/fstab.* /odm/etc/fstab.* /system/etc/fstab.* /etc/fstab* "
        "/first_stage_ramdisk/fstab.*", "%s/fstab.*" % root)
    cmd = cmd.replace(
        "/proc/device-tree/firmware/android/fstab/userdata/fsmgr_flags", str(dt))
    p = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    out = p.stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


FBE_LINE = ("/dev/block/by-name/userdata  /data  f2fs  noatime,nosuid,nodev  "
            "latemount,wait,formattable,fileencryption=aes-256-xts:aes-256-cts,"
            "metadata_encryption=aes-256-xts,quota\n")


def test_fbe_fstab_entry_is_safe(tmp_path):
    out, safe = _run_fstab(tmp_path, {"fstab.qcom": FBE_LINE})
    assert safe, out
    assert "data_encryption=fbe" in out and "metadata=yes" in out


def test_fstab_without_encryption_is_a_finding(tmp_path):
    line = ("/dev/block/by-name/userdata  /data  ext4  noatime,nosuid,nodev  "
            "wait,formattable,quota\n")
    out, safe = _run_fstab(tmp_path, {"fstab.qcom": line})
    assert not safe, out
    assert "data_encryption=none" in out


def test_unreadable_fstab_is_unmeasured_not_critical(tmp_path):
    """The old command was `[ -n "$D" ] && grep -c ...` with no else branch, so
    a device where no fstab is readable emitted nothing and, with
    empty_is_safe False, was reported CRITICAL "fstab must enforce encryption"
    without a single file having been read."""
    out, safe = _run_fstab(tmp_path)
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out
    rows, _ = hardax.runChecks(
        FakeDevice(default=out), [_overlay_check("fstab Encryption Required")])
    assert rows[0]["status"] == "VERIFY", "must not assert a finding it never measured"


def test_device_tree_fstab_is_read(tmp_path):
    """Many SoCs carry the fstab in the kernel device tree rather than a file.
    The old check searched three path globs only and saw nothing on those
    devices, which landed in the same false CRITICAL."""
    out, safe = _run_fstab(
        tmp_path,
        dt_flags="wait,slotselect,avb,fileencryption=aes-256-xts:aes-256-cts,"
                 "metadata_encryption=aes-256-xts")
    assert safe, out
    assert "device-tree" in out


def test_encryptable_alone_does_not_satisfy_the_requirement(tmp_path):
    """encryptable= permits encryption, it does not require it, so it must not
    score the same as forceencrypt."""
    line = ("/dev/block/by-name/userdata  /data  ext4  noatime  "
            "wait,encryptable=footer\n")
    out, safe = _run_fstab(tmp_path, {"fstab.qcom": line})
    assert not safe, out
    assert "data_encryption=encryptable_only" in out


def test_commented_fstab_line_is_ignored(tmp_path):
    out, safe = _run_fstab(tmp_path, {"fstab.qcom": "# " + FBE_LINE})
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED"


def test_legacy_fde_still_counts_as_encryption(tmp_path):
    line = ("/dev/block/bootdevice/by-name/userdata  /data  ext4  noatime  "
            "wait,forceencrypt=footer\n")
    out, safe = _run_fstab(tmp_path, {"fstab.qcom": line})
    assert safe, out
    assert "data_encryption=fde" in out


# ── summary counts must match the rows ───────────────────────────────────────

def test_summary_counts_match_the_row_statuses():
    """counts{} and the per-check statuses must not drift apart.

    The status and its counter were assigned independently in eight branches of
    runChecks. When the matched branch started reporting INFO for evidence
    collectors, the counter beneath it still incremented "safe", so a scan
    reported 367 SAFE while only 251 rows were actually SAFE. The summary line,
    the live dashboard and the analysis engine all read counts{}, so the whole
    report was wrong while every individual card was right.
    """
    import collections
    checks = [
        make_check(label="collector", safe_pattern=".", level="info"),
        make_check(label="real-pass", safe_pattern="^ok$", level="critical"),
        make_check(label="real-fail", safe_pattern="^never$", level="critical"),
        make_check(label="empty-safe", safe_pattern="^$", level="warning",
                   empty_is_safe=True, command="echo-nothing"),
    ]
    dev = FakeDevice(responses={"echo-nothing": ""}, default="ok")
    rows, counts = hardax.runChecks(dev, checks)
    actual = collections.Counter(r["status"].lower() for r in rows)
    for key, n in actual.items():
        assert counts.get(key, 0) == n, (
            "counts[%r]=%s but %d row(s) have that status: %s"
            % (key, counts.get(key), n,
               [(r["label"], r["status"]) for r in rows]))
    assert sum(counts.values()) == len(rows)


def test_evidence_collector_is_not_counted_as_a_pass():
    """A safe_pattern that matches any output is not a pass/fail rule."""
    dev = FakeDevice(default="anything at all")
    rows, counts = hardax.runChecks(
        dev, [make_check(label="c", safe_pattern=".", level="info")])
    assert rows[0]["status"] == "INFO"
    assert counts["safe"] == 0


# ── renamed su binaries ──────────────────────────────────────────────────────

SU_CHECK = "Renamed su Binary (su variants) and Their Permissions"


def _run_su_check(tmp_path, planted, denied=False):
    """Run the su-variant check against a fixture tree of executable dirs.

    planted maps a directory name to {filename: octal mode}.
    """
    _skip_without_posix_shell()
    import os
    chk = _overlay_check(SU_CHECK)
    dirs = []
    for d, files in planted.items():
        p = tmp_path / d
        p.mkdir()
        for name, mode in files.items():
            f = p / name
            f.write_text("")
            os.chmod(str(f), mode)
        dirs.append(str(p))
    unreadable = None
    if denied:
        unreadable = tmp_path / "denied"
        unreadable.mkdir()
        os.chmod(str(unreadable), 0o000)
        dirs.append(str(unreadable))
    cmd = chk["command"]
    real = cmd[cmd.index("for d in ") + 9: cmd.index("; do")]
    try:
        out = subprocess.run(["sh", "-c", cmd.replace(real, " ".join(dirs))],
                             capture_output=True, text=True).stdout.strip()
    finally:
        # restore the mode or pytest cannot remove its own tmp_path afterwards
        if unreadable is not None:
            os.chmod(str(unreadable), 0o755)
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_renamed_su_binary_is_detected_with_its_mode(tmp_path):
    """A root helper does not have to be called su. Checking only
    /system/bin/su and /system/xbin/su misses suX, su1, .su, daemonsu and the
    rest, which is the entire point of renaming it."""
    out, safe = _run_su_check(tmp_path, {
        "xbin": {"suX": 0o4755},
        "vendorbin": {"daemonsu": 0o6755},
        "datalocal": {"su1": 0o755},
    })
    assert not safe, out
    assert "su_variants=3" in out
    assert "setuid=2" in out, "setuid bit must be counted separately from presence"
    assert "suX=-rwsr-xr-x" in out, "mode must be reported alongside the path"


def test_binaries_merely_starting_with_su_are_not_flagged(tmp_path):
    """surfaceflinger, sulogin and suspend all begin with su and are legitimate.
    An over-broad pattern here would fire on every Android device."""
    out, safe = _run_su_check(tmp_path, {
        "bin": {"surfaceflinger": 0o755, "sulogin": 0o755,
                "suspend": 0o755, "sh": 0o755},
    })
    assert safe, out
    assert "su_variants=0" in out


def test_denied_directory_is_counted_not_treated_as_empty(tmp_path):
    out, safe = _run_su_check(tmp_path, {"xbin": {"suX": 0o4755}}, denied=True)
    assert not safe, out
    assert "denied_dirs=1" in out


def test_no_listable_directory_reports_unmeasured(tmp_path):
    out, safe = _run_su_check(tmp_path, {}, denied=True)
    assert hardax.isUnmeasured(out) == "UNMEASURED", out
    rows, _ = hardax.runChecks(FakeDevice(default=out), [_overlay_check(SU_CHECK)])
    assert rows[0]["status"] == "VERIFY"


def test_world_writable_su_variant_is_counted(tmp_path):
    out, _ = _run_su_check(tmp_path, {"xbin": {"su": 0o777}})
    assert "group_or_world_writable=1" in out, out


# ── unnecessary-binary detection (PCI-DSS 2.2.4 / NIST CM-7) ─────────────────

def _run_scan_check(label, tmp_path, planted, denied=False):
    """Run a path-scanning presence check against a fixture of executable dirs."""
    _skip_without_posix_shell()
    import os
    chk = _overlay_check(label)
    dirs = []
    if planted:
        d = tmp_path / "bin"
        d.mkdir()
        for name, mode in planted.items():
            f = d / name
            f.write_text("")
            os.chmod(str(f), mode)
        dirs.append(str(d))
    blocked = None
    if denied:
        blocked = tmp_path / "blocked"
        blocked.mkdir()
        os.chmod(str(blocked), 0o000)
        dirs.append(str(blocked))
    cmd = chk["command"]
    real = cmd[cmd.index("for d in ") + 9: cmd.index("; do")]
    try:
        out = subprocess.run(["sh", "-c", cmd.replace(real, " ".join(dirs))],
                             capture_output=True, text=True).stdout.strip()
    finally:
        if blocked is not None:
            os.chmod(str(blocked), 0o755)
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_factory_and_ftm_binaries_are_detected(tmp_path):
    """A Bluetooth FTM tool takes raw HCI opcodes and drives the controller
    directly, bypassing the framework entirely. Nothing else in the suite looks
    for this class of binary."""
    out, safe = _run_scan_check(
        "Factory, FTM and Diagnostic Test Binaries Present", tmp_path,
        {"bt_ftm_test": 0o755, "qttestservice": 0o755, "diag_mdlog": 0o755,
         "surfaceflinger": 0o755, "sh": 0o755})
    assert not safe, out
    assert "factory_test_binaries=3" in out
    assert "surfaceflinger" not in out


def test_dormant_offensive_binaries_are_detected(tmp_path):
    """Process and port checks only see these once they run. A staged
    frida-server or netcat sitting on disk is the pre-stage."""
    out, safe = _run_scan_check(
        "Network and Exfiltration Binaries Present on Disk", tmp_path,
        {"nc": 0o755, "socat": 0o755, "frida-server": 0o700, "logcat": 0o755})
    assert not safe, out
    assert "offensive_net_binaries=3" in out


def test_simpleperf_is_not_flagged_as_a_debugger(tmp_path):
    """simpleperf ships in AOSP; flagging it would fire on every device."""
    out, safe = _run_scan_check("System Debug Binaries", tmp_path,
                                {"simpleperf": 0o755, "sh": 0o755})
    assert safe, out
    assert "debug_binaries=0" in out


def test_debug_binaries_search_is_no_longer_two_fixed_paths(tmp_path):
    out, safe = _run_scan_check("System Debug Binaries", tmp_path,
                                {"gdbserver": 0o755, "ltrace": 0o755})
    assert not safe, out
    assert "debug_binaries=2" in out
    assert "=-rwx" in out, "mode must be reported per hit"


def test_nothing_found_but_directories_denied_is_not_clean(tmp_path):
    """The defect this whole class keeps reproducing: an empty result from a
    walk that could not read anything is not a pass."""
    out, safe = _run_scan_check(
        "Network and Exfiltration Binaries Present on Disk", tmp_path,
        {"sh": 0o755}, denied=True)
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


def test_suid_binary_is_now_a_finding_not_an_inventory(tmp_path):
    """AOSP ships zero setuid binaries. This was info level with safe_pattern
    '.', so it printed a list and could never raise a finding."""
    import os
    _skip_without_posix_shell()
    chk = _overlay_check("SUID Binaries")
    d = tmp_path / "sys"
    d.mkdir()
    for name, mode in (("plain", 0o755), ("suidbin", 0o4755)):
        f = d / name
        f.write_text("")
        os.chmod(str(f), mode)
    # The walk derives extra start points from /proc/mounts so that -xdev
    # cannot prune a nested mount. Point the static list at the fixture and
    # blank the derived list, so the test exercises the walk, not the host.
    cmd = chk["command"].replace(
        "/system /system/system_ext /system_ext /vendor /product /odm /oem"
        " /vendor_dlkm /system_dlkm /odm_dlkm /data", str(d))
    cmd = re.sub(r"N=\$\(cat /proc/mounts.*?head -120\);", 'N="";', cmd)
    assert str(d) in cmd and 'N="";' in cmd, "substitution anchors are stale"
    out = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True).stdout.strip()
    assert chk["level"] in ("high", "critical"), "must be failable, not info"
    assert not re.search(chk["safe_pattern"], out, re.M), out
    assert "suid_binaries=1" in out


# ── network security configuration inside installed APKs ────────────────────

def _fake_axml(names):
    """A compiled-AXML-shaped blob: element and attribute names as UTF-16LE.

    Real AXML keeps names in a UTF-16 string pool, which is why a plain
    `grep -a` finds nothing and `tr -d '\\0' | grep` finds them. Boolean
    attribute values are typed integers and never appear as strings, which is
    the hard limit on what a device shell can determine.
    """
    out = b"\x03\x00\x08\x00"
    for n in names:
        out += n.encode("utf-16-le") + b"\x00\x00"
    return out


def _apk(path, xml_files):
    import zipfile
    with zipfile.ZipFile(str(path), "w") as z:
        for name, names in xml_files.items():
            z.writestr("res/xml/" + name, _fake_axml(names))


def _run_apk_check(label, tmp_path, apks):
    _skip_without_posix_shell()
    import shutil
    if not shutil.which("unzip"):
        pytest.skip("unzip not available on this host")
    chk = _overlay_check(label)
    root = tmp_path / "app"
    root.mkdir()
    for pkg, xmls in apks.items():
        d = root / pkg
        d.mkdir()
        _apk(d / "base.apk", xmls)
    cmd = chk["command"].replace(
        "/data/app/*/*/base.apk /data/app/*/base.apk",
        "%s/*/base.apk" % root).replace("ls /data/app ", "ls %s " % root)
    out = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


NSC_DEBUG = {"nsc.xml": ["network-security-config", "base-config",
                         "trust-anchors", "debug-overrides", "certificates"]}
NSC_PINS = {"nsc.xml": ["network-security-config", "domain-config", "domain",
                        "trust-anchors", "overridePins", "pin-set"]}
NSC_CLEAN = {"nsc.xml": ["network-security-config", "base-config",
                         "trust-anchors", "certificates", "system"]}


def test_debug_overrides_in_a_shipping_apk_is_detected(tmp_path):
    out, safe = _run_apk_check(
        "Installed APK Ships debug-overrides in Its Network Security Config",
        tmp_path, {"com.a": NSC_DEBUG, "com.b": NSC_CLEAN})
    assert not safe, out
    assert "apks_with_debug_overrides=1" in out


def test_override_pins_declaration_is_detected(tmp_path):
    out, safe = _run_apk_check(
        "Installed APK Declares overridePins in Its Network Security Config",
        tmp_path, {"com.a": NSC_PINS, "com.b": NSC_CLEAN})
    assert not safe, out
    assert "apks_with_override_pins=1" in out


@pytest.mark.parametrize("label", [
    "Installed APK Ships debug-overrides in Its Network Security Config",
    "Installed APK Declares overridePins in Its Network Security Config",
])
def test_clean_configs_do_not_fire(label, tmp_path):
    out, safe = _run_apk_check(label, tmp_path, {"com.b": NSC_CLEAN})
    assert safe, (label, out)


def test_nsc_inventory_counts_apps_with_a_config(tmp_path):
    out, safe = _run_apk_check(
        "Installed APKs Shipping a Network Security Configuration",
        tmp_path, {"com.a": NSC_DEBUG, "com.b": NSC_CLEAN, "com.c": NSC_PINS})
    assert "apks_with_nsc=3" in out, out


def test_dead_network_security_config_find_is_gone():
    """The old command searched the filesystem for network_security_config.xml.
    That file is compiled into the APK under res/xml and never exists on disk,
    so it returned empty on every device ever scanned."""
    chk = _overlay_check("Network Security Config Files (sample)")
    assert "-name 'network_security_config.xml'" not in chk["command"]
    assert "unzip_available" in chk["command"]


# ── verified boot signing key ────────────────────────────────────────────────

AVB_PATH_GLOB = ("for p in /dev/block/by-name/vbmeta$S "
                 "/dev/block/bootdevice/by-name/vbmeta$S "
                 "/dev/block/by-name/vbmeta /dev/block/bootdevice/by-name/vbmeta "
                 "/dev/block/platform/*/by-name/vbmeta$S "
                 "/dev/block/platform/*/by-name/vbmeta; do")


def _avb_image(path, algorithm_type, signature_size, key_bits=None):
    """A vbmeta image with a real AVB public key blob in its aux block.

    The zeros matter: `od` collapses repeated identical lines to "*" unless
    -v is passed, which silently truncated the hex dump and made the parse
    return nothing. A real vbmeta.img happened to have varied bytes and hid it.

    Layout verified against a real vbmeta.img. Header: magic "AVB0" at 0,
    authentication_data_block_size u64 at 12, auxiliary_data_block_size u64 at
    20, algorithm_type u32 at 28, signature_offset/size u64 at 48/56,
    public_key_offset/size u64 at 64/72. The aux block holds the public key,
    an AvbRSAPublicKeyHeader whose key_num_bits is a big-endian u32 at its
    offset 0, followed by the modulus and rr.

    key_bits defaults to signature_size * 8, which is the relationship RSA
    guarantees. Passing it explicitly builds an image whose key and signature
    length disagree, which is what the MISMATCH branch exists to catch.
    """
    import struct
    if key_bits is None:
        key_bits = signature_size * 8
    if signature_size:
        pk = (struct.pack(">II", key_bits, 0x12345678)
              + b"\x11" * (key_bits // 8) + b"\x22" * (key_bits // 8))
    else:
        pk = b""                                  # unsigned: no key at all
    auth = 32 + signature_size                    # hash then signature
    b = bytearray(256)
    b[0:4] = b"AVB0"
    struct.pack_into(">II", b, 4, 1, 0)           # required libavb 1.0
    struct.pack_into(">Q", b, 12, auth)
    struct.pack_into(">Q", b, 20, len(pk))
    struct.pack_into(">I", b, 28, algorithm_type)
    struct.pack_into(">QQ", b, 48, 32, signature_size)
    struct.pack_into(">QQ", b, 64, 0, len(pk))
    b[176:189] = b"avbtool 1.1.0"
    path.write_bytes(bytes(b) + b"\x00" * auth + pk + b"\x00" * 2048)
    return str(path)


def _run_avb(label, tmp_path, img=None, raw=None):
    _skip_without_posix_shell()
    chk = _overlay_check(label)
    if raw is not None:
        p = tmp_path / "vbmeta.img"
        p.write_bytes(raw)
        img = str(p)
    cmd = chk["command"].replace(AVB_PATH_GLOB, "for p in %s; do" % (img or "/nonexistent"))
    out = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


SIGNED_CHECK = "vbmeta Is Cryptographically Signed"
KEY_CHECK = "Verified Boot Signing Key Strength"


def test_unsigned_vbmeta_is_detected(tmp_path):
    """AVB permits algorithm_type NONE: a vbmeta with no signature at all.
    The bootloader still reports a verified boot state and the device still
    looks locked, so no property-based check sees this."""
    img = _avb_image(tmp_path / "u.img", 0, 0)
    out, safe = _run_avb(SIGNED_CHECK, tmp_path, img)
    assert not safe, out
    assert "vbmeta_signed=no" in out


def test_signed_vbmeta_passes(tmp_path):
    img = _avb_image(tmp_path / "s.img", 2, 512)      # SHA256_RSA4096
    out, safe = _run_avb(SIGNED_CHECK, tmp_path, img)
    assert safe, out
    assert "alg=SHA256_RSA4096" in out and "key_bits=4096" in out


def test_rsa2048_signing_key_is_flagged(tmp_path):
    img = _avb_image(tmp_path / "w.img", 1, 256)      # SHA256_RSA2048
    out, safe = _run_avb(KEY_CHECK, tmp_path, img)
    assert not safe, out
    assert "avb_key=WEAK" in out and "key_bits=2048" in out


def test_rsa4096_and_rsa8192_pass(tmp_path):
    for n, (alg, sz, bits) in enumerate([(2, 512, 4096), (3, 1024, 8192), (5, 512, 4096)]):
        img = _avb_image(tmp_path / ("ok%d.img" % n), alg, sz)
        out, safe = _run_avb(KEY_CHECK, tmp_path, img)
        assert safe, out
        assert "key_bits=%d" % bits in out


def test_key_strength_defers_to_the_signing_check_when_unsigned(tmp_path):
    """One defect must not produce two findings. An unsigned image is the
    signing check's to report, so the strength check stands down."""
    img = _avb_image(tmp_path / "u.img", 0, 0)
    out, _ = _run_avb(KEY_CHECK, tmp_path, img)
    assert hardax.isUnmeasured(out) == "NOT_APPLICABLE", out
    rows, _ = hardax.runChecks(FakeDevice(default=out), [_overlay_check(KEY_CHECK)])
    assert rows[0]["status"] == "VERIFY"


def test_non_avb_or_unreadable_partition_is_unmeasured(tmp_path):
    out, safe = _run_avb(SIGNED_CHECK, tmp_path, raw=b"\x00" * 80)
    assert not safe
    assert hardax.isUnmeasured(out) == "UNMEASURED", out
    out, safe = _run_avb(SIGNED_CHECK, tmp_path, img="/nonexistent/vbmeta")
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


# --------------------------------------------------------------------------
# Verified boot hash tree digest algorithm (BOOT-VERITYHASH-001)
# --------------------------------------------------------------------------

VERITY_HASH_CHECK = "Verified Boot Hash Tree Digest Algorithm"


def _hashtree_descriptor(algo, partition):
    """One AvbHashtreeDescriptor, big-endian, per libavb.

    Field order: tag u64=1, num_bytes_following u64, dm_verity_version u32,
    image_size u64, tree_offset u64, tree_size u64, data_block_size u32,
    hash_block_size u32, fec_num_roots u32, fec_offset u64, fec_size u64,
    hash_algorithm[32] at offset 88, then the name and digest lengths.

    hash_algorithm is a null-padded ASCII string, which is the only reason a
    device shell can recover it at all: nothing here is ASN.1.
    """
    import struct
    d = bytearray(176)
    struct.pack_into(">QQ", d, 0, 1, 168)
    struct.pack_into(">I", d, 16, 1)
    d[88:88 + len(algo)] = algo.encode()
    struct.pack_into(">III", d, 120, len(partition), 32, 32)
    return bytes(d) + partition.encode() + b"\x00" * 64


def _vbmeta_with_descriptors(path, descriptors):
    """A vbmeta image whose aux block holds the given descriptors.

    The trailing zeros are deliberate: a real vbmeta partition is mostly empty
    after the aux block, and the hash algorithm has to survive being read out
    of that.
    """
    import struct
    aux = b"".join(descriptors) + b"\xde\xad" * 256
    h = bytearray(256)
    h[0:4] = b"AVB0"
    struct.pack_into(">II", h, 4, 1, 0)
    struct.pack_into(">Q", h, 20, len(aux))
    struct.pack_into(">I", h, 28, 2)
    struct.pack_into(">QQ", h, 128, 0, sum(len(d) for d in descriptors))
    h[176:189] = b"avbtool 1.1.0"
    path.write_bytes(bytes(h) + aux + b"\x00" * 4096)
    return path


def _run_verity_hash(tmp_path, image=None):
    """Run the real command with /dev/block rerooted under tmp_path."""
    _skip_without_posix_shell()
    chk = _overlay_check(VERITY_HASH_CHECK)
    root = tmp_path / "root"
    (root / "dev" / "block" / "by-name").mkdir(parents=True, exist_ok=True)
    if image is not None:
        shutil.copyfile(str(image), str(root / "dev" / "block" / "by-name" / "vbmeta"))
    cmd = chk["command"].replace("/dev/block/", str(root) + "/dev/block/")
    out = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_sha256_hashtree_reads_clean(tmp_path):
    img = _vbmeta_with_descriptors(tmp_path / "ok.img", [
        _hashtree_descriptor("sha256", "system"),
        _hashtree_descriptor("sha256", "vendor"),
    ])
    out, safe = _run_verity_hash(tmp_path, img)
    assert safe, out
    assert "algs=sha256" in out, out


def test_sha1_hashtree_is_detected(tmp_path):
    """dm-verity is on and every other verity check passes; the digest is
    still SHA-1. One weak partition among strong ones has to surface."""
    img = _vbmeta_with_descriptors(tmp_path / "weak.img", [
        _hashtree_descriptor("sha1", "system"),
        _hashtree_descriptor("sha256", "vendor"),
    ])
    out, safe = _run_verity_hash(tmp_path, img)
    assert not safe, out
    assert out.startswith("verity_hash=WEAK"), out
    assert "sha1" in out and "sha256" in out, out


def test_vbmeta_with_no_hash_descriptors_is_unmeasured(tmp_path):
    """A top-level vbmeta holding only chain descriptors names no algorithm of
    its own. That is an unanswered question, not a clean result."""
    img = _vbmeta_with_descriptors(tmp_path / "chain.img", [])
    out, safe = _run_verity_hash(tmp_path, img)
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out
    assert "vbmeta_images=1" in out, out


def test_no_readable_vbmeta_is_unmeasured_not_clean(tmp_path):
    """The whole defect class this suite guards against: a probe that reads
    nothing must not report the device as safe."""
    out, safe = _run_verity_hash(tmp_path, None)
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


def test_non_avb_partition_does_not_count_as_an_image(tmp_path):
    """The AVB0 magic gates every byte read after it, so a partition that is
    readable but is not an AVB image cannot contribute a stray token."""
    p = tmp_path / "junk.img"
    p.write_bytes(b"sha1" + b"\x00" * 4096)
    out, safe = _run_verity_hash(tmp_path, p)
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out
    assert "no readable vbmeta" in out, out


# --------------------------------------------------------------------------
# Userdata contents encryption cipher (STOR-FBECIPHER-001)
#
# Scope is contents_mode only. The first version of this check also scored
# filenames_mode, which "Userdata Filenames Encryption Cipher" already scores, so an
# Adiantum device produced two findings for one condition and an hctr2 device
# got two checks disagreeing. test_contents_and_filenames_are_scored_once
# pins the split.
# --------------------------------------------------------------------------

FBE_CIPHER_CHECK = "Userdata Contents Encryption Cipher"


def _run_fbe(tmp_path, props=None):
    """Run the real command with getprop stubbed to the given properties.

    props=None stands in for a shell where getprop is denied or absent.
    """
    _skip_without_posix_shell()
    chk = _overlay_check(FBE_CIPHER_CHECK)
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    if props is None:
        # getprop present but answering nothing and failing, which is what a
        # denied or non-Android shell looks like. Stubbed rather than left to
        # the host's PATH so the result does not depend on the test machine.
        lines = ['#!/bin/sh', 'exit 1', '']
    else:
        lines = ['#!/bin/sh', 'case "$1" in']
        for k, v in props.items():
            lines.append('%s) echo "%s";;' % (k, v))
        lines += ['*) echo "";;', 'esac', '']
    stub = bindir / "getprop"
    stub.write_text("\n".join(lines))
    stub.chmod(0o755)
    # Prepend, never replace: replacing PATH loses `sh` itself.
    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""))
    out = subprocess.run(["sh", "-c", chk["command"]], capture_output=True,
                         text=True, env=env).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_unset_cipher_properties_report_the_aosp_default(tmp_path):
    """Unset does not mean unknown here: vold falls back to aes-256-xts. The
    output has to say the verdict rests on a default, not a measurement."""
    out, safe = _run_fbe(tmp_path, {"ro.crypto.type": "file",
                                    "ro.build.version.sdk": "34"})
    assert safe, out
    assert "aosp-default" in out, out


def test_explicit_strong_cipher_reads_clean(tmp_path):
    out, safe = _run_fbe(tmp_path, {
        "ro.crypto.type": "file",
        "ro.crypto.volume.contents_mode": "aes-256-xts",
        "ro.crypto.volume.filenames_mode": "aes-256-cts",
        "ro.build.version.sdk": "34"})
    assert safe, out
    assert "aosp-default" not in out, out


def test_filenames_mode_never_changes_this_verdict(tmp_path):
    """filenames_mode is context here, not a scored field. aes-256-hctr2 is a
    valid modern mode; this check must not score it either way, or the two
    could disagree on the same device."""
    for fm in ("aes-256-cts", "aes-256-hctr2", "adiantum", "something-odd"):
        out, safe = _run_fbe(tmp_path, {
            "ro.crypto.type": "file",
            "ro.crypto.volume.contents_mode": "aes-256-xts",
            "ro.crypto.volume.filenames_mode": fm,
            "ro.build.version.sdk": "34"})
        assert safe, (fm, out)
        assert "filenames_mode_context=%s" % fm in out, out


def test_weak_contents_cipher_is_caught(tmp_path):
    """The device reports state=encrypted and type=file and every other
    storage check passes. Only the contents mode shows the weakness."""
    out, safe = _run_fbe(tmp_path, {
        "ro.crypto.type": "file",
        "ro.crypto.volume.contents_mode": "aes-128-cbc",
        "ro.build.version.sdk": "34"})
    assert not safe, out
    assert out.startswith("fbe_contents=UNEXPECTED"), out


def test_adiantum_is_named_in_evidence_but_is_not_a_finding(tmp_path):
    """Adiantum is sanctioned where the SoC has no AES acceleration. It is a
    tradeoff to record, not a misconfiguration, so it gets its own token in
    the evidence and does not become a finding. It must not become one here
    either, because Adiantum sets both modes and the filenames check already
    reports it, which is how this check first produced a duplicate."""
    out, safe = _run_fbe(tmp_path, {
        "ro.crypto.type": "file",
        "ro.crypto.volume.contents_mode": "adiantum",
        "ro.crypto.volume.filenames_mode": "adiantum",
        "ro.build.version.sdk": "34"})
    assert safe, out
    assert out.startswith("fbe_contents=ADIANTUM"), out
    assert "contents_mode=adiantum" in out, out


def test_full_disk_encryption_is_not_applicable(tmp_path):
    """FDE has no per-volume cipher. Reporting a finding here would double up
    with the encryption-type check on the same legacy device."""
    out, safe = _run_fbe(tmp_path, {"ro.crypto.type": "block",
                                    "ro.build.version.sdk": "28"})
    assert not safe, out
    assert hardax.isUnmeasured(out) == "NOT_APPLICABLE", out


def test_getprop_that_does_not_answer_is_unmeasured(tmp_path):
    out, safe = _run_fbe(tmp_path, None)
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


def test_crypto_type_unset_is_unmeasured(tmp_path):
    out, safe = _run_fbe(tmp_path, {"ro.build.version.sdk": "34"})
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


def test_each_cipher_check_depends_on_exactly_one_property(tmp_path):
    """Neither cipher property may drive both checks.

    The first version of this check scored filenames_mode as well, which the
    filenames cipher check already scores, so an Adiantum device got
    two findings for one condition. The invariant that prevents it is not
    "the two never fire together": contents and filenames are independent
    settings and can genuinely both be wrong. It is that each verdict is a
    function of one property alone, so no single value is scored twice.
    """
    _skip_without_posix_shell()
    other = _overlay_check("Userdata Filenames Encryption Cipher")
    CONTENTS = ("aes-256-xts", "adiantum", "aes-128-cbc", "")
    FILENAMES = ("aes-256-cts", "aes-256-hctr2", "adiantum", "")

    def verdicts(contents, filenames):
        props = {"ro.crypto.type": "file", "ro.build.version.sdk": "34"}
        if contents:
            props["ro.crypto.volume.contents_mode"] = contents
        if filenames:
            props["ro.crypto.volume.filenames_mode"] = filenames
        _, mine = _run_fbe(tmp_path, props)
        env = dict(os.environ, PATH=str(tmp_path / "bin") + os.pathsep
                   + os.environ.get("PATH", ""))
        out = subprocess.run(["sh", "-c", other["command"]], capture_output=True,
                             text=True, env=env).stdout.strip()
        return mine, bool(re.search(other["safe_pattern"], out, re.M))

    # This check's verdict must be constant across every filenames value.
    for contents in CONTENTS:
        seen = {verdicts(contents, f)[0] for f in FILENAMES}
        assert len(seen) == 1, (
            "contents=%r gives different verdicts depending on filenames_mode: %s"
            % (contents, seen))

    # The filenames check's verdict must be constant across every contents value.
    for filenames in FILENAMES:
        seen = {verdicts(c, filenames)[1] for c in CONTENTS}
        assert len(seen) == 1, (
            "filenames=%r gives different verdicts depending on contents_mode: %s"
            % (filenames, seen))


def test_key_size_comes_from_the_key_not_the_signature(tmp_path):
    """The reported size must be key_num_bits from the public key blob.

    The first version of this check computed signature_size * 8, which is an
    inference from the signature rather than a reading of the key. This image
    carries a 2048-bit key with a header claiming a 4096-bit signature: the
    old arithmetic would call it strong.
    """
    img = _avb_image(tmp_path / "lie.img", 2, 512, key_bits=2048)
    out, safe = _run_avb(KEY_CHECK, tmp_path, img)
    assert not safe, out
    assert "avb_key=MISMATCH" in out, out
    assert "key_bits=2048" in out and "sig_bits=4096" in out, out


def test_both_key_and_signature_sizes_are_reported(tmp_path):
    """A verdict the reader can check needs both numbers on the row."""
    img = _avb_image(tmp_path / "ok.img", 2, 512)
    out, safe = _run_avb(KEY_CHECK, tmp_path, img)
    assert safe, out
    assert "key_bits=4096" in out and "sig_bits=4096" in out, out


def test_signed_header_with_no_public_key_is_unmeasured(tmp_path):
    """algorithm_type says signed but public_key_size is 0. There is no key to
    measure, so the honest answer is unmeasured rather than a strength call."""
    import struct
    b = bytearray(256)
    b[0:4] = b"AVB0"
    struct.pack_into(">II", b, 4, 1, 0)
    struct.pack_into(">Q", b, 12, 544)
    struct.pack_into(">I", b, 28, 2)              # claims SHA256_RSA4096
    struct.pack_into(">QQ", b, 48, 32, 512)
    struct.pack_into(">QQ", b, 64, 0, 0)          # but no public key
    out, safe = _run_avb(KEY_CHECK, tmp_path, raw=bytes(b) + b"\x00" * 1024)
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out
    assert "public_key_size is 0" in out, out


# --------------------------------------------------------------------------
# v1-only APK signatures (APP-SIGV1ONLY-001)
# --------------------------------------------------------------------------

SIGV1_CHECK = "Packages Without a v2 or Newer APK Signature"
_APK_SIG_MAGIC = b"APK Sig Block 42"


def _sig_apk(path, v2=False):
    """A minimal APK, optionally carrying a real APK Signing Block.

    The block sits between the last local file entry and the central
    directory: an 8-byte length, the payload, the same length again, then the
    16-byte magic, whose final byte is the one immediately before the central
    directory. Inserting it shifts the directory, so the offset in the End of
    Central Directory record has to be rewritten or the archive is corrupt and
    the check counts it unparsed rather than signed.
    """
    import io
    import struct
    import zipfile
    buf = io.BytesIO()
    z = zipfile.ZipFile(buf, "w")
    z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 200)
    z.writestr("classes.dex", b"dex\n035\x00" + b"\x41" * 2000)
    z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
    z.writestr("META-INF/CERT.SF", "Signature-Version: 1.0\n")
    z.writestr("META-INF/CERT.RSA", b"\x30\x82" + b"\x00" * 800)
    z.close()
    data = bytearray(buf.getvalue())
    if v2:
        eocd = data.rfind(b"PK\x05\x06")
        cd = struct.unpack_from("<I", data, eocd + 16)[0]
        payload = b"\x55" * 256
        blocklen = len(payload) + 8 + len(_APK_SIG_MAGIC)
        block = (struct.pack("<Q", blocklen) + payload
                 + struct.pack("<Q", blocklen) + _APK_SIG_MAGIC)
        data = bytearray(bytes(data[:cd]) + block + bytes(data[cd:]))
        eocd = data.rfind(b"PK\x05\x06")
        struct.pack_into("<I", data, eocd + 16, cd + len(block))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(data))
    return path


def _run_sigv1(tmp_path, specs):
    """specs: list of (name, v2). Builds a fake app tree and runs the check."""
    _skip_without_posix_shell()
    chk = _overlay_check(SIGV1_CHECK)
    root = tmp_path / "root"
    (root / "data" / "app").mkdir(parents=True, exist_ok=True)
    for name, v2 in specs:
        _sig_apk(root / "data" / "app" / name / "base.apk", v2=v2)
    cmd = chk["command"].replace('"/data/app ', '"%s/data/app ' % root)
    for p in ("/system/app", "/system/priv-app", "/vendor/app",
              "/product/app", "/system_ext/app"):
        cmd = cmd.replace(p, str(root) + p)
    out = subprocess.run(["sh", "-c", cmd], capture_output=True,
                         text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_v2_signed_packages_read_clean(tmp_path):
    out, safe = _run_sigv1(tmp_path, [("a", True), ("b", True)])
    assert safe, out
    assert "v1_only=0 v2plus=2" in out, out


def test_v1_only_package_is_caught_among_v2_ones(tmp_path):
    """Janus (CVE-2017-13156) needs v1 as the only scheme. One legacy package
    in a fleet of correctly signed ones has to surface, and be named."""
    out, safe = _run_sigv1(tmp_path, [("modern", True), ("legacy", False)])
    assert not safe, out
    assert "v1_only=1 v2plus=1" in out, out
    assert "legacy" in out, out


def test_signing_block_is_located_structurally_not_searched(tmp_path):
    """The magic is matched at the 16 bytes before the central directory, not
    found by scanning. A copy of the magic elsewhere in the archive must not
    make a v1-only package look signed: GNU and busybox grep disagree on
    binary input, which is why a byte search was rejected.
    """
    out, safe = _run_sigv1(tmp_path, [("decoy", False)])
    assert not safe, out
    p = tmp_path / "root" / "data" / "app" / "decoy" / "base.apk"
    # Plant the magic inside a stored entry, away from the directory edge.
    import io
    import zipfile
    buf = io.BytesIO()
    z = zipfile.ZipFile(buf, "w")
    z.writestr("assets/decoy.bin", _APK_SIG_MAGIC * 4)
    z.writestr("META-INF/CERT.SF", "Signature-Version: 1.0\n")
    z.close()
    p.write_bytes(buf.getvalue())
    out, safe = _run_sigv1(tmp_path, [])
    assert not safe, out
    assert "v1_only=1" in out or hardax.isUnmeasured(out), out


def test_zip_comment_counts_as_unparsed_not_signed(tmp_path):
    """A trailing comment moves the End of Central Directory record, so the
    fixed-offset read no longer lands on it. That must be reported as unparsed
    rather than guessed either way."""
    out, _ = _run_sigv1(tmp_path, [("c", True)])
    p = tmp_path / "root" / "data" / "app" / "c" / "base.apk"
    p.write_bytes(p.read_bytes() + b"trailing comment bytes")
    out, safe = _run_sigv1(tmp_path, [])
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


def test_no_readable_apk_is_unmeasured_not_zero(tmp_path):
    """The false-clean case: nothing parsed must not report v1_only=0."""
    out, safe = _run_sigv1(tmp_path, [])
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


# --------------------------------------------------------------------------
# Legacy targetSdkVersion (APP-TARGETSDK-001)
# --------------------------------------------------------------------------

TARGETSDK_CHECK = "Packages Targeting an SDK Below the Cleartext Default"


def _run_targetsdk(dumpsys_output, tmp_path=None):
    """Run the real command with the dumpsys invocation swapped for a fixture.

    The check pipes dumpsys straight into awk rather than capturing it into a
    shell variable, because Android's sh refuses a printf argument the size of
    a 100k-line package dump. The stub therefore replaces the command, not a
    variable assignment.
    """
    _skip_without_posix_shell()
    chk = _overlay_check(TARGETSDK_CHECK)
    d = tmp_path or pathlib.Path(tempfile.mkdtemp())
    f = pathlib.Path(d) / "pkgdump"
    f.write_text(dumpsys_output + "\n")
    cmd = chk["command"].replace("dumpsys package packages 2>/dev/null",
                                 "cat %s" % f)
    assert "cat %s" % f in cmd, "the dumpsys invocation was not substituted"
    out = subprocess.run(["sh", "-c", cmd], capture_output=True,
                         text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_all_modern_targets_read_clean():
    out, safe = _run_targetsdk("Package [a] targetSdk=34\nPackage [b] targetSdk=28")
    assert safe, out
    assert "legacy_targetsdk=0 of 2" in out, out


def test_package_below_the_cleartext_default_is_caught():
    """targetSdk under 28 gets cleartext permitted by default, so such a
    package can ship no network security config, satisfy the NSC checks, and
    still send plaintext."""
    out, safe = _run_targetsdk("Package [a] targetSdk=34\nPackage [b] targetSdk=22")
    assert not safe, out
    assert "legacy_targetsdk=1 of 2" in out, out
    assert "min_observed=22" in out, out


def test_exactly_28_is_not_a_finding():
    """The boundary is the point of the check: 28 is where the default flips."""
    out, safe = _run_targetsdk("Package [a] targetSdk=28")
    assert safe, out
    out, safe = _run_targetsdk("Package [a] targetSdk=27")
    assert not safe, out


def test_dead_binder_is_unmeasured_not_zero():
    out, safe = _run_targetsdk("")
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


def test_dumpsys_answering_without_values_is_unmeasured():
    """An answer with no targetSdk in it is not a fleet of zero legacy
    packages. Counting it as clean is the false-clean defect."""
    out, safe = _run_targetsdk("Packages:\n  nothing useful here\n")
    assert not safe, out
    assert hardax.isUnmeasured(out) == "UNMEASURED", out


def test_targetsdk_is_gated_rather_than_guessing_without_binder():
    """The value is a typed integer in the binary manifest, not a string in
    the pool, so there is no file-based fallback. Verified against a real APK:
    the attribute name is in the pool, no SDK level is. The check must be
    reported as not applicable rather than degrade to a guess.
    """
    chk = _overlay_check(TARGETSDK_CHECK)
    assert hardax.commandNeedsBinder(chk["command"])
    assert not chk.get("binder_optional", False)
    rows, _ = hardax.runChecks(
        FakeDevice(default=""), [chk], capabilities={"binder": False})
    assert rows[0]["status"] == "SKIPPED", rows[0]["status"]


# ---------------------------------------------------------------------------
# Kernel and USB attack-surface configuration checks (v6.4.0)
#
# These score a configuration lever rather than a patch level: whether a kernel
# subsystem or USB class driver is reachable at all. Each reads three
# independent sources (kernel config, loaded modules, module files on disk) so
# a device that merely autoloads the driver on first use is still reported.
#
# The harness builds a fake root and rewrites the absolute paths with the same
# reroot() the denied-device harness uses, so /proc, /sys, /vendor and /boot
# all resolve inside the fixture and the host's own kernel config can never
# answer for the device under test.
# ---------------------------------------------------------------------------

SURFACE_CHECKS = {
    "watch_queue":        "Kernel watch_queue Notification Surface",
    "ebt_snat":           "Bridge Netfilter ebtables Target Surface",
    "af_alg":             "AF_ALG Crypto User API Socket Surface",
    "ktls":               "Kernel TLS Offload Receive Path Surface",
    "uvc_driver":         "USB Video Class Driver Binding Surface",
    "usb_audio_driver":   "USB Audio Class Driver Binding Surface",
    "tipc":               "TIPC Cluster Protocol Surface",
}

MODULE_DIRS = ("vendor/lib/modules", "vendor_dlkm/lib/modules",
               "system/lib/modules", "system_dlkm/lib/modules",
               "odm/lib/modules", "lib/modules")


def _surface_root(tmp_path, name, config=None, modules=None, ondisk=None,
                  boot_config=None, protocols=None):
    """Build a fake device root for a surface check.

    config       text written to /proc/config.gz (gzipped), or None to omit it
    modules      text written to /proc/modules, or None to omit the file
    ondisk       list of module filenames to plant under a module directory
    boot_config  text written to /boot/config-$(uname -r), the fallback source
    """
    import gzip
    root = tmp_path / ("root_" + name)
    (root / "proc").mkdir(parents=True, exist_ok=True)
    if config is not None:
        with gzip.open(str(root / "proc" / "config.gz"), "wt") as fh:
            fh.write(config)
    if modules is not None:
        (root / "proc" / "modules").write_text(modules)
    if boot_config is not None:
        (root / "boot").mkdir(parents=True, exist_ok=True)
        kver = subprocess.run(["uname", "-r"], capture_output=True,
                              text=True).stdout.strip()
        (root / "boot" / ("config-" + kver)).write_text(boot_config)
    if protocols is not None:
        (root / "proc" / "net").mkdir(parents=True, exist_ok=True)
        (root / "proc" / "net" / "protocols").write_text(protocols)
    if ondisk:
        d = root / MODULE_DIRS[0]
        d.mkdir(parents=True, exist_ok=True)
        for fn in ondisk:
            (d / fn).write_text("")
    return root


def _run_surface(tmp_path, key, **kw):
    """Run a surface check against a fixture root; return (output, is_safe)."""
    _skip_without_posix_shell()
    sys.path.insert(0, os.path.join(REPO_ROOT, "tests"))
    from test_denied_device import reroot
    chk = _overlay_check(SURFACE_CHECKS[key])
    root = _surface_root(tmp_path, key, **kw)
    out = subprocess.run(["sh", "-c", reroot(chk["command"], str(root))],
                         capture_output=True, text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_every_surface_check_is_binder_free():
    """These run over files, so they must survive a transport with no binder."""
    for key, label in SURFACE_CHECKS.items():
        chk = _overlay_check(label)
        assert not hardax.commandNeedsBinder(chk["command"]), key


def test_watch_queue_enabled_in_config_is_a_finding(tmp_path):
    out, safe = _run_surface(tmp_path, "watch_queue",
                             config="CONFIG_WATCH_QUEUE=y\n")
    assert not safe, out
    assert "watch_queue=ENABLED" in out, out


def test_watch_queue_not_set_reads_clean(tmp_path):
    out, safe = _run_surface(tmp_path, "watch_queue",
                             config="# CONFIG_WATCH_QUEUE is not set\n")
    assert safe, out
    assert "watch_queue=DISABLED" in out, out


def test_watch_queue_without_readable_config_is_not_observable(tmp_path):
    """No kernel config source at all must not read as disabled."""
    out, _ = _run_surface(tmp_path, "watch_queue")
    assert out.startswith("NOT_OBSERVABLE"), out
    assert "NOT_OBSERVABLE" in hardax.UNMEASURED_TOKENS
    assert _status_for("watch_queue", out) == "VERIFY", out


def test_watch_queue_falls_back_to_boot_config(tmp_path):
    """A Linux target over SSH has no /proc/config.gz but does have /boot."""
    out, safe = _run_surface(tmp_path, "watch_queue",
                             boot_config="CONFIG_WATCH_QUEUE=y\n")
    assert not safe, out
    assert "watch_queue=ENABLED" in out, out


def _status_for(key, out):
    chk = _overlay_check(SURFACE_CHECKS[key])
    with contextlib.redirect_stdout(io.StringIO()):
        rows, _ = hardax.runChecks(
            FakeDevice(default=out), [chk],
            capabilities={"binder": True})
    return rows[0]["status"]


@pytest.mark.parametrize("key,module,ko,symbol", [
    ("ebt_snat", "ebt_snat", "ebt_snat.ko", "CONFIG_BRIDGE_EBT_SNAT"),
    ("af_alg", "algif_skcipher", "algif_skcipher.ko", "CONFIG_CRYPTO_USER_API"),
    ("ktls", "tls", "tls.ko", "CONFIG_TLS"),
    ("uvc_driver", "uvcvideo", "uvcvideo.ko", "CONFIG_USB_VIDEO_CLASS"),
    ("usb_audio_driver", "snd_usb_audio", "snd-usb-audio.ko",
     "CONFIG_SND_USB_AUDIO"),
    ("tipc", "tipc", "tipc.ko", "CONFIG_TIPC"),
])
def test_surface_detected_from_each_of_the_three_sources(tmp_path, key, module,
                                                         ko, symbol):
    """Loaded module, kernel config and on-disk module each prove reachability.

    A device that ships the module but has not loaded it yet is still
    reachable, because the kernel autoloads on first use. Reporting only the
    loaded set would call that device clean.
    """
    out, safe = _run_surface(tmp_path, key, modules=module + " 16384 0 - Live")
    assert not safe, out
    assert "basis=loaded" in out, out

    out, safe = _run_surface(tmp_path, key, config=symbol + "=m\n",
                             modules="")
    assert not safe, out
    assert "basis=module" in out, out

    out, safe = _run_surface(tmp_path, key, config="# %s is not set\n" % symbol,
                             modules="", ondisk=[ko])
    assert not safe, out
    assert "basis=ondisk" in out, out


@pytest.mark.parametrize("key,symbol", [
    ("ebt_snat", "CONFIG_BRIDGE_EBT_SNAT"),
    ("af_alg", "CONFIG_CRYPTO_USER_API"),
    ("ktls", "CONFIG_TLS"),
    ("uvc_driver", "CONFIG_USB_VIDEO_CLASS"),
    ("usb_audio_driver", "CONFIG_SND_USB_AUDIO"),
    ("tipc", "CONFIG_TIPC"),
])
def test_surface_absent_everywhere_reads_clean(tmp_path, key, symbol):
    out, safe = _run_surface(tmp_path, key,
                             config="# %s is not set\n" % symbol, modules="")
    assert safe, out
    assert "=DISABLED" in out, out


@pytest.mark.parametrize("key", sorted(set(SURFACE_CHECKS) - {"watch_queue"}))
def test_surface_with_nothing_readable_is_unmeasured(tmp_path, key):
    """Neither the config nor /proc/modules readable must not read as clean."""
    out, _ = _run_surface(tmp_path, key)
    assert out.startswith("UNMEASURED"), out
    assert _status_for(key, out) == "VERIFY", out


def test_ktls_does_not_match_config_tls_device(tmp_path):
    """CONFIG_TLS is matched exactly.

    CONFIG_TLS_DEVICE and CONFIG_TLS_TOE start with the same text. A prefix
    match would report kernel TLS enabled on a kernel that only has the
    offload stubs, which is a different subsystem.
    """
    out, safe = _run_surface(
        tmp_path, "ktls", modules="",
        config="CONFIG_TLS_DEVICE=y\nCONFIG_TLS_TOE=y\n"
               "# CONFIG_TLS is not set\n")
    assert safe, out
    assert "ktls=DISABLED" in out, out


def test_usb_audio_module_matches_both_filename_spellings(tmp_path):
    """The module file ships as snd-usb-audio.ko and the loaded name uses
    underscores. Matching only one spelling misses the other."""
    for ko in ("snd-usb-audio.ko", "snd_usb_audio.ko"):
        out, safe = _run_surface(
            tmp_path, "usb_audio_driver", modules="",
            config="# CONFIG_SND_USB_AUDIO is not set\n", ondisk=[ko])
        assert not safe, (ko, out)
        assert "basis=ondisk" in out, (ko, out)


def test_usb_driver_checks_are_independent_of_each_other(tmp_path):
    """The video and audio class drivers are configured separately, so one
    enabled must not make the other report enabled."""
    out, safe = _run_surface(
        tmp_path, "uvc_driver", modules="snd_usb_audio 16384 0 - Live",
        config="# CONFIG_USB_VIDEO_CLASS is not set\n")
    assert safe, out
    out, safe = _run_surface(
        tmp_path, "usb_audio_driver", modules="uvcvideo 16384 0 - Live",
        config="# CONFIG_SND_USB_AUDIO is not set\n")
    assert safe, out


def test_uvc_surface_is_not_the_video_node_inventory():
    """USB-UVCDRV-001 must not restate the existing node inventory check.

    'Video Capture Devices' lists the /dev/video nodes that exist now and is
    info level with a match-anything pattern, so it can never raise a finding.
    A device with no camera has no node yet still binds a hostile USB camera on
    attach, which is the property the new check scores.
    """
    node = _overlay_check("Video Capture Devices")
    drv = _overlay_check(SURFACE_CHECKS["uvc_driver"])
    assert node["safe_pattern"] in hardax.ALWAYS_MATCH_PATTERNS
    assert node["level"] == "info"
    assert drv["level"] in ("critical", "high", "warning", "medium")
    assert "/dev/video" in node["command"]
    assert "/dev/video" not in drv["command"]
    assert "USB_VIDEO_CLASS" in drv["command"]
    assert "USB_VIDEO_CLASS" not in node["command"]


# ---------------------------------------------------------------------------
# cgroup v1 release_agent
# ---------------------------------------------------------------------------

RELEASE_AGENT_CHECK = "cgroup v1 release_agent Exposure"


def _run_release_agent(tmp_path, agents=None, mode=0o644, cgroupfs=True):
    """agents: list of cgroup subdirectories to plant a release_agent in."""
    _skip_without_posix_shell()
    sys.path.insert(0, os.path.join(REPO_ROOT, "tests"))
    from test_denied_device import reroot
    chk = _overlay_check(RELEASE_AGENT_CHECK)
    root = tmp_path / ("ra_%s_%s" % (len(agents or []), mode))
    if cgroupfs:
        (root / "sys" / "fs" / "cgroup").mkdir(parents=True, exist_ok=True)
    for sub in (agents or []):
        d = root / "sys" / "fs" / "cgroup" / sub
        d.mkdir(parents=True, exist_ok=True)
        f = d / "release_agent"
        f.write_text("")
        os.chmod(str(f), mode)
    out = subprocess.run(["sh", "-c", reroot(chk["command"], str(root))],
                         capture_output=True, text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_cgroup_v2_only_has_no_release_agent(tmp_path):
    """A v2-only device answers clean without this check reading the version."""
    out, safe = _run_release_agent(tmp_path, agents=[])
    assert safe, out
    assert "release_agent=NONE" in out, out


def test_release_agent_present_root_only_is_reported(tmp_path):
    out, safe = _run_release_agent(tmp_path, agents=["memory"], mode=0o644)
    assert not safe, out
    assert "release_agent=PRESENT" in out, out


def test_world_writable_release_agent_is_reported(tmp_path):
    out, safe = _run_release_agent(tmp_path, agents=["memory"], mode=0o666)
    assert not safe, out
    assert "release_agent=WRITABLE" in out, out
    assert "world_writable" in out, out


def test_missing_cgroupfs_is_unmeasured_not_clean(tmp_path):
    out, _ = _run_release_agent(tmp_path, agents=[], cgroupfs=False)
    assert out.startswith("UNMEASURED"), out


def test_release_agent_and_cgroup_version_are_separate_properties():
    """One misconfiguration must not produce two findings.

    SYS-CGROUP-001 owns the cgroup version, the controller list and the
    world-writability of cgroup.procs. SYS-CGROUPRA-001 owns the release_agent
    file. Neither may read the other's property.
    """
    ra = _overlay_check(RELEASE_AGENT_CHECK)
    ver = _overlay_check("Control Group Hierarchy and Version")
    assert "release_agent" in ra["command"]
    assert "release_agent" not in ver["command"]
    assert "cgroup.procs" in ver["command"]
    assert "cgroup.procs" not in ra["command"]
    assert "cgroup.controllers" in ver["command"]
    assert "cgroup.controllers" not in ra["command"]


# ---------------------------------------------------------------------------
# TIPC (CVE-2026-52993, September 2026 bulletin, Kernel components / RCE)
# ---------------------------------------------------------------------------

def test_tipc_does_not_match_its_suboptions(tmp_path):
    """CONFIG_TIPC is matched exactly.

    CONFIG_TIPC_MEDIA_IB, CONFIG_TIPC_MEDIA_UDP, CONFIG_TIPC_CRYPTO and
    CONFIG_TIPC_DIAG are separate options that all begin with the same text. A
    prefix match would report the protocol enabled on a kernel that only has
    the suboption stubs, which is the same defect pinned for CONFIG_TLS.
    """
    out, safe = _run_surface(
        tmp_path, "tipc", modules="", protocols="protocol  size sockets\n",
        config="CONFIG_TIPC_MEDIA_IB=y\nCONFIG_TIPC_MEDIA_UDP=y\n"
               "CONFIG_TIPC_CRYPTO=y\nCONFIG_TIPC_DIAG=m\n"
               "# CONFIG_TIPC is not set\n")
    assert safe, out
    assert "tipc=DISABLED" in out, out


def test_tipc_detected_from_registered_protocol_list(tmp_path):
    """A fourth source the other surface checks do not have.

    A shell can be denied /proc/modules while /proc/net stays readable. A
    module already registered with the network stack is reachable whether or
    not the module list can be read, so the protocol list is consulted before
    falling back to the kernel config. The column-1 name was confirmed against
    the shipped module, which carries the literal string TIPC.
    """
    out, safe = _run_surface(
        tmp_path, "tipc",
        protocols=("protocol  size sockets  memory press maxhdr  slab module\n"
                   "TIPC       1024      2      -1   NI       0   yes  tipc\n"),
        config="# CONFIG_TIPC is not set\n")
    assert not safe, out
    assert "basis=protocols" in out, out


def test_tipc_clean_when_protocol_list_has_other_entries(tmp_path):
    """Another protocol registered must not read as TIPC registered."""
    out, safe = _run_surface(
        tmp_path, "tipc", modules="",
        protocols=("protocol  size sockets  memory press maxhdr  slab module\n"
                   "AF_VSOCK   1264      0      -1   NI       0   yes  vsock\n"
                   "RFCOMM      896      0      -1   NI       0   no   rfcomm\n"),
        config="# CONFIG_TIPC is not set\n")
    assert safe, out
    assert "tipc=DISABLED" in out, out


# ---------------------------------------------------------------------------
# Hypervisor guest-control node, and the widened GPU node list
#
# The hypervisor is the largest kernel cluster in the 2026 Android bulletins:
# 22 CVEs under pKVM / Protected Kernel-Based Virtual Machine plus 7 under
# MediaTek geniezone. Creating a guest is how an unprivileged process reaches
# hypervisor code, so the node permission is the lever.
# ---------------------------------------------------------------------------

HYP_CHECK = "Hypervisor Guest Control Node Permissions"
GPU_CHECK = "GPU Device Node Permissions"


def _run_nodes(tmp_path, label, nodes):
    """nodes: {name: octal mode} planted under <root>/dev."""
    _skip_without_posix_shell()
    sys.path.insert(0, os.path.join(REPO_ROOT, "tests"))
    from test_denied_device import reroot
    chk = _overlay_check(label)
    root = tmp_path / ("nodes_" + str(abs(hash(tuple(sorted(nodes.items()))))))
    (root / "dev" / "dri").mkdir(parents=True, exist_ok=True)
    for name, mode in nodes.items():
        p = root / "dev" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("")
        os.chmod(str(p), mode)
    out = subprocess.run(["sh", "-c", reroot(chk["command"], str(root))],
                         capture_output=True, text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


def test_no_hypervisor_node_reads_clean(tmp_path):
    out, safe = _run_nodes(tmp_path, HYP_CHECK, {})
    assert safe, out
    assert "hyp_node=NONE" in out, out


@pytest.mark.parametrize("node", ["kvm", "gzvm", "gunyah"])
def test_restricted_hypervisor_node_reads_clean(tmp_path, node):
    """The node existing is not the finding. Who can write it is."""
    out, safe = _run_nodes(tmp_path, HYP_CHECK, {node: 0o600})
    assert safe, out
    assert "hyp_node=RESTRICTED" in out, out


@pytest.mark.parametrize("node,mode", [
    ("kvm",  0o660),
    ("kvm",  0o666),
    ("kvm",  0o606),
    ("gzvm", 0o666),
])
def test_writable_hypervisor_node_is_reported_but_not_failed(tmp_path, node, mode):
    """The mode is reported for review. It must not be scored as a defect.

    The first version of this check failed on a world-writable guest-control
    node. That was wrong, and wrong on every stock device rather than at the
    margin: AOSP's own system/core/rootdir/ueventd.rc sets

        /dev/kvm                  0666   root       root

    because the Android Virtualization Framework is designed so that any app
    may ask to create a guest, with SELinux rather than the file mode deciding
    which domains may open the node. A check that fails on that reports a
    finding on every AVF-capable device, which is the fire-on-every-device
    defect this project treats as a bug in the check.

    The node and its mode are still printed, because which hypervisor a device
    exposes and who owns the node is real review material; the level is info
    so it cannot produce a finding.
    """
    out, safe = _run_nodes(tmp_path, HYP_CHECK, {node: mode})
    assert safe, out
    assert node in out, out
    assert _overlay_check(HYP_CHECK)["level"] == "info"


def test_hypervisor_node_mode_is_still_visible_in_the_report(tmp_path):
    """Demoting to info must not silently drop the evidence."""
    out, _ = _run_nodes(tmp_path, HYP_CHECK, {"kvm": 0o666})
    assert "-rw-rw-rw-" in out, out


def test_hypervisor_check_does_not_score_the_boot_properties():
    """BOOT-PKVM-001 owns ro.boot.hypervisor.*; this reports the node.

    The properties are printed here as context so the reader can tell a
    virtualization-enabled device from one where the node is vestigial, but the
    verdict must not depend on them or one configuration yields two findings.
    """
    hyp = _overlay_check(HYP_CHECK)
    pkvm = _overlay_check("Protected KVM / AVF Support (pKVM)")
    assert "ro.boot.hypervisor" in hyp["command"]
    assert "ro.boot.hypervisor" in pkvm["command"]
    assert hyp["level"] == "info"
    assert pkvm["level"] == "info"


def test_gpu_node_list_covers_every_major_vendor():
    """Imagination was missing, so a PowerVR device reported NO_GPU_NODE.

    PowerVR carried 46 CVEs across the 2026 Android bulletins, the largest
    vendor cluster after the framework. The node a given SoC exposes cannot be
    discovered from a property, so the list is a candidate set and a name that
    does not exist costs nothing because ls skips it.
    """
    cmd = _overlay_check(GPU_CHECK)["command"]
    for node in ("/dev/kgsl-3d0",       # Adreno
                 "/dev/mali0",          # Mali
                 "/dev/pvrsrvkm",       # Imagination PowerVR
                 "/dev/galcore",        # Vivante
                 "/dev/dri/card0",      # DRM primary
                 "/dev/dri/renderD128"):  # DRM render
        assert node in cmd, node


def test_gpu_node_check_reports_permissions_not_just_presence(tmp_path):
    out, _ = _run_nodes(tmp_path, GPU_CHECK, {"pvrsrvkm": 0o666})
    assert "pvrsrvkm" in out, out
    assert "rw" in out, out


# ---------------------------------------------------------------------------
# HID user-space nodes, IOMMU DMA translation, and the AOSP node mode baseline
#
# These three come out of the same pass over the 2026 bulletins, and all three
# rest on one primary source for what the platform's own defaults are:
# system/core/rootdir/ueventd.rc in AOSP, which publishes a mode, user and
# group for every node the platform creates. That file is what makes a node
# mode scoreable at all. It splits the nodes into two sets: ones AOSP makes
# world-writable on purpose because every app needs them (null, zero, ptmx,
# the binder family, /dev/dri/*, /dev/kvm, /dev/vhost-vsock), and ones it
# deliberately confines to a group. Only a departure from the second set is a
# finding.
# ---------------------------------------------------------------------------

HID_CHECK = "HID User-Space Device Node Permissions"
IOMMU_CHECK = "IOMMU DMA Translation Enforcement"
NODEBASE_CHECK = "AOSP Device Node Mode Baseline"

# Verbatim from AOSP system/core/rootdir/ueventd.rc. The modes this test suite
# asserts on are these, not a recollection of them.
AOSP_UEVENTD = {
    "/dev/uhid": 0o660, "/dev/uinput": 0o660, "/dev/hidraw*": 0o660,
    "/dev/input/*": 0o660, "/dev/snd/*": 0o660, "/dev/graphics/*": 0o660,
    "/dev/tun": 0o660, "/dev/ppp": 0o660, "/dev/rtc0": 0o640,
    "/dev/hw_random": 0o400, "/dev/dma_heap/system": 0o444,
    "/dev/bus/usb/*": 0o660, "/dev/tty0": 0o660,
    # world-writable in AOSP by design, so never a finding
    "/dev/kvm": 0o666, "/dev/vhost-vsock": 0o666, "/dev/dri/*": 0o666,
    "/dev/binder": 0o666, "/dev/null": 0o666,
}


def _run_cfg(tmp_path, label, config=None, cmdline=None, groups=None, tag=""):
    """Run a check against a root carrying a boot config, cmdline and groups."""
    _skip_without_posix_shell()
    import platform as _platform
    sys.path.insert(0, os.path.join(REPO_ROOT, "tests"))
    from test_denied_device import reroot
    chk = _overlay_check(label)
    root = tmp_path / ("cfg_" + (tag or str(abs(hash((config, cmdline, groups))))))
    root.mkdir(parents=True, exist_ok=True)
    if config is not None:
        (root / "boot").mkdir(parents=True, exist_ok=True)
        (root / "boot" / ("config-" + _platform.release())).write_text(config)
    if cmdline is not None:
        (root / "proc").mkdir(parents=True, exist_ok=True)
        (root / "proc" / "cmdline").write_text(cmdline)
    for g in (groups or ()):
        (root / "sys" / "kernel" / "iommu_groups" / g).mkdir(parents=True, exist_ok=True)
    out = subprocess.run(["sh", "-c", reroot(chk["command"], str(root))],
                         capture_output=True, text=True).stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


# --- HID nodes -------------------------------------------------------------

def test_no_hid_node_reads_clean(tmp_path):
    out, safe = _run_nodes(tmp_path, HID_CHECK, {})
    assert safe, out
    assert "hid_node=NONE" in out, out


@pytest.mark.parametrize("node", ["uhid", "uinput", "hidraw0"])
def test_hid_node_at_the_aosp_mode_reads_clean(tmp_path, node):
    """0660 is what ueventd.rc sets, so group-writable is the baseline.

    This is the difference between this check and the hypervisor one. AOSP
    publishes 0660 for these three, so a group-writable HID node is the
    intended state and only world-writable is a departure. Failing on
    group-writable here would fire on every device with Bluetooth, since the
    Bluetooth stack is what opens /dev/uhid.
    """
    key = "/dev/hidraw*" if node.startswith("hidraw") else "/dev/" + node
    assert AOSP_UEVENTD[key] == 0o660
    out, safe = _run_nodes(tmp_path, HID_CHECK, {node: 0o660})
    assert safe, out
    assert "hid_node=RESTRICTED" in out, out


@pytest.mark.parametrize("node,mode", [
    ("uhid",    0o666),
    ("uhid",    0o606),
    ("uinput",  0o666),
    ("hidraw0", 0o666),
])
def test_world_writable_hid_node_is_a_finding(tmp_path, node, mode):
    """0606 is here because a node can be world-writable without being
    group-writable, and a pattern anchored on the group bits would miss it."""
    out, safe = _run_nodes(tmp_path, HID_CHECK, {node: mode})
    assert not safe, out
    assert "hid_node=WORLD_WRITABLE" in out, out


def test_hid_check_reports_the_owning_group(tmp_path):
    """AOSP assigns uhid:uhid and system:system. A broader owner is signal
    even when the mode is right, so the owner has to reach the report."""
    out, _ = _run_nodes(tmp_path, HID_CHECK, {"uhid": 0o660})
    assert ":" in out.split("uhid(")[-1], out


def test_hid_and_hypervisor_nodes_are_separate_properties():
    """One loosened node must not produce two findings."""
    hid = _overlay_check(HID_CHECK)["command"]
    hyp = _overlay_check(HYP_CHECK)["command"]
    assert "/dev/uhid" in hid and "/dev/uhid" not in hyp
    assert "/dev/kvm" in hyp and "/dev/kvm" not in hid


def test_node_baseline_excludes_the_hid_nodes():
    """KDRV-HIDNODE-001 owns them, so the baseline sweep must not also score
    them or a single loosened HID node is reported twice."""
    cmd = _overlay_check(NODEBASE_CHECK)["command"]
    for node in ("/dev/uhid", "/dev/uinput", "/dev/hidraw"):
        assert node not in cmd, node


# --- IOMMU ----------------------------------------------------------------

@pytest.mark.parametrize("cmdline,basis", [
    ("ro iommu.passthrough=1 quiet", "cmdline"),
    ("ro iommu.passthrough=y quiet", "cmdline"),
    ("ro iommu=pt quiet", "cmdline"),
    ("ro arm-smmu.disable_bypass=0", "cmdline-smmu-bypass"),
    ("ro arm_smmu.disable_bypass=0", "cmdline-smmu-bypass"),
])
def test_passthrough_on_the_kernel_command_line_is_a_finding(tmp_path, cmdline, basis):
    """The command line overrides the compiled-in default, so reading the
    config alone would call a passthrough device enforcing."""
    out, safe = _run_cfg(tmp_path, IOMMU_CHECK, config="CONFIG_IOMMU_SUPPORT=y\n",
                         cmdline=cmdline, tag=cmdline.replace(" ", "_").replace("=", ""))
    assert not safe, out
    assert "dma_xlate=PASSTHROUGH" in out, out
    assert basis in out, out


def test_passthrough_in_the_kernel_config_is_a_finding(tmp_path):
    out, safe = _run_cfg(tmp_path, IOMMU_CHECK, cmdline="ro quiet",
                         config="CONFIG_IOMMU_SUPPORT=y\n"
                                "CONFIG_IOMMU_DEFAULT_PASSTHROUGH=y\n")
    assert not safe, out
    assert "dma_xlate=PASSTHROUGH basis=config" in out, out


def test_bound_iommu_groups_are_the_runtime_proof(tmp_path):
    """A bound group is proof translation is in effect, which a config symbol
    alone is not: the option can be compiled in with no SMMU bound."""
    out, safe = _run_cfg(tmp_path, IOMMU_CHECK, cmdline="ro quiet", groups=("0", "1"),
                         config="CONFIG_IOMMU_SUPPORT=y\n"
                                "CONFIG_IOMMU_DEFAULT_DMA_STRICT=y\n")
    assert safe, out
    assert "dma_xlate=ENFORCING basis=groups" in out, out
    assert "tlb=strict" in out, out


def test_lazy_invalidation_is_reported_but_not_scored(tmp_path):
    """Lazy leaves a freed mapping live until the next flush, which is worth
    seeing, but it is a second property and must not drive this verdict."""
    out, safe = _run_cfg(tmp_path, IOMMU_CHECK, cmdline="ro quiet", groups=("0",),
                         config="CONFIG_IOMMU_SUPPORT=y\n"
                                "CONFIG_IOMMU_DEFAULT_DMA_LAZY=y\n")
    assert safe, out
    assert "tlb=lazy" in out, out


def test_absent_iommu_support_reads_clean(tmp_path):
    """A kernel with no IOMMU support is a hardware fact on most parts, not a
    configuration anyone can flip from the build, and this project does not
    score hardware facts as misconfigurations."""
    out, safe = _run_cfg(tmp_path, IOMMU_CHECK, cmdline="ro quiet",
                         config="# CONFIG_IOMMU_SUPPORT is not set\n")
    assert safe, out
    assert "dma_xlate=NO_IOMMU" in out, out


def _status_for_label(label, out):
    chk = _overlay_check(label)
    with contextlib.redirect_stdout(io.StringIO()):
        rows, _ = hardax.runChecks(
            FakeDevice(default=out), [chk], capabilities={"binder": True})
    return rows[0]["status"]


def test_iommu_unmeasured_when_nothing_is_readable(tmp_path):
    """A denied read is not a pass.

    With no kernel config and no iommu_groups directory there is no evidence
    either way, and the check has to say so rather than report the device as
    enforcing. The engine must route that to VERIFY, not SAFE, so the token is
    run through runChecks rather than only matched against the safe pattern.
    """
    out, safe = _run_cfg(tmp_path, IOMMU_CHECK)
    assert safe, out
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(IOMMU_CHECK, out) == "VERIFY", out


def test_iommu_enforcing_is_not_routed_to_verify(tmp_path):
    """The companion to the above: a measured clean answer must read SAFE, or
    the VERIFY routing would swallow the distinction it exists to make."""
    out, _ = _run_cfg(tmp_path, IOMMU_CHECK, cmdline="ro quiet", groups=("0",),
                      config="CONFIG_IOMMU_SUPPORT=y\n"
                             "CONFIG_IOMMU_DEFAULT_DMA_STRICT=y\n")
    assert _status_for_label(IOMMU_CHECK, out) == "SAFE", out


def test_commented_out_passthrough_is_not_read_as_selected(tmp_path):
    """The config lines are collected with ^CONFIG_ anchored, and that anchor
    is load-bearing.

    A defconfig fragment or a vendor's notes can leave the literal text
    CONFIG_IOMMU_DEFAULT_PASSTHROUGH=y inside a comment. The verdict is then
    decided by a substring match against the collected lines, so if the
    collection step were relaxed to match the symbol anywhere on the line
    rather than at its start, a commented-out or merely discussed option would
    read as a selected one and an enforcing device would be reported as
    passthrough. Kernel configs also carry CONFIG_INTEL_IOMMU_DEFAULT_ON
    alongside these symbols, which is why the set is enumerated rather than
    globbed.
    """
    out, safe = _run_cfg(tmp_path, IOMMU_CHECK, cmdline="ro quiet", groups=("0",),
                         config="CONFIG_INTEL_IOMMU_DEFAULT_ON=y\n"
                                "CONFIG_IOMMU_SUPPORT=y\n"
                                "#CONFIG_IOMMU_DEFAULT_PASSTHROUGH=y\n"
                                "# tried CONFIG_IOMMU_DEFAULT_PASSTHROUGH=y for perf\n"
                                "CONFIG_IOMMU_DEFAULT_DMA_STRICT=y\n")
    assert safe, out
    assert "PASSTHROUGH" not in out, out
    assert "dma_xlate=ENFORCING" in out, out


# --- AOSP node mode baseline ---------------------------------------------

def test_node_baseline_not_observable_off_device(tmp_path):
    out, safe = _run_nodes(tmp_path, NODEBASE_CHECK, {})
    assert safe, out
    assert "NOT_OBSERVABLE" in out, out


@pytest.mark.parametrize("node,mode", [
    ("input/event0", 0o660),
    ("snd/pcmC0D0p", 0o660),
    ("graphics/fb0", 0o660),
    ("tun", 0o660),
    ("ppp", 0o660),
    ("rtc0", 0o640),
    ("hw_random", 0o400),
    ("dma_heap/system", 0o444),
    ("tty0", 0o660),
])
def test_node_at_its_aosp_mode_reads_clean(tmp_path, node, mode):
    out, safe = _run_nodes(tmp_path, NODEBASE_CHECK, {node: mode})
    assert safe, out
    assert "node_baseline=CONFORMING" in out, out


@pytest.mark.parametrize("node", [
    "input/event0", "snd/pcmC0D0p", "graphics/fb0",
    "dma_heap/system", "tun", "ppp", "rtc0", "hw_random", "tty0",
])
def test_world_writable_restricted_node_is_a_finding(tmp_path, node):
    out, safe = _run_nodes(tmp_path, NODEBASE_CHECK, {node: 0o666})
    assert not safe, out
    assert "node_baseline=LOOSENED" in out, out


@pytest.mark.parametrize("node", ["kvm", "vhost-vsock", "binder", "dri/card0"])
def test_nodes_aosp_makes_world_writable_are_not_findings(tmp_path, node):
    """The regression guard for the defect that prompted this pass.

    ueventd.rc sets /dev/kvm, /dev/vhost-vsock, /dev/binder and /dev/dri/* to
    0666 on purpose. A baseline check that fails on them reports a finding on
    every stock Android device.
    """
    key = "/dev/dri/*" if node.startswith("dri/") else "/dev/" + node
    assert AOSP_UEVENTD[key] == 0o666
    out, safe = _run_nodes(tmp_path, NODEBASE_CHECK, {node: 0o666})
    assert safe, out


def test_node_baseline_reports_which_node_was_loosened(tmp_path):
    """A verdict with no path in it cannot be acted on by a vendor."""
    out, _ = _run_nodes(tmp_path, NODEBASE_CHECK, {"tun": 0o666})
    assert "tun" in out, out


# ---------------------------------------------------------------------------
# The world-writable node inventory's exclusion list
#
# KDRV-DEVPERM-001 excludes the nodes that are world-writable by design. That
# list has to agree with AOSP's ueventd.rc, or the inventory either hides a
# vendor deviation or fills with platform defaults and pushes real entries past
# its fifteen-entry cut. A char device cannot be created without CAP_MKNOD, so
# the find predicate is not fixture-plantable and the exclusion regex is driven
# directly, which is the part that encodes the baseline.
# ---------------------------------------------------------------------------

DEVPERM_CHECK = "World-Writable Device Nodes (Non-Standard)"


def _devperm_filter(paths):
    """Feed candidate paths through the check's own exclusion pipeline."""
    _skip_without_posix_shell()
    cmd = _overlay_check(DEVPERM_CHECK)["command"]
    grep = cmd.split("|", 1)[1].strip()          # drop the find, keep grep|head
    out = subprocess.run(["sh", "-c", grep], input="\n".join(paths) + "\n",
                         capture_output=True, text=True).stdout
    return {l.strip() for l in out.splitlines() if l.strip()}


# Straight from system/core/rootdir/ueventd.rc: 0666, or 0222 for pmsg0.
AOSP_WORLD_WRITABLE_NODES = [
    "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
    "/dev/tty", "/dev/ptmx", "/dev/ashmem", "/dev/binder", "/dev/hwbinder",
    "/dev/vndbinder", "/dev/vfio/vfio", "/dev/dri/card0",
    "/dev/dri/renderD128", "/dev/kvm", "/dev/vhost-vsock", "/dev/pmsg0",
]

# Every app that renders must open one of these, so world-writable is correct
# on a working device. KDRV-GPU-001 reports their modes instead.
VENDOR_GPU_NODES = [
    "/dev/kgsl-3d0", "/dev/kgsl-2d0", "/dev/mali0", "/dev/pvrsrvkm",
    "/dev/pvr_sync", "/dev/galcore", "/dev/ump",
]


@pytest.mark.parametrize("node", AOSP_WORLD_WRITABLE_NODES)
def test_inventory_excludes_nodes_aosp_ships_world_writable(node):
    """Finding these is finding the platform default, not a deviation."""
    assert _devperm_filter([node]) == set(), node


@pytest.mark.parametrize("node", VENDOR_GPU_NODES)
def test_inventory_excludes_every_vendor_gpu_node(node):
    """Excluding Adreno and Mali but not Imagination or Vivante filled this
    inventory with expected nodes on those parts, and the cut is fifteen
    entries, so expected nodes push real ones out of the report."""
    assert _devperm_filter([node]) == set(), node


@pytest.mark.parametrize("node", [
    "/dev/uinput",          # ueventd.rc: 0660 uhid uhid
    "/dev/uhid",            # ueventd.rc: 0660 uhid uhid
    "/dev/hidraw0",         # ueventd.rc: 0660 system system
    "/dev/snd/pcmC0D0p",    # ueventd.rc: 0660 system audio
    "/dev/input/event0",    # ueventd.rc: 0660 root input
    "/dev/tty0",            # ueventd.rc: 0660 root system
    "/dev/mtk_disp",        # vendor node with no baseline at all
    "/dev/kgsl_sync",       # not the GPU node itself
])
def test_inventory_shows_nodes_with_a_restricted_baseline(node):
    """These were excluded before, which hid a real vendor deviation.

    /dev/uinput and /dev/snd/* are 0660 in ueventd.rc, so on a correctly
    configured device they never reach this inventory anyway and excluding them
    bought nothing, while on a device where a vendor loosened them they are
    exactly what it should show. /dev/tty0 is 0660 in AOSP even though /dev/tty
    is 0666, so a mode pattern covering tty plus any digits was wrong.
    """
    assert _devperm_filter([node]) == {node}, node


def test_inventory_and_the_scoring_checks_do_not_disagree():
    """The nodes this inventory now shows are the ones with a published
    baseline, and those are scored by the two checks that own them. The
    inventory never fails, so this is additive rather than duplicative."""
    assert _overlay_check(DEVPERM_CHECK)["level"] == "info"
    assert _overlay_check(DEVPERM_CHECK)["safe_pattern"] == "."
    assert _overlay_check(HID_CHECK)["level"] == "warning"
    assert _overlay_check(NODEBASE_CHECK)["level"] == "warning"


# --- Platform inventory: package, vendor interface and TLS provider --------
#
# These five checks report versions rather than score them, for the reason set
# out in the fifth triage outcome: there is no single correct value. A device
# at VINTF target-level 5 is not misconfigured, it was launched at that level.
# So each is `info` with an always-match pattern, and the tests below pin two
# things: that the probe reports what it actually read, and that a probe which
# read nothing says so rather than printing a plausible-looking number.
#
# The last point is the whole reason these checks exist in this shape. A
# version scraped out of a stripped native library is not evidence: the same
# `grep -aoE` that recovers 1.6.43 from libpng and 3.45.1 from sqlite returns
# nothing for libz and returns 3.14.3 for a libcrypto that is actually 3.0.13,
# because what it finds is the compatibility table inside the binary, not the
# build version. A check that printed that number would be a fabricated
# finding, so no check here does.

PKGVER_CHECK = "Installed Package Version Inventory"
VINTF_CHECK = "VINTF HAL Interface Versions"
TLS_CHECK = "TLS Provider Version (Conscrypt APEX)"
APEXVER_CHECK = "APEX Active Versions and Rollback State"
PKGCOUNT_CHECK = "Installed Package Count"
SOCOUNT_CHECK = "Native Library File Count"

# The inventory checks, and the two that were renamed off an SBOM claim they
# could not support. None of them may be scoreable.
INVENTORY_CHECKS = (PKGVER_CHECK, VINTF_CHECK, TLS_CHECK, APEXVER_CHECK,
                    PKGCOUNT_CHECK, SOCOUNT_CHECK)

# apexservice has shipped more than one reply layout, and a parser built for
# one of them silently reports a single module on the others. All three are
# captured here so the state machine is pinned against each.
APEX_PER_LINE = "\n".join(
    "ApexInfo{apexModuleName: com.android.%s, versionCode: 3500900%02d, "
    "versionName: 2025-09, isFactory: %s, isActive: true}"
    % (m, i, "false" if m in ("art", "conscrypt", "media") else "true")
    for i, m in enumerate(
        ["adbd", "appsearch", "art", "btservices", "devicelock",
         "healthfitness", "ipsec", "media", "mediaprovider",
         "neuralnetworks", "ondevicepersonalization", "os.statsd",
         "permission", "resolv", "conscrypt", "runtime", "scheduling",
         "sdkext", "tethering", "uwb"]))

APEX_LEGACY = (
    "packageName: com.android.adbd; versionCode: 319999900; versionName: ; "
    "isFactory: true; isActive: true\n"
    "packageName: com.android.conscrypt; versionCode: 319999901; "
    "versionName: ; isFactory: false; isActive: true\n")

APEX_MULTILINE = (
    "ApexInfo{\n  apexModuleName: com.android.adbd\n"
    "  versionCode: 350090000\n  isFactory: true\n}\n"
    "ApexInfo{\n  apexModuleName: com.android.conscrypt\n"
    "  versionCode: 350090002\n  isFactory: false\n}\n")

LSHAL_OUTPUT = (
    "All binderized services (registered services through hwservicemanager)\n"
    "Interface\n"
    "android.hardware.audio@7.1::IDevicesFactory/default\n"
    "android.hardware.graphics.allocator@4.0::IAllocator/default\n"
    "android.hardware.graphics.allocator.IAllocator/default\n"
    "android.hardware.security.keymint.IKeyMintDevice/default\n"
    # the same instance listed twice, as lshal does across its sections
    "android.hardware.audio@7.1::IDevicesFactory/default\n")

VINTF_MANIFEST = (
    '<manifest version="7.0" type="device" target-level="7">\n'
    '  <hal format="hidl"><name>android.hardware.audio</name></hal>\n'
    '  <hal format="aidl"><name>android.hardware.power</name></hal>\n'
    "</manifest>\n")


def _tooled(tmp_path, label, tools=None, files=None, dirs=(), tag="",
            stdin_open=False, scripts=None):
    """Run a check with stub Android tools and a planted root.

    Any tool named in `tools` becomes a shell script printing the given text;
    every other Android tool on PATH exits 1 with no output, which is how a
    denied binder call, an absent binary and an SELinux refusal all look to a
    check. `scripts` installs a verbatim shell script instead, for a tool
    that has to answer differently per argument. `files` maps an absolute
    Android path to its contents.

    With `stdin_open` the command runs against a pipe that is never written to
    and never closed. A `grep` that was given no file argument reads stdin, so
    a command missing its /dev/null sentinel blocks here instead of returning
    a wrong answer quietly.
    """
    _skip_without_posix_shell()
    sys.path.insert(0, os.path.join(REPO_ROOT, "tests"))
    from test_denied_device import reroot
    chk = _overlay_check(label)
    root = tmp_path / ("inv_" + (tag or "r"))
    root.mkdir(parents=True, exist_ok=True)

    binp = root / "stub_bin"
    binp.mkdir(exist_ok=True)
    for name in ("pm", "cmd", "lshal", "getprop", "dumpsys", "settings",
                 "netstat", "ss", "mount", "which", "su", "ps"):
        body = (tools or {}).get(name)
        verbatim = (scripts or {}).get(name)
        if verbatim is not None:
            script = verbatim
        elif body is None:
            script = "#!/bin/sh\nexit 1\n"
        else:
            script = "#!/bin/sh\ncat <<'HARDAX_EOF'\n%s\nHARDAX_EOF\n" % body
        (binp / name).write_text(script)
        os.chmod(str(binp / name), 0o755)

    for path, text in (files or {}).items():
        dst = root / path.lstrip("/")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(text)
    for d in dirs:
        (root / d.lstrip("/")).mkdir(parents=True, exist_ok=True)

    command = reroot(chk["command"], str(root))
    # The sentinel must survive the reroot or the hang test below proves
    # nothing: /dev is an Android root, so a naive rewrite would turn
    # /dev/null into a path inside the fixture.
    if "/dev/null" in chk["command"]:
        assert "/dev/null" in command, "reroot rewrote the /dev/null sentinel"

    env = dict(os.environ, PATH=str(binp) + ":/usr/bin:/bin", LC_ALL="C")
    kw = {}
    rfd = wfd = None
    if stdin_open:
        rfd, wfd = os.pipe()
        kw["stdin"] = rfd
    try:
        p = subprocess.run(["sh", "-c", command], capture_output=True,
                           text=True, env=env, timeout=20, **kw)
    finally:
        for fd in (rfd, wfd):
            if fd is not None:
                os.close(fd)
    out = p.stdout.strip()
    return out, bool(re.search(chk["safe_pattern"], out, re.M))


# --- installed package inventory ------------------------------------------

PM_VERSIONED = ("package:com.android.settings versionCode:36\n"
                "package:com.google.android.gms versionCode:252634038\n"
                "package:com.example.app versionCode:1042")


def test_package_inventory_counts_packages_and_versioncodes(tmp_path):
    out, safe = _tooled(tmp_path, PKGVER_CHECK,
                        tools={"pm": PM_VERSIONED}, tag="pkgok")
    assert safe, out
    assert "total=3" in out, out
    assert "with_versioncode=3" in out, out


def test_package_inventory_survives_a_platform_without_the_flag(tmp_path):
    """--show-versioncode arrived in API 26.

    On an older platform `pm` rejects the flag, and the check has to fall back
    to the names alone and record that no versions were collected, rather than
    reporting zero packages installed on a device that has plenty.
    """
    pm = ("#!/bin/sh\n"
          "case \"$*\" in\n"
          "  *--show-versioncode*) echo 'Error: Unknown option: "
          "--show-versioncode' >&2; exit 1;;\n"
          "  'list packages') echo package:com.android.settings; "
          "echo package:com.example.app;;\n"
          "  'list packages -s') echo package:com.android.settings;;\n"
          "  'list packages -3') echo package:com.example.app;;\n"
          "esac\n")
    out, safe = _tooled(tmp_path, PKGVER_CHECK, scripts={"pm": pm}, tag="pkgold")
    assert safe, out
    assert not out.startswith("UNMEASURED"), out
    assert "total=2" in out, out
    assert "with_versioncode=0" in out, out
    assert "system=1" in out and "third_party=1" in out, out


def test_package_inventory_is_unmeasured_when_pm_is_denied(tmp_path):
    out, _ = _tooled(tmp_path, PKGVER_CHECK, tag="pkgdenied")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(PKGVER_CHECK, out) == "VERIFY"


def test_an_error_reply_is_not_counted_as_a_package_list(tmp_path):
    """The guard is a shape test, not an error blacklist.

    `pm` can exit 0 and print a usage message, an exception trace or a binder
    complaint, and every new wording would slip past a list of known error
    strings. Requiring a line that starts with `package:` before counting
    anything means an unrecognised reply reports UNMEASURED instead of
    counting error lines as installed packages.
    """
    for reply in ("Error: Unknown option",
                  "cmd: Can't find service: package",
                  "java.lang.SecurityException: no permission",
                  "Exception occurred while executing 'list':"):
        out, _ = _tooled(tmp_path, PKGVER_CHECK, tools={"pm": reply},
                         tag="pkgerr" + str(abs(hash(reply))))
        assert out.startswith("UNMEASURED"), (reply, out)
        assert _status_for_label(PKGVER_CHECK, out) == "VERIFY", (reply, out)


# --- vendor interface -----------------------------------------------------

def test_vintf_reports_the_manifest_target_level(tmp_path):
    out, safe = _tooled(tmp_path, VINTF_CHECK,
                        files={"/vendor/etc/vintf/manifest.xml": VINTF_MANIFEST},
                        tag="vtl")
    assert safe, out
    assert "target_level=7" in out, out


def test_vintf_counts_manifest_fragments_as_well_as_the_main_manifest(tmp_path):
    """Vendors split HAL declarations into /vendor/etc/vintf/manifest/*.xml.

    Reading only manifest.xml undercounts every device that uses fragments,
    which is most of them, so the fragment directory is part of the evidence.
    """
    out, _ = _tooled(
        tmp_path, VINTF_CHECK,
        files={"/vendor/etc/vintf/manifest.xml": VINTF_MANIFEST,
               "/vendor/etc/vintf/manifest/foo.xml":
                   '<manifest><hal format="aidl">'
                   "<name>vendor.foo.bar</name></hal></manifest>\n"},
        tag="vfrag")
    assert "manifest_hals=3" in out, out


def test_vintf_counts_distinct_runtime_hal_instances(tmp_path):
    """lshal lists HIDL and AIDL differently and repeats instances.

    HIDL appears as pkg@1.0::IFoo/default and AIDL as pkg.IFoo/default, and
    the same instance is printed under more than one section heading. The
    count has to cover both spellings and deduplicate, or it reports a number
    that depends on how many sections lshal happened to print.
    """
    out, _ = _tooled(tmp_path, VINTF_CHECK, tools={"lshal": LSHAL_OUTPUT},
                     tag="vlshal")
    assert "runtime_hals=4" in out, out


def test_vintf_reports_partial_evidence_rather_than_giving_up(tmp_path):
    """A readable property with an unreadable manifest is still evidence."""
    out, safe = _tooled(tmp_path, VINTF_CHECK, tools={"getprop": "35"},
                        tag="vpartial")
    assert safe, out
    assert not out.startswith("UNMEASURED"), out
    assert "manifest_hals=0" in out, out
    assert "vndk=35" in out, out


def test_vintf_is_unmeasured_when_nothing_answers(tmp_path):
    out, _ = _tooled(tmp_path, VINTF_CHECK, tag="vdenied")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(VINTF_CHECK, out) == "VERIFY"


def test_vintf_does_not_read_stdin_when_no_manifest_is_present(tmp_path):
    """A grep with no file argument reads stdin and blocks.

    The manifest list is built by globbing, so on a device where none of the
    paths exist the variable is empty and `grep -ho pat $F` is left with no
    file operand. Under adb that hangs the transport until the check times
    out, which is why the command carries /dev/null as a sentinel operand.
    Run against a pipe nobody writes to, a missing sentinel raises
    TimeoutExpired here instead of being invisible.
    """
    out, _ = _tooled(tmp_path, VINTF_CHECK, tag="vstdin", stdin_open=True)
    assert out.startswith("UNMEASURED"), out


# --- TLS provider ---------------------------------------------------------

def test_tls_provider_reports_the_conscrypt_version_not_another_modules(tmp_path):
    """Conscrypt is the fifteenth record and carries its own versionCode.

    The failure this pins is picking up whichever versionCode the parser saw
    last, which on the captured reply would report com.android.art's version
    as the TLS stack's.
    """
    out, safe = _tooled(tmp_path, TLS_CHECK, tools={"cmd": APEX_PER_LINE},
                        tag="tlsapex")
    assert safe, out
    assert "tls_provider=conscrypt_apex" in out, out
    assert "apex_version=350090014" in out, out


def test_tls_provider_falls_back_to_the_versioned_mount(tmp_path):
    out, safe = _tooled(tmp_path, TLS_CHECK,
                        dirs=("/apex/com.android.conscrypt@350090002",
                              "/apex/com.android.conscrypt"),
                        tag="tlsmount")
    assert safe, out
    assert "apex_version=350090002" in out, out


def test_tls_provider_reports_a_platform_bundled_stack(tmp_path):
    """Before the conscrypt APEX the TLS stack moved only with a full OTA.

    That is a materially different exposure from an updatable module and the
    check has to distinguish it, not report the version as unknown.
    """
    out, safe = _tooled(tmp_path, TLS_CHECK,
                        files={"/system/lib64/libssl.so": "",
                               "/system/lib64/libcrypto.so": ""},
                        tag="tlsbundled")
    assert safe, out
    assert "tls_provider=platform_bundled" in out, out
    assert "system_libs=2" in out, out


def test_tls_provider_is_unmeasured_when_nothing_is_readable(tmp_path):
    out, _ = _tooled(tmp_path, TLS_CHECK, tag="tlsdenied")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(TLS_CHECK, out) == "VERIFY"


def test_tls_provider_never_prints_an_openssl_version(tmp_path):
    """Android ships BoringSSL, which has no release version at all.

    Upstream tracks it by commit, so there is no x.y.z to report and any
    dotted version in this check's output would be invented. The APEX
    versionCode is a bare integer by construction, and the check must not
    grow a scrape of the library's own strings: that technique returns
    nothing for libz and the wrong number for libcrypto.
    """
    chk = _overlay_check(TLS_CHECK)
    assert "OpenSSL" not in chk["command"], chk["command"]
    assert "grep -ao" not in chk["command"], chk["command"]
    for tag, kw in (("ossl1", {"tools": {"cmd": APEX_PER_LINE}}),
                    ("ossl2", {"files": {"/system/lib64/libssl.so": ""}}),
                    ("ossl3", {})):
        out, _ = _tooled(tmp_path, TLS_CHECK, tag=tag, **kw)
        v = re.search(r"apex_version=([^\s]+)", out)
        if v and v.group(1) not in ("unset", "none"):
            assert re.fullmatch(r"[0-9]+", v.group(1)), out


# --- APEX active versions -------------------------------------------------

def test_apex_version_list_is_not_truncated(tmp_path):
    """Regression guard on `head -12`.

    The shipped form of this check sliced the first twelve lines off the
    apexservice reply. On a current build that is the first two or three
    records, and conscrypt sits fifteenth, so the one module whose version
    answers which TLS code is running was cut out of the result. The reply
    below carries twenty modules with conscrypt among the later ones.
    """
    chk = _overlay_check(APEXVER_CHECK)
    assert "head -12" not in chk["command"].split("grep ':false$'")[0], \
        "the truncating slice is back in front of the version extraction"
    out, safe = _tooled(tmp_path, APEXVER_CHECK, tools={"cmd": APEX_PER_LINE},
                        tag="apexfull")
    assert safe, out
    assert "apex_count=20" in out, out
    assert "conscrypt@350090014" in out, out


def test_apex_reports_modules_updated_away_from_factory(tmp_path):
    """isFactory=false is the interesting state.

    It marks the modules no longer at the version the OTA shipped, which is
    where a rollback or a pin shows up.
    """
    out, _ = _tooled(tmp_path, APEXVER_CHECK, tools={"cmd": APEX_PER_LINE},
                     tag="apexupd")
    assert "updated=3" in out, out
    for m in ("art", "conscrypt", "media"):
        assert "com.android.%s@" % m in out, (m, out)
    assert "com.android.adbd@" not in out, out


@pytest.mark.parametrize("name,reply,count", [
    ("legacy", APEX_LEGACY, 2),
    ("multiline", APEX_MULTILINE, 2),
])
def test_apex_parser_handles_every_captured_reply_layout(tmp_path, name,
                                                         reply, count):
    """One record per line and a multi-line record must both parse.

    A fixed record separator gets one of them wrong: splitting on `}` folds
    the legacy semicolon format into a single record and reports one module
    where there are two.
    """
    out, _ = _tooled(tmp_path, APEXVER_CHECK, tools={"cmd": reply},
                     tag="apex" + name)
    assert "apex_count=%d" % count in out, out
    assert "conscrypt@" in out, out


def test_apex_falls_back_to_unversioned_bind_mounts(tmp_path):
    """Only the bind mounts are listable from some shells.

    Then the names are evidence and the versions are not, so the check says
    which it got rather than printing a version it did not read.
    """
    out, safe = _tooled(tmp_path, APEXVER_CHECK,
                        dirs=("/apex/com.android.conscrypt",
                              "/apex/com.android.art"),
                        tag="apexbind")
    assert safe, out
    assert "apex_versions=UNVERSIONED" in out, out
    assert "com.android.conscrypt" in out, out


def test_apex_is_unmeasured_when_apexservice_and_apex_are_both_gone(tmp_path):
    out, _ = _tooled(tmp_path, APEXVER_CHECK, tag="apexdenied")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(APEXVER_CHECK, out) == "VERIFY"


# --- the inventory contract -----------------------------------------------

@pytest.mark.parametrize("label", INVENTORY_CHECKS)
def test_an_inventory_check_cannot_produce_a_finding(label):
    """No scoreable baseline exists for any of these, so none may score.

    A device at VINTF target-level 5 was launched at that level; a device with
    400 packages is not misconfigured; a conscrypt versionCode is only
    meaningful against the version set for that build. Giving any of them a
    failing pattern would report a finding on devices that are correctly
    configured, which is the defect the fifth triage outcome exists to catch.
    """
    chk = _overlay_check(label)
    assert chk["level"] == "info", (label, chk["level"])
    assert chk["safe_pattern"] in hardax.ALWAYS_MATCH_PATTERNS, \
        (label, chk["safe_pattern"])


@pytest.mark.parametrize("label", [PKGCOUNT_CHECK, SOCOUNT_CHECK])
def test_the_renamed_counts_no_longer_claim_to_be_a_bill_of_materials(label):
    """`pm list packages -f | wc -l` counts APKs and nothing else.

    It carries no version even for the packages it does list, and it never
    reaches the native layer, so the TLS stack, zlib, sqlite and the codecs
    are absent from it. Labelling that an SBOM, and citing an FDA premarket
    requirement next to it, asserted a deliverable the probe cannot produce.
    """
    chk = _overlay_check(label)
    assert "Count" in chk["label"], chk["label"]
    assert "SBOM" not in chk["label"], chk["label"]
    assert "Bill of Materials" not in chk["label"], chk["label"]
    assert "FDA" not in chk["description"], chk["description"]
    assert "FDA" not in chk.get("remediation", ""), chk.get("remediation")


# --- "no output" is not evidence that the probe ran -----------------------
#
# A failable check with safe_pattern "^$" reports the device clean when it
# produced nothing, and 2>/dev/null had already thrown away the stderr that
# said whether the probe ran at all. Found by running every check twice, once
# against a readable tree and once with the same paths at mode 000: eleven
# flipped from a finding to SAFE on identical device state.
#
# The static invariant lives in test_command_hygiene. These are the
# behavioural guards, one per probe shape, because the static rule only
# checks that a discriminator is present and not that it works.

SOCK_CHECK = "ADB Network Port (5555)"
PROC_CHECK = "Frida Server Running"
MOUNT_CHECK = "Writable System Partition"
PROP_CHECK = "Default Build Fingerprint"
FW_CHECK = "Xposed/LSPosed Modules"
CERT_CHECK = "User-Installed Certificate List (user 0)"

NETSTAT_CLEAN = ("Proto Recv-Q Send-Q Local Address Foreign Address State\n"
                 "tcp 0 0 127.0.0.1:5037 0.0.0.0:* LISTEN")
NETSTAT_ADB = "tcp 0 0 0.0.0.0:5555 0.0.0.0:* LISTEN"


def test_socket_check_is_unmeasured_when_neither_tool_is_present(tmp_path):
    out, _ = _tooled(tmp_path, SOCK_CHECK, tag="socknone")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(SOCK_CHECK, out) == "VERIFY"


def test_socket_check_detects_an_open_adb_port(tmp_path):
    """Regression guard on a dead check, not just a blind one.

    The shipped command was `grep ':5555([^0-9]|$)'`. That is ERE syntax
    handed to a BRE grep, where `(`, `|` and `)` are literal characters, so
    the pattern required a literal "(" after the port number and could never
    match. Network ADB is one of the most serious findings HARDAX reports and
    the check could not produce it.
    """
    out, safe = _tooled(tmp_path, SOCK_CHECK,
                        tools={"netstat": NETSTAT_ADB}, tag="sockadb")
    assert "5555" in out, out
    assert not safe, out
    assert _status_for_label(SOCK_CHECK, out) == "CRITICAL"


def test_socket_check_reads_clean_when_the_port_is_closed(tmp_path):
    out, safe = _tooled(tmp_path, SOCK_CHECK,
                        tools={"netstat": NETSTAT_CLEAN}, tag="sockclean")
    assert safe, out
    assert "5555" not in out, out


def test_socket_check_does_not_consult_ss_just_because_nothing_matched(tmp_path):
    """`netstat | grep X || ss | grep X` ran ss whenever grep found nothing.

    grep exits 1 on no match, so the `||` fallback fired on the clean case
    rather than on "netstat is missing", which is what it was for. Here ss is
    rigged to report an open 5555: if it is consulted after a successful
    netstat, that value leaks into the result.
    """
    out, safe = _tooled(tmp_path, SOCK_CHECK,
                        tools={"netstat": NETSTAT_CLEAN,
                               "ss": "LISTEN 0 4 0.0.0.0:5555 0.0.0.0:*"},
                        tag="socknofall")
    assert safe, out
    assert "5555" not in out, out


def test_socket_check_falls_back_to_ss_when_netstat_is_absent(tmp_path):
    out, safe = _tooled(tmp_path, SOCK_CHECK,
                        tools={"ss": "LISTEN 0 4 0.0.0.0:5555 0.0.0.0:*"},
                        tag="sockss")
    assert not safe, out
    assert "5555" in out, out


def test_process_check_is_unmeasured_without_a_process_listing(tmp_path):
    """BusyBox ps rejects -A, which is why the fallback exists.

    What the check never did was notice both had failed: the pipeline then
    grepped an empty string and the empty result satisfied "^$" as though the
    process table had been read and found clean.
    """
    out, _ = _tooled(tmp_path, PROC_CHECK, tag="procnone")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(PROC_CHECK, out) == "VERIFY"


def test_process_check_still_detects_the_named_process(tmp_path):
    out, safe = _tooled(tmp_path, PROC_CHECK,
                        tools={"ps": "1 init\n4242 frida-server"},
                        tag="procfrida")
    assert not safe, out
    assert "frida" in out, out


def test_process_check_reads_clean_on_a_listing_without_it(tmp_path):
    out, safe = _tooled(tmp_path, PROC_CHECK,
                        tools={"ps": "1 init\n2 zygote64"}, tag="procclean")
    assert safe, out


def test_mount_check_is_unmeasured_without_a_mount_table(tmp_path):
    out, _ = _tooled(tmp_path, MOUNT_CHECK, tag="mntnone")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(MOUNT_CHECK, out) == "VERIFY"


def test_mount_check_uses_proc_mounts_when_the_binary_is_absent(tmp_path):
    """/proc/mounts answers in contexts where the mount binary does not.

    The fixture names the rerooted mount point because reroot rewrites every
    Android path in the command, the one inside `grep ' /system '` included.
    """
    mp = str(tmp_path / "inv_mntproc") + "/system"
    out, safe = _tooled(
        tmp_path, MOUNT_CHECK,
        files={"/proc/mounts": "/dev/block/dm-4 %s ext4 rw,seclabel 0 0\n" % mp},
        tag="mntproc")
    assert not safe, out
    assert "/system" in out, out


def test_mount_check_reads_clean_on_a_read_only_system(tmp_path):
    mp = str(tmp_path / "inv_mntro") + "/system"
    out, safe = _tooled(
        tmp_path, MOUNT_CHECK,
        tools={"mount": "/dev/block/dm-4 on %s type ext4 (ro,seclabel)" % mp},
        tag="mntro")
    assert safe, out
    assert not out.startswith("UNMEASURED"), out


def test_property_check_is_unmeasured_when_the_property_is_empty(tmp_path):
    """An empty fingerprint means the build type was never established.

    getprop prints nothing and exits 0 both for an unset property and for one
    a property context denies, so for a single property the two cannot be
    told apart. What can be established is whether anything came back at all,
    and for this check the fingerprint is its own liveness probe.
    """
    out, _ = _tooled(tmp_path, PROP_CHECK, tag="propnone")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(PROP_CHECK, out) == "VERIFY"


def test_property_check_still_flags_a_test_keys_build(tmp_path):
    out, safe = _tooled(tmp_path, PROP_CHECK,
                        tools={"getprop": "generic/aosp_arm64:15/eng.x/test-keys"},
                        tag="propeng")
    assert not safe, out


def test_property_check_reads_clean_on_a_release_build(tmp_path):
    out, safe = _tooled(
        tmp_path, PROP_CHECK,
        tools={"getprop": "google/husky/husky:15/AP4A.250105.002/1:user/release-keys"},
        tag="proprel")
    assert safe, out


def test_framework_check_is_unmeasured_when_pm_is_silent(tmp_path):
    out, _ = _tooled(tmp_path, FW_CHECK, tag="fwnone")
    assert out.startswith("UNMEASURED"), out
    assert _status_for_label(FW_CHECK, out) == "VERIFY"


def test_framework_check_is_unmeasured_on_a_binder_error_reply(tmp_path):
    out, _ = _tooled(tmp_path, FW_CHECK,
                     tools={"pm": "Can't find service: package"}, tag="fwerr")
    assert out.startswith("UNMEASURED"), out


def test_framework_check_still_detects_the_package(tmp_path):
    out, safe = _tooled(tmp_path, FW_CHECK,
                        tools={"pm": "package:de.robv.android.xposed.installer"},
                        tag="fwxp")
    assert not safe, out
    assert "xposed" in out.lower(), out


def test_listing_check_tells_an_absent_path_from_a_denied_one(tmp_path):
    """"No such file" is the answer; "Permission denied" is not.

    The certificate directories are the case that matters. init.rc declares
    /data/misc/user 0771 root root, so a shell gets --x: it may traverse to a
    known name but may not list. Whether the leaf cacerts-added is readable is
    set by system_server rather than init.rc and is not established here, so
    the check has to report which of the two happened instead of assuming the
    clean one.
    """
    out, safe = _tooled(tmp_path, CERT_CHECK, tag="certabsent")
    assert safe, out
    assert not out.startswith("UNMEASURED"), out

    out, safe = _tooled(
        tmp_path, CERT_CHECK,
        files={"/data/misc/user/0/cacerts-added/c0ffee42.0": "cert\n"},
        tag="certfound")
    assert not safe, out
    assert "c0ffee42.0" in out, out

    root = tmp_path / "inv_certdenied"
    d = root / "data" / "misc" / "user" / "0" / "cacerts-added"
    d.mkdir(parents=True, exist_ok=True)
    (d / "c0ffee42.0").write_text("cert\n")
    os.chmod(str(d), 0o000)
    try:
        if os.geteuid() == 0:
            pytest.skip("running as root: mode 000 is still readable")
        out, _ = _tooled(tmp_path, CERT_CHECK, tag="certdenied")
        assert out.startswith("UNMEASURED"), out
        assert _status_for_label(CERT_CHECK, out) == "VERIFY"
    finally:
        os.chmod(str(d), 0o755)
