#!/usr/bin/env python3
"""
HARDAX - Hardening Audit eXaminer
Android OS based Connected Devices Security Configuration Auditor

Android OS based Connected Devices Security Configuration Auditor | 3 Report Formats
Author : Mr-IoT (IOTSRG)
License: MIT
"""

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  IMPORTS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

import argparse
import getpass
import base64
import collections
import csv
import html
import json
import os
import tomllib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from string import Template
from typing import List, Dict, Any, Tuple, Optional

from . import analysis as _analysis
from . import ai as _ai

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  PYTHON VERSION CHECK
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

if sys.version_info < (3, 10):
    sys.exit(f"[ERROR] HARDAX requires Python 3.10 or higher. "
             f"Detected: {sys.version_info.major}.{sys.version_info.minor}")

# The CLI prints Unicode symbols (banner glyphs, status icons) unconditionally.
# On Windows, stdout/stderr default to the console's legacy codepage (e.g.
# cp1252) rather than UTF-8, which raises UnicodeEncodeError and crashes the
# whole run the moment a symbol is printed - even when output is redirected to
# a file. Reconfigure to UTF-8 with a safe fallback so the tool never crashes
# on encoding; any character that still can't be represented is replaced
# instead of raising.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  VERSION & CONSTANTS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

__version__ = "6.5.0"

REQUIRED_CHECK_KEYS = {"category", "label", "command", "safe_pattern", "level", "description"}

ADB_TRANSPORT_ERRORS = [
    "device offline",
    "device not found",
    "device unauthorized",
    "no devices/emulators found",
    "no devices found",
    "closed",
    "protocol fault",
    "device still authorizing",
    "insufficient permissions",
    "more than one device",
    "adb: error:",
]

# Maximum output length to consider as a transport/service error
_ADB_ERROR_MAX_LEN = 300
_SVC_ERROR_MAX_LEN = 150

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  CLI ARGV SHIM - strip extra flags before argparse
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

try:
    _cleanArgv = [sys.argv[0]]
    _idx = 1
    while _idx < len(sys.argv):
        flag = sys.argv[_idx]
        if flag == "--net-debug":
            os.environ["HARDAX_NET_DEBUG"] = "1"
        elif flag == "--cert-debug":
            os.environ["HARDAX_CERT_DEBUG"] = "1"
        elif flag == "--cert-limit":
            if _idx + 1 < len(sys.argv):
                os.environ["HARDAX_CERT_LIMIT"] = sys.argv[_idx + 1]
                _idx += 1
        else:
            _cleanArgv.append(flag)
        _idx += 1
    sys.argv = _cleanArgv
except Exception:
    pass

NET_DEBUG = bool(os.environ.get("HARDAX_NET_DEBUG"))
CERT_DEBUG = bool(os.environ.get("HARDAX_CERT_DEBUG"))

try:
    CERT_LIMIT = int(os.environ.get("HARDAX_CERT_LIMIT", "50"))
except Exception:
    CERT_LIMIT = 50


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  TERMINAL COLORS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class Colors:
    """ANSI escape codes for terminal output."""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_BLUE = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN = "\033[96m"
    BRIGHT_WHITE = "\033[97m"


def supportsColor() -> bool:
    """Check whether the terminal supports ANSI colour sequences."""
    if not hasattr(sys.stdout, "isatty"):
        return False
    if not sys.stdout.isatty():
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return True


if not supportsColor():
    for attr in dir(Colors):
        if not attr.startswith("_"):
            setattr(Colors, attr, "")


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  TERMINAL HELPERS (pure ANSI, no curses)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class Terminal:
    """Low-level terminal cursor / screen helpers using ANSI escape codes."""

    @staticmethod
    def hideCursor():
        sys.stdout.write("\033[?25l")
        sys.stdout.flush()

    @staticmethod
    def showCursor():
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()

    @staticmethod
    def cursorUp(n: int):
        if n > 0:
            sys.stdout.write(f"\033[{n}A")

    @staticmethod
    def clearLine():
        sys.stdout.write("\033[2K\r")

    @staticmethod
    def getSize() -> Tuple[int, int]:
        """Return (columns, rows) of the terminal."""
        sz = shutil.get_terminal_size(fallback=(80, 24))
        return sz.columns, sz.lines


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  HUD TACTICAL DASHBOARD
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# Regex to strip ANSI escape codes for visual-width calculations
_ANSI_RE = re.compile(r'\033\[[0-9;]*m')


def _vlen(s: str) -> int:
    """Visual length of a string, ignoring ANSI escape codes."""
    return len(_ANSI_RE.sub('', s))


def _vpad(s: str, width: int) -> str:
    """Right-pad a string with spaces to reach a target *visual* width."""
    diff = width - _vlen(s)
    return s + (' ' * diff) if diff > 0 else s


def _vtrunc(s: str, maxLen: int) -> str:
    """Truncate a plain string to maxLen visual chars, adding … if needed."""
    if maxLen <= 0:
        return ""
    if len(s) <= maxLen:
        return s
    return s[:maxLen - 1] + "…"


def _vtruncFront(s: str, maxLen: int) -> str:
    """Truncate a plain string from the FRONT (keep the tail), adding a
    leading … if needed. Used for file paths, where the filename at the end
    is the useful part and the leading directory is not."""
    if maxLen <= 0:
        return ""
    if len(s) <= maxLen:
        return s
    return "…" + s[-(maxLen - 1):]


def _fitLine(prefixLen: int, s: str, minLen: int = 20, margin: int = 1) -> str:
    """Truncate s so prefixLen + len(result) never exceeds the actual
    terminal width - so a long shell command, or remediation text printed
    in --show-commands mode, never needs horizontal scrolling regardless of
    terminal size. Falls back to Terminal.getSize()'s own 80-column default
    when the real width can't be detected (e.g. output is piped)."""
    cols, _ = Terminal.getSize()
    avail = max(minLen, cols - prefixLen - margin)
    return _vtrunc(s, avail)


def _titledRule(title: str, suffix: str = "", width: int = 72) -> str:
    """A single boxless section-divider line: '── TITLE  suffix ──────'.

    Used for elements that repeat many times in one run (category headers
    can print ~28 times per audit) so structure comes from one hairline rule
    instead of a 3-line box repeated 28 times. Width-safe: computed from the
    plain (uncoloured) text length via _vlen, never hand-counted."""
    D = Colors.DIM
    R = Colors.RESET
    B = Colors.BOLD
    W = Colors.BRIGHT_WHITE
    plain = f"── {title}  {suffix} "
    fill = max(3, width - len(plain))
    return f"{D}──{R} {B}{W}{title}{R}  {D}{suffix}{R} {D}{'─' * fill}{R}"


class HUDDashboard:
    """Live split-panel HUD with categories on left, findings feed on right.

    Every line is built by:
      1. composing *plain text* segments first (known visual widths)
      2. wrapping with ANSI colour
      3. using _vpad() to pad to the exact column before adding borders

    This guarantees the right-hand │ always aligns.
    """

    _STATUS_FMT = {
        "SAFE":     (Colors.GREEN,          "✓"),
        "CRITICAL": (Colors.BRIGHT_RED,     "✗"),
        "WARNING":  (Colors.YELLOW,         "⚠"),
        "VERIFY":   (Colors.BRIGHT_MAGENTA, "?"),
        "INFO":     (Colors.CYAN,           "ℹ"),
        "SKIPPED":  (Colors.DIM,            "⊘"),
    }

    # Fixed layout constants  (inner widths, excluding the border chars)
    LW = 34        # left-panel visual width (between │…│)
    RW = 36        # right-panel visual width (between │…│)
    # Total inner = LW + 1(sep│) + RW = 71   + 2 outer │ = 73 visual
    # With 2-space indent: 75 chars per line - fits 80-col terminals.

    def __init__(self, checks: List[Dict[str, Any]], deviceInfo: str = ""):
        seen: Dict[str, int] = {}
        for chk in checks:
            cat = chk.get("category", "General")
            seen[cat] = seen.get(cat, 0) + 1

        self.categoryOrder = list(seen.keys())
        self.categoryTotals = seen
        self.categoryDone = {c: 0 for c in self.categoryOrder}
        self.activeCategory = self.categoryOrder[0] if self.categoryOrder else ""
        self.totalChecks = len(checks)
        self.totalDone = 0
        self.deviceInfo = deviceInfo
        self.startTime = time.time()

        self._maxFindings = len(self.categoryOrder)
        self.findings: collections.deque = collections.deque(maxlen=self._maxFindings)

        self.counts = {"safe": 0, "critical": 0, "warning": 0,
                        "verify": 0, "info": 0, "skipped": 0}

        # Panel height = header(3) + cat rows + blankrow(1) + sep(1) + progress(1) + tally(1) + bottom(1) = cats+8
        self._catRows = len(self.categoryOrder)
        self.panelHeight = self._catRows + 8

        W = self.LW + 1 + self.RW  # full inner width (between outer │ │)
        self._W = W

    def fitsTerminal(self) -> bool:
        """The live panel can only redraw in place if it is shorter than the
        terminal. If the panel is taller than the screen, in-place redraw is
        impossible (you cannot move the cursor above the top visible row) and
        each refresh would stack a fresh copy of the table. In that case the
        caller should fall back to the compact single-line progress bar.

        Width matters too: every panel line is a fixed self._W + 4 visual
        chars wide (2-space indent + left border + inner content + right
        border). A narrower terminal wraps each line mid-border, breaking the
        box-drawing alignment on every redraw - so a too-narrow terminal must
        fall back to the compact bar just like a too-short one."""
        cols, rows = Terminal.getSize()
        return (self.panelHeight + 1 <= rows) and (self._W + 4 <= cols)

    def start(self):
        """Hide the cursor and draw the panel for the first time. Call only
        after confirming fitsTerminal()."""
        Terminal.hideCursor()
        self._render(first=True)

    # ── helpers ────────────────────────────────────────────

    @staticmethod
    def _bar(done: int, total: int, width: int = 20) -> str:
        """█░ progress bar with colour gradient, exact *width* visual chars."""
        if total == 0:
            return Colors.DIM + "░" * width + Colors.RESET
        frac = min(done / total, 1.0)
        filled = int(frac * width)
        col = Colors.BRIGHT_RED if frac < 0.33 else Colors.YELLOW if frac < 0.66 else Colors.GREEN
        return col + "█" * filled + Colors.DIM + "░" * (width - filled) + Colors.RESET

    def _eta(self) -> str:
        if self.totalDone == 0:
            return "--:--"
        elapsed = time.time() - self.startTime
        remaining = int((elapsed / self.totalDone) * (self.totalChecks - self.totalDone))
        return f"{remaining // 60}m{remaining % 60:02d}s" if remaining >= 60 else f"{remaining}s"

    # ── line builders (each returns a string with ANSI, exact visual width) ──

    def _lineTopSafe(self) -> str:
        """Top border built with guaranteed alignment."""
        D = Colors.DIM; R = Colors.RESET; B = Colors.BOLD
        W = Colors.BRIGHT_WHITE; C = Colors.BRIGHT_CYAN; Y = Colors.YELLOW
        dev = _vtrunc(self.deviceInfo, 20) if self.deviceInfo else ""
        # plain text (no colour) to measure
        plain = f"─── ❯ HARDAX v{__version__} ── {dev} ── {self.totalChecks} checks "
        fill = max(1, self._W - len(plain))
        coloured = (f"{D}───{R} {B}{C}❯{R} {B}{W}HARDAX v{__version__}{R} "
                    f"{D}──{R} {C}{dev}{R} "
                    f"{D}──{R} {Y}{self.totalChecks} checks{R} "
                    f"{D}{'─' * fill}{R}")
        return f"  {D}╭{R}{coloured}{D}╮{R}"

    def _lineHeaders(self) -> str:
        D = Colors.DIM; R = Colors.RESET; B = Colors.BOLD; W = Colors.BRIGHT_WHITE
        left = _vpad(f" {B}{W}CATEGORIES{R}", self.LW)
        right = _vpad(f"{B}{W}LIVE FINDINGS{R}", self.RW)
        return f"  {D}│{R}{left}{D}│{R}{right}{D}│{R}"

    def _lineSepInner(self) -> str:
        """Sub-header separator: │ ─────────│─────────│"""
        D = Colors.DIM; R = Colors.RESET
        return f"  {D}│{'─' * self.LW}│{'─' * self.RW}│{R}"

    def _lineCatRow(self, cat: str, findIdx: int) -> str:
        """One category row with left + right panels."""
        D = Colors.DIM; R = Colors.RESET; B = Colors.BOLD
        W = Colors.BRIGHT_WHITE; G = Colors.GREEN; C = Colors.BRIGHT_CYAN
        done = self.categoryDone.get(cat, 0)
        total = self.categoryTotals.get(cat, 0)

        # Icon (1 visual char)
        if done >= total > 0:
            icon = f"{G}✓{R}"
        elif cat == self.activeCategory and done > 0:
            icon = f"{C}◈{R}"
        elif cat == self.activeCategory:
            icon = f"{C}▶{R}"
        else:
            icon = f"{D}·{R}"

        # Name (16 visual chars)
        name16 = _vtrunc(cat, 16)
        if cat == self.activeCategory:
            nameC = f"{B}{W}{name16}{R}"
        elif done >= total > 0:
            nameC = f"{G}{name16}{R}"
        else:
            nameC = f"{D}{name16}{R}"
        nameC = _vpad(nameC, 16)

        # Count: "  4/84 " (7 visual)
        countPlain = f"{done:>3}/{total}"
        countC = f"{W}{countPlain}{R}" if done > 0 else f"{D}{countPlain}{R}"

        # Pct: "100%" or " --" (4 visual)
        if total > 0 and done > 0:
            pctPlain = f"{done * 100 // total:3d}%"
        else:
            pctPlain = "  --"
        pctC = f"{D}{pctPlain}{R}"

        # left: icon(1) + sp(1) + name(16) + sp(1) + count(~7) + sp(1) + pct(4) + sp(~3)
        # Total left visual = 1+1+16+1+7+1+4 = 31, pad to LW
        leftContent = f"{icon} {nameC} {countC} {pctC}"
        left = _vpad(leftContent, self.LW)

        # Right panel: finding
        right = self._findingCell(findIdx)

        return f"  {D}│{R}{left}{D}│{R}{right}{D}│{R}"

    def _findingCell(self, idx: int) -> str:
        """Build right-panel cell for findings row idx, padded to RW."""
        R = Colors.RESET; D = Colors.DIM
        if idx < len(self.findings):
            status, label = self.findings[idx]
            col, _ = self._STATUS_FMT.get(status, (D, "·"))
            tag = status[:4]
            lbl = _vtrunc(label, self.RW - 8)
            cell = f"{col}[{tag}]{R} {lbl}"
        else:
            cell = ""
        return _vpad(cell, self.RW)

    def _lineBlank(self) -> str:
        D = Colors.DIM; R = Colors.RESET
        return f"  {D}│{' ' * self.LW}│{' ' * self.RW}│{R}"

    def _lineSepFull(self) -> str:
        """Separator: ├──────┴──────┤"""
        D = Colors.DIM; R = Colors.RESET
        return f"  {D}├{'─' * self.LW}┴{'─' * self.RW}┤{R}"

    def _lineProgress(self) -> str:
        D = Colors.DIM; R = Colors.RESET; W = Colors.BRIGHT_WHITE
        barW = 20
        bar = self._bar(self.totalDone, self.totalChecks, barW)
        pct = (self.totalDone / self.totalChecks * 100) if self.totalChecks else 0
        # plain: "  " + bar(20) + "  " + "NNN/NNN" + "  " + "PPP.P%" + "    ETA XXmXXs"
        countPlain = f"{self.totalDone:>3}/{self.totalChecks}"
        pctPlain = f"{pct:5.1f}%"
        etaPlain = f"ETA {self._eta()}"
        content = f" {bar}  {W}{countPlain}{R}  {D}{pctPlain}{R}    {D}{etaPlain}{R}"
        return f"  {D}│{R}{_vpad(content, self._W)}{D}│{R}"

    def _lineTally(self) -> str:
        D = Colors.DIM; R = Colors.RESET
        G = Colors.GREEN; RD = Colors.BRIGHT_RED; Y = Colors.YELLOW; C = Colors.CYAN
        c = self.counts
        # A space always follows each icon before its count: some terminal
        # fonts render ⚠ (and other symbols) with emoji-style double-width
        # presentation, which visually collides with an immediately-adjacent
        # digit if there is no gap between them.
        tally = (f" {G}✓ {c['safe']}{R} SAFE  "
                 f"{RD}✗ {c['critical']}{R} CRIT  "
                 f"{Y}⚠ {c['warning']}{R} WARN  "
                 f"{D}⊘ {c['skipped']}{R} SKIP  "
                 f"{C}ℹ {c['info']}{R} INFO")
        return f"  {D}│{R}{_vpad(tally, self._W)}{D}│{R}"

    def _lineBottom(self) -> str:
        D = Colors.DIM; R = Colors.RESET
        return f"  {D}╰{'─' * self._W}╯{R}"

    # ── full frame ──────────────────────────────────────────

    def _buildFrame(self) -> str:
        lines = [
            self._lineTopSafe(),
            self._lineHeaders(),
            self._lineSepInner(),
        ]
        for i, cat in enumerate(self.categoryOrder):
            lines.append(self._lineCatRow(cat, i))
        lines.append(self._lineBlank())
        lines.append(self._lineSepFull())
        lines.append(self._lineProgress())
        lines.append(self._lineTally())
        lines.append(self._lineBottom())
        return "\n".join(lines)

    def _render(self, first: bool = False):
        # Redraw in place using RELATIVE cursor movement (not save/restore).
        # Absolute save/restore (\033[s / \033[u) breaks the moment the terminal
        # scrolls, which made the panel reprint and stack down the screen. After
        # the first draw we move the cursor up by exactly panelHeight lines and
        # rewrite each line (clearing it first), so the same table updates in
        # place. The caller guarantees the panel fits the terminal height.
        lines = self._buildFrame().split("\n")
        if not first:
            sys.stdout.write(f"\033[{self.panelHeight}A")  # up to panel top
        out = []
        for ln in lines:
            out.append("\033[2K" + ln)   # clear line, then content
        sys.stdout.write("\r" + "\n".join(out) + "\n")
        sys.stdout.flush()

    # ── public API ──────────────────────────────────────────

    def onCheckComplete(self, category: str, label: str, status: str):
        """Called after each check completes. Updates stats and redraws."""
        self.activeCategory = category
        self.categoryDone[category] = self.categoryDone.get(category, 0) + 1
        self.totalDone += 1

        bucket = status.lower()
        if bucket in self.counts:
            self.counts[bucket] += 1

        if status not in ("SAFE", "INFO"):
            self.findings.append((status, label))

        self._render()

    def finish(self):
        """Restore cursor and print completion message."""
        Terminal.showCursor()
        elapsed = time.time() - self.startTime
        mins = int(elapsed) // 60
        secs = int(elapsed) % 60
        print(f"\n  {Colors.GREEN}✓{Colors.RESET} {Colors.BOLD}Audit complete{Colors.RESET} in {mins}m{secs:02d}s\n")


# Global dashboard reference for signal handler
_active_dashboard: Optional['HUDDashboard'] = None


def _signalHandler(signum, frame):
    """Restore terminal on Ctrl+C."""
    Terminal.showCursor()
    print(f"\n\n  {Colors.YELLOW}⚠ Audit interrupted by user (Ctrl+C){Colors.RESET}\n")
    sys.exit(130)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  GENERAL UTILITIES
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def which(prog: str) -> Optional[str]:
    return shutil.which(prog)


def runLocal(cmd: List[str], timeout: Optional[int] = None) -> Tuple[int, str, str]:
    """Execute a local subprocess and return (returncode, stdout, stderr)."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return -1, "", "timeout"


def htmlEscape(s: str) -> str:
    return html.escape(s, quote=True)


def normalizeForMatch(s: str) -> str:
    """Normalize line endings while preserving newlines for multi-line regex."""
    return (s or "").replace("\r\n", "\n").replace("\r", "\n")


def bucketFromLevel(level: str) -> str:
    """Map granular severity labels to the three evaluation buckets."""
    lvl = (level or "").strip().lower()
    if lvl in ("critical", "high"):
        return "critical"
    if lvl in ("warning", "medium"):
        return "warning"
    return "info"


SERVICE_ERRORS = [
    "can't find service",
    "service not found",
    "failed to find service",
    "does not exist",
    "cmd: can't find",
]


def isServiceError(output: str) -> bool:
    """Return True when *output* indicates a missing Android service."""
    if not output:
        return False
    lower = output.lower().strip()
    for indicator in SERVICE_ERRORS:
        if indicator in lower and len(lower) < _SVC_ERROR_MAX_LEN:
            return True
    return False


def isAdbTransportError(output: str) -> bool:
    """Return True when *output* looks like an ADB transport / connection error."""
    if not output:
        return False
    lower = output.lower().strip()
    if len(lower) > _ADB_ERROR_MAX_LEN:
        return False
    return any(sig in lower for sig in ADB_TRANSPORT_ERRORS)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  ADB HELPERS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def listAdbDevices() -> list:
    code, out, _ = runLocal(["adb", "devices", "-l"])
    if code != 0:
        return []
    lines = [ln.strip() for ln in out.splitlines()[1:] if ln.strip()]
    devices = []
    for ln in lines:
        parts = ln.split()
        if not parts:
            continue
        serial = parts[0]
        state = parts[1] if len(parts) > 1 else "unknown"
        desc = " ".join(parts[2:]) if len(parts) > 2 else ""
        devices.append({"serial": serial, "state": state, "desc": desc})
    return devices


def pickDefaultSerial(userSerial: Optional[str]) -> Optional[str]:
    if userSerial:
        return userSerial
    devs = listAdbDevices()
    healthy = [d for d in devs if d["state"] == "device"]
    if len(healthy) == 1:
        return healthy[0]["serial"]
    return None


def explainAdbDevicesAndExit(exitCode: int = 2):
    devs = listAdbDevices()
    if not devs:
        msg = (
            "No ADB devices detected.\n\n"
            "Troubleshooting:\n"
            "   Enable Developer options and USB debugging on the device\n"
            "   Trust this computer on the device prompt\n"
            "   Run: adb kill-server && adb start-server\n"
            "   Check USB cable/port or try: adb tcpip 5555; adb connect <ip>:5555\n"
        )
        print(msg, file=sys.stderr)
        sys.exit(exitCode)
    lines = ["Detected ADB endpoints (use --serial <id>):"]
    for d in devs:
        lines.append(f"  - {d['serial']:>24}   {d['state']:<12}   {d['desc']}")
    lines.append("\nNotes:")
    lines.append("   Only devices in state 'device' are usable.")
    lines.append("   If you see 'unauthorized', unlock the phone and accept the RSA fingerprint dialog.")
    lines.append("   If multiple 'device' entries exist, pass --serial <id>.")
    print("\n".join(lines), file=sys.stderr)
    sys.exit(exitCode)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  DEVICE INTERFACES
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

class ShellResult:
    """One device command's result with the streams kept apart.

    The engine used to receive stdout and stderr already concatenated, which
    left it guessing whether text such as "Permission denied" was evidence or
    a failure to collect evidence. Keeping the streams separate, along with
    the exit status, is what lets a check tell "I looked and found nothing"
    apart from "I could not look". ``code`` is None on transports that cannot
    report one, such as a UART console.
    """

    __slots__ = ("out", "err", "code")

    def __init__(self, out: str = "", err: str = "", code: Optional[int] = 0):
        self.out = (out or "").replace("\r", "")
        self.err = (err or "").replace("\r", "")
        self.code = code

    @property
    def merged(self) -> str:
        """Legacy view: stdout and stderr joined, as callers saw before."""
        return (self.out + (("\n" + self.err) if self.err.strip() else "")).strip()


class Device:
    """Abstract shell runner - subclass for ADB or SSH."""

    def shellEx(self, command: str) -> ShellResult:
        raise NotImplementedError()

    def shell(self, command: str) -> str:
        """Merged stdout+stderr view, kept for callers that only want text."""
        return self.shellEx(command).merged

    def idString(self) -> str:
        raise NotImplementedError()


class AdbDevice(Device):
    """Execute commands on an Android device through ADB."""

    def __init__(self, serial: Optional[str]):
        self.serial = serial

    def adbArgs(self) -> List[str]:
        return ["adb"] + (["-s", self.serial] if self.serial else [])

    def checkConnected(self) -> None:
        code, _, _ = runLocal(self.adbArgs() + ["get-state"])
        if code != 0:
            _, devs, _ = runLocal(["adb", "devices", "-l"])
            raise RuntimeError("No ADB device detected or unauthorized. Output:\n" + devs)

    def shellEx(self, command: str) -> ShellResult:
        code, out, err = runLocal(self.adbArgs() + ["shell", command])
        res = ShellResult(out, err, code)

        if isAdbTransportError(res.merged):
            runLocal(self.adbArgs() + ["reconnect"])
            time.sleep(2)
            runLocal(self.adbArgs() + ["wait-for-device"], timeout=10)
            time.sleep(1)
            code2, out2, err2 = runLocal(self.adbArgs() + ["shell", command])
            return ShellResult(out2, err2, code2)
        return res

    def idString(self) -> str:
        return self.serial or "(unknown-serial)"


class SshDevice(Device):
    """Execute commands on a device over SSH (paramiko)."""

    def __init__(self, host: str, port: int, user: str, password: str,
                 trust_on_first_use: bool = False):
        try:
            import paramiko
        except Exception:
            print("ERROR: paramiko is required for SSH mode. Install with: pip install paramiko", file=sys.stderr)
            sys.exit(1)

        self.paramiko = paramiko
        self.host = host
        self.port = port
        self.user = user
        self.password = password

        self.client = self.paramiko.SSHClient()
        self.client.load_system_host_keys()
        if trust_on_first_use:
            # User explicitly opted in via --ssh-tofu. Print a clear warning
            # so this never happens by accident or unnoticed.
            print(
                f"{Colors.YELLOW}⚠ SSH host-key trust-on-first-use enabled (--ssh-tofu).{Colors.RESET}\n"
                f"{Colors.YELLOW}  First connections will silently trust any host key; "
                f"vulnerable to MITM during the first handshake.{Colors.RESET}\n"
                f"{Colors.YELLOW}  Only use this on controlled lab / CI networks.{Colors.RESET}",
                file=sys.stderr,
            )
            self.client.set_missing_host_key_policy(self.paramiko.AutoAddPolicy())
        else:
            # Safe default: refuse to connect to hosts whose key is not
            # already in the user's known_hosts. Pre-populate with
            # 'ssh-keyscan -H host >> ~/.ssh/known_hosts' or pass --ssh-tofu.
            self.client.set_missing_host_key_policy(self.paramiko.RejectPolicy())
        try:
            self.client.connect(hostname=host, port=port, username=user,
                                password=password, look_for_keys=False,
                                allow_agent=False, timeout=20)
        except self.paramiko.SSHException as e:
            msg = str(e)
            if "not found in known_hosts" in msg.lower() or "Server" in msg:
                print(
                    f"ERROR: SSH host key for {host}:{port} is not in known_hosts.\n"
                    f"  Either pre-populate it on the auditor machine:\n"
                    f"    ssh-keyscan -H -t ed25519,rsa {host} >> ~/.ssh/known_hosts\n"
                    f"  Or, if you accept the trust-on-first-use risk, pass --ssh-tofu.",
                    file=sys.stderr,
                )
            else:
                print(f"ERROR: SSH connection failed: {e}", file=sys.stderr)
            sys.exit(1)
        except (paramiko.AuthenticationException, OSError) as e:
            print(f"ERROR: SSH connection failed: {e}", file=sys.stderr)
            sys.exit(1)

    def shellEx(self, command: str) -> ShellResult:
        try:
            # Wrap in sh -c so that pipes, redirects, &&, || all work and the
            # remote shell's PATH (including /system/bin on Android) is active.
            stdin, stdout, stderr = self.client.exec_command(
                f"sh -c {shlex.quote(command)}", timeout=30
            )
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            code = stdout.channel.recv_exit_status()
            return ShellResult(out, err, code)
        except Exception as e:
            return ShellResult("", f"[SSH Error] {e}", None)

    def idString(self) -> str:
        return f"{self.user}@{self.host}:{self.port}"

    def close(self):
        try:
            self.client.close()
        except Exception:
            pass


# Common baud rates for UART auto-detection (ordered by popularity)
UART_COMMON_BAUDS = [115200, 9600, 38400, 57600, 19200, 230400, 460800, 921600, 4800, 1200]

class UartDevice(Device):
    """Execute commands on a device over UART serial console (pyserial)."""

    def __init__(self, port: str, baud: int = 0):
        try:
            import serial
        except ImportError:
            print("ERROR: pyserial is required for UART mode. Install with: pip install pyserial",
                  file=sys.stderr)
            sys.exit(1)

        self.serial_mod = serial
        self.port = port
        self.baud = baud
        self._shell_uid = None  # cached after probe

        if baud == 0:
            self.baud = self._autoBaud()

        try:
            self.conn = self.serial_mod.Serial(
                port=self.port,
                baudrate=self.baud,
                timeout=3,
                write_timeout=3,
            )
        except self.serial_mod.SerialException as e:
            print(f"ERROR: Cannot open UART port {port}: {e}", file=sys.stderr)
            sys.exit(1)

        # Flush any leftover data
        time.sleep(0.3)
        self.conn.reset_input_buffer()
        self.conn.reset_output_buffer()

    def _autoBaud(self) -> int:
        """Try common baud rates and return the first one that gives a coherent shell response."""
        print(f"{Colors.BRIGHT_CYAN}⟳ Auto-detecting baud rate on {self.port}...{Colors.RESET}")
        for rate in UART_COMMON_BAUDS:
            try:
                conn = self.serial_mod.Serial(
                    port=self.port, baudrate=rate, timeout=2, write_timeout=2
                )
                time.sleep(0.3)
                conn.reset_input_buffer()
                # Send a newline to trigger a prompt, then echo test
                conn.write(b"\n")
                time.sleep(0.3)
                conn.reset_input_buffer()
                conn.write(b"echo HARDAX_BAUD_OK\n")
                time.sleep(1)
                resp = conn.read(conn.in_waiting or 256).decode("utf-8", errors="replace")
                conn.close()
                if "HARDAX_BAUD_OK" in resp:
                    print(f"  {Colors.GREEN}✓ Detected baud rate: {rate}{Colors.RESET}")
                    return rate
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                continue
        print(f"  {Colors.BRIGHT_RED}✗ Auto-detection failed. Defaulting to 115200.{Colors.RESET}")
        print(f"  {Colors.YELLOW}  Tip: specify --baud manually if the device uses a non-standard rate.{Colors.RESET}")
        return 115200

    _UART_MAX_BUF = 4 * 1024 * 1024  # 4 MB max buffer per command

    def _sendRecv(self, command: str, timeout: float = 10) -> str:
        """Send a command over UART and collect the output."""
        # Use a unique marker to delimit command output (hex random to avoid collisions)
        marker = f"__HARDAX_{os.urandom(8).hex()}__"
        wrapped = f"{command}; echo {marker}\n"

        self.conn.reset_input_buffer()
        self.conn.write(wrapped.encode("utf-8"))
        self.conn.flush()

        buf = b""
        marker_bytes = marker.encode("utf-8")
        deadline = time.time() + timeout
        while time.time() < deadline:
            waiting = self.conn.in_waiting
            if waiting:
                buf += self.conn.read(waiting)
                if marker_bytes in buf:
                    break
                if len(buf) > self._UART_MAX_BUF:
                    break
            else:
                time.sleep(0.1)

        text = buf.decode("utf-8", errors="replace")

        # Strip the echoed command line and the marker line.
        # Strategy: find the first line containing the marker echo command,
        # then collect everything between that line and the marker output.
        lines = text.splitlines()
        out_lines = []
        started = False
        # Build a match string from the full wrapped command for exact echo detection
        echo_sig = f"echo {marker}"
        for ln in lines:
            if not started:
                # Look for the echoed command line (contains our unique marker echo)
                if echo_sig in ln:
                    started = True
                    continue
                continue
            if marker in ln:
                break
            out_lines.append(ln)
        return "\n".join(out_lines).strip()

    def shellEx(self, command: str) -> ShellResult:
        try:
            # A serial console interleaves both streams on one wire and returns
            # no exit status, so everything is reported as stdout with an
            # unknown code rather than inventing a success the wire never gave.
            return ShellResult(self._sendRecv(command), "", None)
        except self.serial_mod.SerialException as e:
            print(f"\n{Colors.BRIGHT_RED}✗ UART connection lost: {e}{Colors.RESET}", file=sys.stderr)
            raise RuntimeError(f"UART connection lost: {e}") from e
        except Exception as e:
            return ShellResult("", f"[UART Error] {e}", None)

    def idString(self) -> str:
        return f"uart:{self.port}@{self.baud}"

    def probeShell(self) -> dict:
        """Probe the UART shell environment and return info dict."""
        info = {}
        info["uid"] = self._sendRecv("id 2>/dev/null").strip()
        info["shell"] = self._sendRecv("which sh 2>/dev/null || command -v sh 2>/dev/null").strip()
        info["bash"] = self._sendRecv("which bash 2>/dev/null || command -v bash 2>/dev/null").strip()
        info["uname"] = self._sendRecv("uname -a 2>/dev/null").strip()
        info["is_root"] = "uid=0(" in info.get("uid", "")
        info["is_android"] = self._sendRecv(
            "test -f /system/build.prop && echo YES 2>/dev/null"
        ).strip() == "YES"
        info["has_getprop"] = self._sendRecv(
            "command -v getprop >/dev/null 2>&1 && echo YES"
        ).strip() == "YES"
        info["has_busybox"] = self._sendRecv(
            "command -v busybox >/dev/null 2>&1 && echo YES"
        ).strip() == "YES"
        info["has_toybox"] = self._sendRecv(
            "command -v toybox >/dev/null 2>&1 && echo YES"
        ).strip() == "YES"
        info["path"] = self._sendRecv("echo $PATH").strip()
        self._shell_uid = info["uid"]
        return info

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  COMMAND EXECUTION ENGINE
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def splitUnquotedPipes(text: str, limit: int = 0) -> List[str]:
    """Split *text* on "|" characters that sit outside quotes, stopping at "||".

    A naive text.split("|") tears apart the pattern in
        grep -vE '127.0.0.1|::1|localhost'
    leaving a stage with an unterminated quote, and also treats the "||"
    fallback branch as if it were another filter. Both produce a filter that
    silently matches nothing, which for an inverted grep means every line
    survives and loopback traffic is reported as an external connection.
    """
    parts: List[str] = []
    cur: List[str] = []
    quote = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch == "|":
            # "||" begins the alternative command, not another pipeline stage.
            if i + 1 < len(text) and text[i + 1] == "|":
                break
            parts.append("".join(cur))
            cur = []
            if limit and len(parts) >= limit:
                parts.append(text[i + 1:])
                return parts
        else:
            cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def applyFilters(output: str, original: str) -> str:
    """
    Emulate a shell pipeline (grep, head, tail) in Python so we can
    re-apply filters on locally captured command output.
    """
    if not output:
        return output

    lines = output.splitlines()

    head = splitUnquotedPipes(original, limit=1)
    pipe = head[1] if len(head) > 1 else ""
    if not pipe:
        return "\n".join(lines)

    stages = [s.strip() for s in splitUnquotedPipes(pipe) if s.strip()]

    headN = None
    tailN = None
    greps = []

    for st in stages:
        if st.startswith("grep"):
            mflags = re.search(r"(^|\s)-([iEvF]+)", st)
            flags = set(mflags.group(2)) if mflags else set()
            pm = re.search(r"""'(.*?)'|"(.*?)"|(\S+)$""", st)
            if not pm:
                continue
            pattern = pm.group(1) or pm.group(2) or pm.group(3)
            greps.append((flags, pattern))
        elif st.startswith("head"):
            m = re.search(r"head\s+-?(\d+)", st)
            if m:
                headN = int(m.group(1))
        elif st.startswith("tail"):
            m = re.search(r"tail\s+-?(\d+)", st)
            if m:
                tailN = int(m.group(1))

    filtered = lines
    for flags, pattern in greps:
        ignoreCase = "i" in flags
        invert = "v" in flags
        fixed = "F" in flags

        if fixed:
            needle = pattern if not ignoreCase else pattern.lower()
            def matchFn(s, _n=needle, _ic=ignoreCase):
                h = s if not _ic else s.lower()
                return _n in h
        else:
            try:
                rx = re.compile(pattern, re.IGNORECASE if ignoreCase else 0)
                def matchFn(s, _rx=rx):
                    return bool(_rx.search(s))
            except re.error:
                needle = pattern if not ignoreCase else pattern.lower()
                def matchFn(s, _n=needle, _ic=ignoreCase):
                    h = s if not _ic else s.lower()
                    return _n in h

        if invert:
            filtered = [ln for ln in filtered if not matchFn(ln)]
        else:
            filtered = [ln for ln in filtered if matchFn(ln)]

    if tailN is not None and tailN > 0:
        filtered = filtered[-tailN:]
    elif tailN == 0:
        filtered = []
    if headN is not None and headN >= 0:
        filtered = filtered[:headN]

    return "\n".join(filtered)


def executeWithFallback(device: Device, command: str,
                        showCommands: bool = False,
                        isRooted: Optional[bool] = None,
                        rootMethod: str = "none") -> str:
    """
    Smart execution for netstat/ss network commands.
    Tries multiple strategies: root → non-root → drop -p → swap tool.
    Non-network commands pass straight through.
    """

    def isNetOrSs(cmd: str) -> bool:
        cl = cmd.lower()
        return ("netstat" in cl) or bool(re.search(r"\bss\b", cl))

    def startsWithNetTool(block: str) -> bool:
        """True only when the block *is* a network command rather than a shell
        script that happens to mention one.

        The fallback executor rewrites the text before the first "|" and runs
        it on its own to try su, drop -p and swap netstat for ss. That is only
        valid when that leading text is the whole network command. On a script
        such as
            P=$(getprop x); if [ -z "$P" ] || [ "$P" = "0" ]; then ...
        the first "|" is the first character of "||", so the base becomes an
        unterminated "if" and the device receives a syntax error instead of the
        check. Restricting the executor to blocks that actually begin with a
        network tool keeps the netstat/ss fallback working and leaves every
        other command untouched.
        """
        b = block.strip()
        b = re.sub(r"^\(\s*", "", b)                       # leading subshell
        b = re.sub(r"^su\s+-c\s+(['\"])", "", b)            # su -c 'netstat ...
        b = re.sub(r"^(?:/system/bin/|/bin/)?", "", b.strip())
        return bool(re.match(r"(netstat|ss)\b", b, re.IGNORECASE))

    def splitAlternatives(src: str) -> list:
        s = re.sub(
            r"^\s*(?:/system/bin/)?sh\s+-[a-z]*c\s+(['\"])(.*?)\1\s*$",
            r"\2", src.strip(), flags=re.IGNORECASE,
        )
        s = s.replace("\r\n", "\n").replace("\r", "\n")
        blocks = re.split(r"\n\s*\n+", s.strip())
        return [b for b in blocks if startsWithNetTool(b)]

    def splitPipeline(block: str):
        if "|" not in block:
            return block.strip(), ""
        base, rest = block.split("|", 1)
        return base.strip(), ("|" + rest.strip())

    def dropPidFlag(cmd: str) -> str:
        def _rmP(m):
            f = m.group(1)
            f2 = f.replace("p", "")
            return "-" + f2 if f2 else ""
        return re.sub(r"\s-(\w+)", _rmP, cmd)

    def swapTool(cmd: str):
        if re.match(r"(?i)^\s*netstat\b", cmd):
            return re.sub(r"(?i)^\s*netstat\b", "ss", cmd, count=1)
        if re.match(r"(?i)^\s*ss\b", cmd):
            return re.sub(r"(?i)^\s*ss\b", "netstat", cmd, count=1)
        return None

    def outputReason(txt: str):
        if not txt or not txt.strip():
            return False, "empty output"
        lower = txt.lower()
        for bad in ["not found", "invalid", "permission denied", "cannot open", "no such"]:
            if bad in lower:
                return False, bad
        lines = [l for l in txt.strip().split("\n") if l.strip()]
        if len(lines) <= 1 and lines and ("proto" in lines[0].lower() or "state" in lines[0].lower()):
            return False, "header-only"
        return True, "ok"

    # Non-network commands go straight through
    if not isNetOrSs(command):
        if NET_DEBUG:
            print("[net-debug] non-network command -> bypass executor")
        return device.shell(command)

    blocks = splitAlternatives(command)
    if NET_DEBUG:
        print("[net-debug] alternatives: %d block(s)" % len(blocks))
    if not blocks:
        return device.shell(command)

    _nativeSu = rootMethod not in ("uart-root", "ssh-root", "adbd-root")

    def _suWrap(cmd: str) -> str:
        return "su -c %s" % shlex.quote(cmd)

    for block in blocks:
        baseCmd, pipeline = splitPipeline(block)

        candidates = []
        if _nativeSu and (isRooted or isRooted is None):
            candidates.append(_suWrap(baseCmd))
        candidates.append(baseCmd)

        noP = dropPidFlag(baseCmd)
        if noP != baseCmd:
            if _nativeSu and (isRooted or isRooted is None):
                candidates.append(_suWrap(noP))
            candidates.append(noP)

        swapped = swapTool(baseCmd)
        if swapped:
            if _nativeSu and (isRooted or isRooted is None):
                candidates.append(_suWrap(swapped))
            candidates.append(swapped)
            swappedNoP = dropPidFlag(swapped)
            if swappedNoP != swapped:
                if _nativeSu and (isRooted or isRooted is None):
                    candidates.append(_suWrap(swappedNoP))
                candidates.append(swappedNoP)

        if NET_DEBUG:
            print("[net-debug] candidates (%d):" % len(candidates))
            for c in candidates:
                print("  - %s" % c)

        for cand in candidates:
            if showCommands:
                # Width-aware: a su-wrapped netstat/ss candidate can be very
                # long, and this line previously had no cap at all, forcing
                # the terminal to wrap or scroll sideways on every attempt.
                print("  -> Trying: %s" % _fitLine(len("  -> Trying: "), cand))
            raw = device.shell(cand)
            ok, why = outputReason(raw)
            if not ok:
                if NET_DEBUG:
                    print("[net-debug] reject: %s" % why)
                continue
            if NET_DEBUG:
                print("[net-debug] winner: %s" % cand)
            pipelineSrc = baseCmd + (" " + pipeline if pipeline else "")
            return applyFilters(raw, pipelineSrc)

    return ""


def executeWithFallbackEx(device: Device, command: str,
                          showCommands: bool = False,
                          isRooted: Optional[bool] = None,
                          rootMethod: str = "none") -> ShellResult:
    """Stream-aware wrapper around :func:`executeWithFallback`.

    Ordinary commands go straight to the transport so stdout, stderr and the
    exit status stay separate, which is what lets the caller tell a failed
    probe from an empty one. The netstat/ss fallback path tries several
    candidate commands and filters the winner locally, so its output cannot be
    attributed to a single invocation; that path returns the filtered text as
    stdout, matching the behaviour it has always had.
    """
    if not command:
        return ShellResult("", "", 0)

    cl = command.lower()
    isNetOrSs = ("netstat" in cl) or bool(re.search(r"\bss\b", cl))
    if not isNetOrSs:
        return device.shellEx(command)

    return ShellResult(
        executeWithFallback(device, command, showCommands,
                            isRooted=isRooted, rootMethod=rootMethod),
        "", 0)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  ROOT DETECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# Commands that reach the Android framework through binder. When binder is
# unreachable every one of these returns a transaction failure, which is a
# property of the shell's SELinux domain rather than of the device's security
# posture, so they must not be scored.
_BINDER_TOOLS = re.compile(
    r"(?:^|[|;&(`]|\$\()\s*(?:/system/bin/)?"
    r"(?:dumpsys|cmd|pm|am|wm|settings|appops|content|service|input|bmgr|"
    r"telecom|media|ime|device_config|locksettings)\b"
)


def commandNeedsBinder(command: str) -> bool:
    """True when a command cannot produce output without binder access."""
    return bool(_BINDER_TOOLS.search(command or ""))


# A safe_pattern that matches any output at all is not a pass/fail rule, it is an
# evidence collector. Reporting those as SAFE inflated the pass count: on the
# reference panel 122 of 371 SAFE results came from checks that evaluated
# nothing. They still run and still show their output, they are just reported as
# INFO so the SAFE total means "tested against a rule and passed".
ALWAYS_MATCH_PATTERNS = frozenset({".", ".*", "^.*$", "(?s).*", ".+", "^.+$"})


def probeCapabilities(device: Device) -> Dict[str, Any]:
    """Establish what this transport can actually reach before scoring anything.

    A shell confined to a vendor SELinux domain can be root and still have no
    binder access at all, in which case every dumpsys/cmd/pm/settings check
    fails identically. Detecting that once, up front, is the difference
    between reporting "not applicable on this transport" and quietly scoring
    127 failed probes as if they were audit results.
    """
    caps: Dict[str, Any] = {"binder": False, "getprop": False, "selinux": ""}

    svc = device.shellEx("service list 2>/dev/null | head -2")
    svcTxt = svc.out.strip()
    # "Found 0 services:" means binder answered but this domain sees nothing,
    # which is as unusable as no answer at all.
    caps["binder"] = bool(svcTxt) and "found 0 services" not in svcTxt.lower()

    prop = device.shellEx("getprop ro.build.version.sdk 2>/dev/null")
    caps["getprop"] = bool(prop.out.strip())

    ctx = device.shellEx("cat /proc/self/attr/current 2>/dev/null")
    caps["selinux"] = ctx.out.strip().replace("\x00", "")

    return caps


def detectRootStatus(device: Device) -> Tuple[bool, str]:
    """
    Probe the device for root access.
    Returns (isRooted, method) where method is one of:
        uart-root | ssh-root | adbd-root | magisk | su | su-present-not-working | none
    """

    # 0a. UART sessions already running as root - no su needed
    if isinstance(device, UartDevice):
        out = device.shell("id 2>/dev/null").strip()
        if out and ("uid=0(" in out or out.split()[0:1] == ["uid=0"]):
            return True, "uart-root"
        # Not root over UART - fall through to su probing below

    # 0b. SSH sessions already running as root - no su needed
    if isinstance(device, SshDevice):
        out = device.shell("id 2>/dev/null").strip()
        if out and ("uid=0(" in out or out.split()[0:1] == ["uid=0"]):
            return True, "ssh-root"
        # Not root over SSH - fall through to su probing below

    # 1. Try ADBD root (eng / userdebug builds)
    try:
        if isinstance(device, AdbDevice):
            runLocal(["adb", "start-server"])
            runLocal(device.adbArgs() + ["root"])
            out = device.shell("id 2>/dev/null")
            if out and ("uid=0(" in out or out.strip() == "0"):
                return True, "adbd-root"
    except Exception:
        pass

    # 2. Check for su binary existence
    suPath = device.shell("command -v su 2>/dev/null || which su 2>/dev/null").strip()
    hasSu = bool(suPath and "not found" not in suPath.lower())

    # Feature-detect timeout and cut
    try:
        hasTimeout = "yes" in device.shell(
            "command -v timeout >/dev/null 2>&1 && echo yes || echo no"
        ).strip().lower()
    except Exception:
        hasTimeout = False
    try:
        hasCut = "yes" in device.shell(
            "command -v cut >/dev/null 2>&1 && echo yes || echo no"
        ).strip().lower()
    except Exception:
        hasCut = False

    def suCmd(cmd: str, seconds: int = 2) -> str:
        q = shlex.quote(cmd)
        if hasTimeout:
            return device.shell(f"timeout {seconds} su -c {q} 2>/dev/null")
        return device.shell(f"su -c {q} 2>/dev/null")

    if hasSu:
        # 3a. Proof by UID
        out = suCmd("id -u", 2).strip()
        if out == "0":
            ver = suCmd("magisk --version", 2).strip() or suCmd("magisk -v", 2).strip()
            return (True, "magisk") if ver else (True, "su")

        # 3b. Proof by canonical id string
        idOut = suCmd("id", 2)
        if idOut and ("uid=0(" in idOut or "uid=0" in idOut):
            if "context=u:r:magisk:s0" in idOut:
                return True, "magisk"
            ver = suCmd("magisk --version", 2).strip() or suCmd("magisk -v", 2).strip()
            return (True, "magisk") if ver else (True, "su")

        # 3c. Proof by cut-parsed username
        if hasCut:
            who = suCmd("id | cut -d'(' -f2 | cut -d')' -f1", 2).strip()
            if who.lower() == "root":
                if not idOut:
                    idOut = suCmd("id", 2)
                if idOut and "context=u:r:magisk:s0" in idOut:
                    return True, "magisk"
                ver = suCmd("magisk --version", 2).strip() or suCmd("magisk -v", 2).strip()
                return (True, "magisk") if ver else (True, "su")

        return False, "su-present-not-working"

    return False, "none"


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  DEVICE INFORMATION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def _getPropFallback(device: Device, props: List[str]) -> str:
    for p in props:
        v = device.shell(f"getprop {p}").strip()
        if v:
            return v
    return "(unknown)"


def _getPropWithCpuinfo(device: Device, props: List[str]) -> str:
    for p in props:
        v = device.shell(f"getprop {p}").strip()
        if v:
            return v
    cpuinfo = device.shell("cat /proc/cpuinfo")
    m = re.search(r"(?i)hardware\s*:\s*(.+)", cpuinfo)
    if m:
        return m.group(1).strip()
    return "(unknown)"


# Ordered device-profile fields shared by every reporter. Kept in one place
# because the text, XLSX and HTML writers each carried their own hardcoded key
# list, so a field added to collectDeviceInfo appeared in none of them.
DEVICE_INFO_FIELDS = [
    ("model", "Model"),
    ("brand", "Brand"),
    ("manufacturer", "Manufacturer"),
    ("name", "Name"),
    ("soc_manufacturer", "SoC Vendor"),
    ("soc_model", "SoC Model"),
    ("cpu_abi", "CPU ABI"),
    ("kernel", "Kernel"),
    ("android_version", "Android"),
    ("sdk_level", "SDK Level"),
    ("build_id", "Build ID"),
    ("build_type", "Build Type"),
    ("security_patch", "Security Patch"),
    ("fingerprint", "Fingerprint"),
    ("serialno", "Serial"),
    ("selinux_mode", "SELinux Mode"),
    ("verified_boot_state", "Verified Boot"),
    ("bootloader_locked", "Bootloader Locked"),
    ("verity_mode", "dm-verity Mode"),
    ("ram_total", "RAM Total"),
    ("storage", "Storage Used"),
    ("filesystems", "Filesystems"),
    ("timezone", "Timezone"),
]


def collectDeviceInfo(device: Device) -> Dict[str, str]:
    """Pull essential device metadata for the report header."""
    model = _getPropFallback(device, ["ro.product.model", "ro.product.device", "ro.product.name"])
    brand = _getPropFallback(device, ["ro.product.brand", "ro.product.manufacturer"])
    manufacturer = _getPropFallback(device, ["ro.product.manufacturer", "ro.product.brand"])
    name = _getPropFallback(device, ["ro.product.name", "ro.product.model"])
    socManufacturer = _getPropFallback(device, ["ro.soc.manufacturer", "ro.board.platform", "ro.hardware"])
    socModel = _getPropWithCpuinfo(device, ["ro.soc.model", "ro.hardware", "ro.board.platform"])
    androidVersion = device.shell("getprop ro.build.version.release").strip()
    sdkLevel = device.shell("getprop ro.build.version.sdk").strip()
    buildId = device.shell("getprop ro.build.display.id").strip()
    fingerprint = device.shell("getprop ro.build.fingerprint").strip()
    serialno = device.shell("getprop ro.serialno").strip() or device.shell("getprop ro.boot.serialno").strip()
    timezone = device.shell("getprop persist.sys.timezone").strip()

    # Platform profile. A hardening report is read against the platform it was
    # taken from: a finding means something different on a user build with a
    # locked bootloader than on an engineering build. Collected in one shell
    # call per field so a transport that blocks one does not lose the rest.
    kernel = device.shell("uname -r 2>/dev/null").strip()
    arch = device.shell("uname -m 2>/dev/null").strip()
    cpuAbi = device.shell("getprop ro.product.cpu.abi").strip()
    buildType = device.shell("getprop ro.build.type").strip()
    buildTags = device.shell("getprop ro.build.tags").strip()
    securityPatch = device.shell("getprop ro.build.version.security_patch").strip()
    selinuxMode = device.shell("getenforce 2>/dev/null").strip()
    verifiedBoot = device.shell("getprop ro.boot.verifiedbootstate").strip()
    bootloaderLocked = device.shell("getprop ro.boot.flash.locked").strip()
    verityMode = device.shell("getprop ro.boot.veritymode").strip()
    ramTotal = device.shell(
        "awk '/MemTotal/{printf \"%.1f GB\", $2/1048576}' /proc/meminfo 2>/dev/null").strip()
    # Label each entry with the path asked for, not df's own mount-point
    # column: on Android /data resolves to a bind mount and df reports
    # /storage/emulated/0/Android/obb, which reads as nonsense in a header.
    storage = device.shell(
        "for m in /data /system /vendor; do "
        "df -h \"$m\" 2>/dev/null | awk -v m=\"$m\" 'NR==2{printf \"%s %s/%s  \", m, $3, $2}'; "
        "done").strip()
    rootfs = device.shell(
        "awk '$2==\"/\"||$2==\"/data\"||$2==\"/vendor\"{printf \"%s:%s:%s \", $2, $3, "
        "(index($4,\"ro,\")==1?\"ro\":\"rw\")}' /proc/mounts 2>/dev/null").strip()

    return {
        "model": model,
        "brand": brand,
        "manufacturer": manufacturer,
        "name": name,
        "soc_manufacturer": socManufacturer,
        "soc_model": socModel,
        "android_version": androidVersion,
        "sdk_level": sdkLevel,
        "build_id": buildId,
        "fingerprint": fingerprint,
        "serialno": serialno,
        "timezone": timezone,
        "kernel": f"{kernel} {arch}".strip(),
        "cpu_abi": cpuAbi,
        "build_type": f"{buildType} / {buildTags}".strip(" /"),
        "security_patch": securityPatch,
        "selinux_mode": selinuxMode,
        "verified_boot_state": verifiedBoot,
        "bootloader_locked": bootloaderLocked,
        "verity_mode": verityMode,
        "ram_total": ramTotal,
        "storage": storage,
        "filesystems": rootfs,
    }


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  JSON CHECK LOADING & VALIDATION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#: Check-bundle extensions the loader understands. TOML is the shipped format;
#: JSON is still read so that an external --json-dir written for an older
#: release keeps working.
CHECK_FILE_EXTENSIONS = (".toml", ".json")


def _loadChecksFromFile(path: str) -> List[Dict[str, Any]]:
    if path.lower().endswith(".toml"):
        with open(path, "rb") as fb:
            data: Any = tomllib.load(fb)
    else:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    if isinstance(data, list):
        checks = data
    elif isinstance(data, dict) and isinstance(data.get("checks"), list):
        checks = data["checks"]
    else:
        raise ValueError(f"{os.path.basename(path)} must be a list or an object with 'checks' array")

    valid = []
    for i, c in enumerate(checks, start=1):
        if not isinstance(c, dict):
            continue
        if not REQUIRED_CHECK_KEYS.issubset(c.keys()):
            missing = REQUIRED_CHECK_KEYS - set(c.keys())
            raise ValueError(f"{os.path.basename(path)}: check #{i} missing keys: {', '.join(sorted(missing))}")
        valid.append(c)
    return valid


def loadChecks(jsonPath: Optional[str], jsonDir: Optional[str]) -> List[Dict[str, Any]]:
    """Load and merge security checks from JSON file(s)."""
    merged: List[Dict[str, Any]] = []

    if jsonPath:
        if not os.path.isfile(jsonPath):
            print(f"ERROR: JSON file not found: {jsonPath}", file=sys.stderr)
            sys.exit(1)
        try:
            merged.extend(_loadChecksFromFile(jsonPath))
        except Exception as e:
            print(f"ERROR parsing {jsonPath}: {e}", file=sys.stderr)
            sys.exit(1)

    if jsonDir:
        if not os.path.isdir(jsonDir):
            print(f"ERROR: JSON directory not found: {jsonDir}", file=sys.stderr)
            sys.exit(1)
        for fname in sorted(os.listdir(jsonDir)):
            if not fname.lower().endswith(CHECK_FILE_EXTENSIONS):
                continue
            fpath = os.path.join(jsonDir, fname)
            try:
                merged.extend(_loadChecksFromFile(fpath))
            except Exception as e:
                print(f"ERROR parsing {fpath}: {e}", file=sys.stderr)
                sys.exit(1)

    if not merged:
        print("ERROR: No checks loaded. Provide --json or --json-dir.", file=sys.stderr)
        sys.exit(1)

    # Surface checks whose safe_pattern is not a valid regex. Such checks
    # silently degrade to substring matching at run time, which can flip
    # SAFE/CRITICAL results - warn so authors can fix them.
    patternIssues: List[str] = []
    for chk in merged:
        patternIssues.extend(validateCheckPattern(chk))
    if patternIssues:
        print(f"{Colors.YELLOW}⚠ {len(patternIssues)} check(s) have invalid safe_pattern "
              f"regex (will fall back to substring match):{Colors.RESET}", file=sys.stderr)
        for msg in patternIssues[:10]:
            print(f"  {msg}", file=sys.stderr)
        if len(patternIssues) > 10:
            print(f"  ... and {len(patternIssues) - 10} more", file=sys.stderr)

    return merged


def validateCheckPattern(check: Dict[str, Any]) -> List[str]:
    """Validate safe_pattern regex for a single check definition."""
    issues = []
    pattern = check.get("safe_pattern", "")
    label = check.get("label", "unknown")
    if not pattern:
        return issues
    try:
        re.compile(pattern, re.IGNORECASE | re.MULTILINE | re.DOTALL)
    except re.error as e:
        issues.append(f"[{label}] Invalid regex: {e}")
    return issues


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  CHECK EVALUATION ENGINE
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def isNullResponse(output: str) -> bool:
    """Detect settings/getprop returning literal 'null'."""
    if not output:
        return False
    return output.lower().strip() in ["null", "none", "(null)", "(none)"]


# Signatures of the device failing to *collect* evidence, as opposed to
# evidence a check should score. Each is matched against a whole output line,
# and a result counts as a probe failure only when EVERY line matches one of
# them, so a check that legitimately greps a log for "Permission denied" is
# not hijacked by its own findings.
DEVICE_FAILURE_SIGNATURES = [
    r"^cmd:\s*failure calling service",
    r"^cmd:\s*can't find\b",
    r"\bcan't find service\b",
    r"\bfailed transaction\b",
    r"\bpermission denied\b",
    r"\boperation not permitted\b",
    r"\bno such file or directory\b",
    r"\binaccessible or not found\b",
    r"^\s*\S*sh:\s.*\bnot found\b",
    r"^[\w./-]+:\s*not found$",
    r"\bi/o error\b",
    r"\bsegmentation fault\b",
    r"^\[(ssh|uart) error\]",
    r"^error:\s*device\b",
]

# A failure message is short. Beyond this many lines the output is treated as
# real evidence even if every line looks like an error, because a genuine
# finding (a long list of denied paths, say) must not be silently discarded.
_PROBE_FAIL_MAX_LINES = 4

# Tokens a check may print to declare that it could not measure the property,
# as distinct from measuring it and finding it bad. A check whose probe fails
# should print one of these rather than collapsing the failure into its
# negative branch, which is how "dumpsys ... || echo Disabled" ends up
# reporting a device insecure on evidence it never collected.
UNMEASURED_TOKENS = {
    "UNMEASURED",
    "NOT_OBSERVABLE",
    "NOT_DETERMINED",
    "NOT_APPLICABLE",
}


def isUnmeasured(stdout: str) -> str:
    """Return the token when stdout declares the property was not measured.

    The token may stand alone or lead a line that carries detail, so a check
    can say *why* and how far it got:

        UNMEASURED dirs_checked_clean enumeration_denied=82

    Detail after the token is what makes the verdict auditable, so it must not
    stop the declaration being recognised.
    """
    text = (stdout or "").strip()
    if not text:
        return ""
    first = text.split("\n", 1)[0].strip()
    head = first.split(None, 1)[0].upper() if first else ""
    return head if head in UNMEASURED_TOKENS else ""


# Cap on each captured stream in the evidence record. Long enough to show what
# the device actually returned, short enough that a check dumping a package
# list does not dominate the report.
_EVIDENCE_MAX = 4000


def probeFailure(res: "ShellResult") -> str:
    """Return a short reason when a command collected no evidence at all.

    Returns "" when the output is usable, which includes legitimately empty
    output: that means the command ran and found nothing, which is a real
    result. This is the distinction the engine previously could not draw, and
    it is why a failed probe must never reach ``empty_is_safe``.
    """
    out = res.out.strip()
    err = res.err.strip()
    text = out or err
    if not text:
        return ""

    lines = [l.strip() for l in text.split("\n") if l.strip()]
    if not lines:
        return ""

    # The line cap protects genuine findings that happen to look like errors,
    # which can only arrive on stdout. When stdout is empty the text is stderr,
    # which is diagnostics by definition: a find(1) walk that produced no hits
    # and hundreds of "Permission denied" lines searched an incomplete tree,
    # and reporting that as "nothing found" is how a partial scan passes.
    if out and len(lines) > _PROBE_FAIL_MAX_LINES:
        return ""

    for line in lines:
        if not any(re.search(sig, line, re.IGNORECASE) for sig in DEVICE_FAILURE_SIGNATURES):
            return ""

    if not out and len(lines) > 1:
        return f"{lines[0][:160]} (and {len(lines) - 1} more)"
    return lines[0][:200]


def isEmptyOrError(output: str) -> bool:
    """Detect empty output or common error strings from the device."""
    if not output:
        return True
    if isAdbTransportError(output):
        return True
    lower = output.lower().strip()
    errorIndicators = [
        "not found", "no such", "error", "exception",
        "permission denied", "invalid", "failed",
        "inaccessible", "cmd: can't find", "can't find service",
        "not supported", "service not found", "does not exist", "no output",
    ]
    if lower in ["", "(empty)", "unknown"]:
        return True
    for indicator in errorIndicators:
        if indicator in lower and len(lower) < 100:
            return True
    return False


def runChecks(device: Device, checks: List[Dict[str, Any]],
              onProgress=None, showCommands: bool = False,
              isRooted: bool = False,
              rootMethod: str = "none",
              dashboard: Optional['HUDDashboard'] = None,
              baseline_mode: Optional[str] = None,
              baseline_values: Optional[Dict[str, str]] = None,
              capabilities: Optional[Dict[str, Any]] = None) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """
    Execute every check against the device and classify the result.
    Returns (rows, counts) where rows is the full audit data.

    baseline_mode: None | "save" | "compare". When set, checks carrying a
    "baseline_key" capture their value into baseline_values ("save") or compare
    against it ("compare", mismatch -> CRITICAL). baseline_values is mutated in
    place so the caller can persist it after a "save" run.
    """
    rows: List[Dict[str, Any]] = []
    counts = {"safe": 0, "warning": 0, "critical": 0, "info": 0, "verify": 0, "skipped": 0}
    baseline_values = baseline_values if baseline_values is not None else {}
    total = len(checks)
    startTime = time.time()
    consecutiveAdbErrors = 0
    _lastCategory = None   # tracks category for section headers
    _lastLoggedPct = -1    # tracks last whole-percent logged when stdout is not a tty
    _stdoutIsTty = sys.stdout.isatty()

    for idx, chk in enumerate(checks, start=1):
        category = chk.get("category", "General")
        label = chk.get("label", "Unnamed")
        command = chk.get("command", "")
        safePattern = chk.get("safe_pattern", "")
        level = chk.get("level", "info")
        desc = chk.get("description", "")
        emptyIsSafe = chk.get("empty_is_safe", False)
        requiresOutput = chk.get("requires_output", True)
        nullIsSafe = chk.get("null_is_safe", False)
        baselineKey = chk.get("baseline_key", "")
        baselineNote = ""
        baselineResult = None
        baselineState = ""

        # Transport capability gate. A shell with no binder access makes every
        # framework command fail identically, so running them would produce
        # 100+ verdicts that describe the shell rather than the device. Gate
        # them once, name the reason, and do not score them.
        # A check may declare "binder_optional": true when it carries a probe
        # that works without the framework, for example reading
        # /data/system/packages.xml instead of asking package manager. Those
        # still run on a transport with no binder, because they degrade to the
        # file-based path rather than returning nothing.
        if (capabilities is not None and not capabilities.get("binder", True)
                and commandNeedsBinder(command)
                and not chk.get("binder_optional", False)):
            rows.append({
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "category": category,
                "evidence": {
                    "stdout": "", "stderr": "", "exit_code": None,
                    "basis": "not applicable: no binder access from this transport",
                },
                "id": chk.get("id", ""), "label": label, "level": level,
                "severity": chk.get("severity", ""), "bucket": bucketFromLevel(level),
                "status": "SKIPPED", "matched": "False", "command": command,
                "result": ("[NOT APPLICABLE] framework unreachable: this shell has no "
                           "binder access, so dumpsys/cmd/pm/settings cannot answer. "
                           "Re-run over a transport with framework access to cover this check."),
                "description": desc, "why": chk.get("why", ""),
                "risk_if_fail": chk.get("risk_if_fail", ""),
                "expected_secure_state": chk.get("expected_secure_state", ""),
                "control_area": chk.get("control_area", ""),
                "nist_800_53": chk.get("nist_800_53", ""),
                "nist_800_121": chk.get("nist_800_121", ""),
                "cis_id": chk.get("cis_id", ""),
                "cis_level": chk.get("cis_level", ""), "tags": chk.get("tags", []),
                "needs_verification": True, "baseline": "",
                "remediation": chk.get("remediation", ""),
            })
            counts["skipped"] += 1
            if dashboard:
                dashboard.onCheckComplete(category, label, "SKIPPED")
            if onProgress:
                onProgress(idx, total)
            continue

        shellRes = (executeWithFallbackEx(device, command, showCommands,
                                          isRooted=isRooted, rootMethod=rootMethod)
                    if command else ShellResult("", "", 0))
        raw = shellRes.merged
        probeFail = probeFailure(shellRes)
        # Reset per-iteration so a branch that does not set one of these cannot
        # inherit the previous check's value when the evidence record is built.
        matched = False
        outputEmpty = False
        outputIsNull = False

        # ADB transport error - SKIPPED
        if raw and isAdbTransportError(raw):
            consecutiveAdbErrors += 1
            status = "SKIPPED"
            counts["skipped"] += 1
            raw = f"[ADB ERROR] {raw.strip()}"
            matched = False
            needsVerification = False
            bucket = bucketFromLevel(level)
            outputIsNull = False

            if consecutiveAdbErrors >= 5:

                print(f"\n  {Colors.BRIGHT_RED}✗ Device unresponsive after {consecutiveAdbErrors} consecutive ADB errors.{Colors.RESET}")
                print(f"  {Colors.YELLOW}  Attempting reconnect...{Colors.RESET}")
                if isinstance(device, AdbDevice):
                    runLocal(device.adbArgs() + ["reconnect"])
                    time.sleep(3)
                    runLocal(device.adbArgs() + ["wait-for-device"], timeout=15)
                    time.sleep(2)
                    testCode, testOut, _ = runLocal(device.adbArgs() + ["shell", "echo HARDAX_ALIVE"], timeout=5)
                    if "HARDAX_ALIVE" in (testOut or ""):
                        print(f"  {Colors.GREEN}  ✓ Device reconnected! Resuming...{Colors.RESET}")
                        consecutiveAdbErrors = 0
                    else:
                        print(f"  {Colors.BRIGHT_RED}  ✗ Device still offline. Skipping remaining checks.{Colors.RESET}")
                        rows.append({
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "category": category, "label": label, "level": level,
                            "bucket": bucket, "status": "SKIPPED", "matched": "False",
                            "command": command, "result": raw,
                            "description": desc + " [⊘ Skipped - ADB connection lost]",
                            "needs_verification": False,
                        })
                        for remainingChk in checks[idx:]:
                            rows.append({
                                "category": remainingChk.get("category", "General"),
                                "label": remainingChk.get("label", "Unnamed"),
                                "command": remainingChk.get("command", ""),
                                "result": "[SKIPPED] Device offline - ADB connection lost",
                                "status": "SKIPPED",
                                "description": remainingChk.get("description", ""),
                            })
                            counts["skipped"] += 1
                        break
        # Service not found error (e.g. "Can't find service: bluetooth_manager") - SKIPPED
        elif raw and isServiceError(raw):
            status = "SKIPPED"
            counts["skipped"] += 1
            raw = f"[SERVICE N/A] {raw.strip()}"
            matched = False
            needsVerification = False
            bucket = bucketFromLevel(level)
            outputIsNull = False
        elif probeFail:
            # The command did not collect evidence: a binder transaction that
            # failed, a path that could not be read, a binary that is absent.
            # That is not a finding and it is not a clean result either, so it
            # routes to manual verification and deliberately bypasses
            # empty_is_safe. Reporting SAFE here is how an audit that never
            # happened used to look identical to one that passed.
            consecutiveAdbErrors = 0
            status = "VERIFY"
            counts["verify"] += 1
            needsVerification = True
            raw = f"[NOT DETERMINED] {probeFail}"
            matched = False
            bucket = bucketFromLevel(level)
            outputIsNull = False
        else:
            consecutiveAdbErrors = 0
            # Match against stdout only. Merging stderr in meant a failure
            # message could satisfy (or break) a safe_pattern and be scored as
            # if it were evidence from the device.
            normalized = normalizeForMatch(shellRes.out).strip()
            bucket = bucketFromLevel(level)
            matched = False
            needsVerification = False

            # Judge emptiness from stdout alone for the same reason as the
            # pattern match above. A probe that genuinely failed has already
            # been routed to VERIFY, so anything reaching here that looks
            # empty really is "the command ran and found nothing".
            outputEmpty = isEmptyOrError(shellRes.out)
            outputIsNull = isNullResponse(shellRes.out)

            if safePattern:
                try:
                    matched = bool(re.search(safePattern, normalized,
                                             re.IGNORECASE | re.MULTILINE | re.DOTALL))
                except re.error:
                    matched = safePattern.lower() in normalized.lower()

            # Determine status
            unmeasured = isUnmeasured(shellRes.out)
            if unmeasured:
                # The check ran and told us it could not measure the property.
                # That is manual-review territory, never a finding and never a
                # pass, whatever the safe_pattern would have said.
                status = "VERIFY"
                counts["verify"] += 1
                needsVerification = True
                matched = False
            elif outputIsNull:
                nullInPattern = safePattern and "null" in safePattern.lower()
                if nullIsSafe or nullInPattern:
                    status = "SAFE"
                    counts["safe"] += 1
                else:
                    status = "VERIFY"
                    counts["verify"] += 1
                    needsVerification = True
            elif matched:
                status = ("INFO" if safePattern in ALWAYS_MATCH_PATTERNS
                          else "SAFE")
                # Derive the counter from the status just assigned. Writing the
                # two independently is what let counts["safe"] keep counting
                # rows that were reported INFO.
                counts[status.lower()] += 1
            elif outputEmpty:
                if emptyIsSafe:
                    status = "SAFE"
                    counts["safe"] += 1
                elif requiresOutput and bucket in ("critical", "warning"):
                    status = "VERIFY"
                    counts["verify"] += 1
                    needsVerification = True
                else:
                    status = "INFO"
                    counts["info"] += 1
            else:
                if bucket == "critical":
                    status = "CRITICAL"
                    counts["critical"] += 1
                elif bucket == "warning":
                    status = "WARNING"
                    counts["warning"] += 1
                else:
                    status = "INFO"
                    counts["info"] += 1

            # Baseline capture / comparison (tamper detection). When a check
            # carries a "baseline_key" and the engine runs in baseline mode,
            # the captured value is either recorded (--save-baseline) or
            # compared against a known-good baseline (--baseline). A changed
            # value is a CRITICAL tamper indicator and overrides the generic
            # safe_pattern classification above.
            if baselineKey and baseline_mode:
                _bval = normalized
                _unavail = (not _bval) or outputEmpty or outputIsNull
                counts[status.lower()] = counts.get(status.lower(), 0) - 1
                if baseline_mode == "save":
                    if _unavail:
                        status = "INFO"; baselineState = "no-value"
                        baselineNote = "no value to record"
                    else:
                        baseline_values[baselineKey] = _bval
                        status = "SAFE"; baselineState = "recorded"
                        baselineNote = "value recorded to baseline"
                        baselineResult = _bval
                else:  # compare
                    if baselineKey not in baseline_values:
                        status = "VERIFY"; needsVerification = True
                        baselineState = "missing"
                        baselineNote = "no baseline entry (run --save-baseline first)"
                    elif _unavail:
                        # The baseline recorded a value for this key, but the
                        # device returned none this run. Transport/service errors
                        # are already SKIPPED upstream, so on the same build a
                        # value that was readable at capture time going missing
                        # is a tamper / evasion indicator - fail closed rather
                        # than letting an attacker silence the check by emitting
                        # nothing.
                        status = "CRITICAL"; baselineState = "unreadable"
                        needsVerification = False
                        baselineNote = ("TAMPER/evasion: baseline has a value but the "
                                        "device returned none this run")
                        baselineResult = (f"BASELINE VALUE UNREADABLE | baseline={baseline_values[baselineKey]} "
                                          f"| current=(empty/error)")
                    elif _bval == baseline_values[baselineKey]:
                        status = "SAFE"; baselineState = "match"
                        baselineNote = "matches known-good baseline"
                        baselineResult = _bval
                    else:
                        status = "CRITICAL"; baselineState = "mismatch"
                        baselineNote = "TAMPER: value differs from baseline"
                        baselineResult = (f"BASELINE MISMATCH | baseline={baseline_values[baselineKey]} "
                                          f"| current={_bval}")
                counts[status.lower()] = counts.get(status.lower(), 0) + 1

        # Live output
        try:
            elapsed = time.time() - startTime
            avgTime  = elapsed / idx if idx > 0 else 0
            remaining = int(avgTime * (total - idx))
            etaStr   = f"{remaining // 60}m{remaining % 60:02d}s" if remaining >= 60 else f"{remaining}s"
            percentage = (idx / total) * 100

            sc, sym = HUDDashboard._STATUS_FMT.get(status, (Colors.CYAN, "ℹ"))

            if showCommands:
                # Category header when section changes: one boxless hairline
                # rule instead of a 3-line box, since this repeats once per
                # category (~28 times in a full audit) - a box that heavy
                # scrolling past 28 times is exactly the fatigue a full audit
                # log should not have.
                if category != _lastCategory:
                    if _lastCategory is not None:
                        print()
                    catTotal = sum(1 for c in checks if c.get("category", "General") == category)
                    print(f"  {_titledRule(category.upper(), f'({catTotal} checks)')}")
                    _lastCategory = category

                # Per-check line with counter
                rPreview = (raw or "").strip().split("\n")[0].replace("\r", "")
                if len(rPreview) > 30:
                    rPreview = rPreview[:29] + "…"

                lbl = label[:40] + "…" if len(label) > 40 else label
                counter = f"[{idx:03d}/{total}]"
                print(
                    f"  {Colors.DIM}{counter}{Colors.RESET} "
                    f"{sc}{sym}{Colors.RESET} "
                    f"{Colors.BRIGHT_WHITE}{lbl:<41}{Colors.RESET} "
                    f"{Colors.DIM}→ {Colors.RESET}{sc}{rPreview or '(empty)'}{Colors.RESET}"
                )

                # For critical/warning show the command and remediation. Kept
                # neutral (DIM), not tinted by the finding's severity colour:
                # severity colour is reserved for the status icon and its
                # immediate payload above, never for extended text below it -
                # that discipline is what keeps a long scrolling log from
                # turning into a wash of unrelated colour.
                if status in ("CRITICAL", "WARNING") and command:
                    # Width-aware, not a fixed 60/70-char guess: neither line
                    # can ever be wider than the real terminal, so nothing in
                    # --show-commands mode needs horizontal scrolling.
                    cmdShort = _fitLine(len("  " + " " * 10 + " └─ $ "), command, minLen=30)
                    print(f"  {Colors.DIM}{'':>10} └─ $ {cmdShort}{Colors.RESET}")
                    remText = chk.get("remediation", "")
                    if remText:
                        remShort = _fitLine(len("  " + " " * 10 + " └─ Fix: "), remText, minLen=30)
                        print(f"  {Colors.DIM}{'':>10} └─ {Colors.BRIGHT_CYAN}Fix:{Colors.RESET}"
                              f"{Colors.DIM} {remShort}{Colors.RESET}")

            elif dashboard:
                # HUD Tactical Dashboard mode
                dashboard.onCheckComplete(category, label, status)

            elif _stdoutIsTty:
                # Compact progress bar fallback (no dashboard, no --show-commands)
                barWidth = 24
                filled = int((idx / total) * barWidth)
                bar = "█" * filled + "░" * (barWidth - filled)
                sys.stdout.write(
                    f"\r  {Colors.BRIGHT_CYAN}❯ [{bar}]{Colors.RESET} "
                    f"{Colors.BRIGHT_WHITE}{idx:3d}/{total}{Colors.RESET} "
                    f"{Colors.DIM}({percentage:4.1f}%){Colors.RESET}  "
                    # A space after each icon before its count: some terminal
                    # fonts render an icon (⚠ especially) with emoji-style
                    # double-width presentation, which visually collides with
                    # an immediately-adjacent digit if there is no gap.
                    f"{Colors.GREEN}✓ {counts['safe']:<3}{Colors.RESET}"
                    f"{Colors.BRIGHT_RED}✗ {counts['critical']:<2}{Colors.RESET}"
                    f"{Colors.YELLOW}⚠ {counts['warning']:<2}{Colors.RESET}"
                    f"{Colors.BRIGHT_MAGENTA}? {counts['verify']:<2}{Colors.RESET}"
                    f"  {Colors.DIM}ETA {etaStr}{Colors.RESET}  "
                )
                sys.stdout.flush()
            else:
                # stdout is redirected/piped/logged (CI, nohup, log shipping, a
                # captured subprocess, etc). A '\r'-only progress bar collapses
                # into one unreadable multi-megabyte line for any consumer that
                # doesn't interpret carriage returns as an in-place overwrite
                # (cat, grep, tail -f, most log viewers/aggregators). Print one
                # clean newline-terminated line per whole-percent step instead,
                # plus always the final 100% line, so a redirected/logged run
                # stays legible and greppable.
                wholePct = int(percentage)
                if wholePct != _lastLoggedPct or idx == total:
                    _lastLoggedPct = wholePct
                    print(f"  [{idx}/{total}] ({percentage:4.1f}%) "
                          f"safe={counts['safe']} critical={counts['critical']} "
                          f"warning={counts['warning']} verify={counts['verify']} "
                          f"skipped={counts['skipped']} ETA={etaStr}")

            if onProgress:
                onProgress(idx, total)
        except Exception:
            pass

        # Build row
        displayDesc = desc
        displayResult = raw
        if needsVerification and not baselineNote:
            if outputIsNull:
                displayDesc = desc + " [⚠ Manual verification required - value is NULL]"
                displayResult = "null (Setting may not exist or is not configured)"
            else:
                displayDesc = desc + " [⚠ Manual verification required - empty/unsupported output]"
                if not raw.strip():
                    displayResult = "(No output - command may not be supported on this device)"
        if baselineNote:
            displayDesc = desc + f" [baseline {baseline_mode}: {baselineNote}]"
            if baselineResult is not None:
                displayResult = baselineResult

        # Evidence record. A verdict on its own is not auditable: the reader
        # cannot tell a SAFE that was earned from one produced by a command
        # that never ran. These fields say exactly what the device returned
        # and which observation decided the result.
        if probeFail:
            evidenceBasis = f"probe failed, no evidence collected: {probeFail}"
        elif isUnmeasured(shellRes.out):
            evidenceBasis = (f"check reported {isUnmeasured(shellRes.out)}: "
                             "the property could not be measured here")
        elif status == "SKIPPED":
            evidenceBasis = "service unavailable on this device"
        elif matched:
            evidenceBasis = f"stdout matched safe_pattern: {safePattern}"
        elif outputIsNull:
            evidenceBasis = "device returned a null value"
        elif outputEmpty:
            evidenceBasis = ("command ran and returned nothing; empty_is_safe=true"
                             if emptyIsSafe else
                             "command ran and returned nothing")
        else:
            evidenceBasis = f"stdout did not match safe_pattern: {safePattern}"

        rows.append({
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "category": category,
            "evidence": {
                "stdout": shellRes.out.strip()[:_EVIDENCE_MAX],
                "stderr": shellRes.err.strip()[:_EVIDENCE_MAX],
                "exit_code": shellRes.code,
                "basis": evidenceBasis,
            },
            "id": chk.get("id", ""),
            "label": label,
            "level": level,
            "severity": chk.get("severity", ""),
            "bucket": bucket,
            "status": status,
            "matched": str(matched),
            "command": command,
            "result": displayResult,
            "description": displayDesc,
            # Technical-explanation metadata (surfaced in the HTML/XLSX reports).
            "why": chk.get("why", ""),
            "risk_if_fail": chk.get("risk_if_fail", ""),
            "expected_secure_state": chk.get("expected_secure_state", ""),
            "control_area": chk.get("control_area", ""),
            "nist_800_53": chk.get("nist_800_53", ""),
            "nist_800_121": chk.get("nist_800_121", ""),
            "cis_id": chk.get("cis_id", ""),
            "cis_level": chk.get("cis_level", ""),
            "tags": chk.get("tags", []),
            "needs_verification": needsVerification,
            "baseline": baselineState,
            "remediation": chk.get("remediation", ""),
        })

    print()
    return rows, counts


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Trusted Certificate Policy Audit (No limit version, same style)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def _findCertFiles(device: Device) -> List[str]:
    """Search standard Android CA directories for certificate files (deduped)."""
    candidates = [
        "/system/etc/security/cacerts",
        "/system/etc/security/cacerts_google",
        "/apex/com.android.conscrypt/cacerts",
        "/apex/com.android.conscrypt/etc/security/cacerts",
        "/vendor/etc/security/cacerts",        # seen on some builds
        "/product/etc/security/cacerts",       # seen on some builds

        # User-installed CA stores
        "/data/misc/user/0/cacerts-added",

        # Legacy stores
        "/data/misc/keychain/cacerts-added",
        "/data/misc/keychain",

        # Keystore directories
        "/data/misc/keystore/user_0",
    ]

    files = []
    seen = set()
    for base in candidates:
        listing = device.shell(f"ls -1 {base} 2>/dev/null")
        names = [n.strip() for n in (listing.splitlines() if listing else []) if n.strip()]
        matched = []
        for n in names:
            if n.endswith(".0") or re.fullmatch(r"[0-9a-fA-F]{1,8}", n):
                full = f"{base}/{n}"
                if full not in seen:
                    seen.add(full)
                    matched.append(full)
        files.extend(matched)
        if CERT_DEBUG:
            print(f"[cert-debug] {base}: {len(matched)} files matched")

    if CERT_DEBUG:
        print(f"[cert-debug] total unique cert files discovered: {len(files)}")

    return files


def _readCertBytes(device: Device, path: str):
    """Read certificate bytes from device, trying PEM first then DER via base64."""
    # Try PEM first
    txt = device.shell(f"cat {path} 2>/dev/null")
    if txt and "-----BEGIN CERTIFICATE-----" in txt:
        return txt.encode("utf-8"), "PEM"

    # Try DER by base64 from device (several common variants)
    candidates = [
        f"base64 {path} 2>/dev/null",
        f"toybox base64 {path} 2>/dev/null",
        f"busybox base64 {path} 2>/dev/null",
        f"dd if='{path}' bs=4096 2>/dev/null | base64 2>/dev/null",
        f"dd if='{path}' bs=4096 2>/dev/null | toybox base64 2>/dev/null",
        f"dd if='{path}' bs=4096 2>/dev/null | busybox base64 2>/dev/null",
    ]
    for cmd in candidates:
        b64 = device.shell(cmd)
        if b64 and "not found" not in b64.lower() and b64.strip():
            try:
                cleaned = "".join(b64.strip().split())
                if cleaned:
                    return base64.b64decode(cleaned, validate=False), "DER"
            except Exception:
                # try next variant
                pass

    # Final lightweight hex fallback (if present on device)
    for cmd in [
        f"xxd -p {path} 2>/dev/null",
        f"hexdump -v -e '1/1 \"%02x\"' {path} 2>/dev/null",
        f"od -An -tx1 -v {path} 2>/dev/null | tr -d ' \\n' 2>/dev/null",
    ]:
        hx = device.shell(cmd)
        if hx and re.fullmatch(r"[0-9a-fA-F]+", hx.strip()):
            try:
                return bytes.fromhex(hx.strip()), "DER"
            except Exception:
                pass

    return None, None



# ── certificate key and signature facts ──────────────────────────────────────
# A device shell cannot parse X.509: there is no openssl in AOSP and toybox has
# nothing that reads ASN.1. The device hands over raw certificate bytes and the
# parsing happens here, on the host, which is why the certificate audit is the
# one subsystem that is not a JSON check.

WEAK_SIG_ALGS = ("md5", "sha1", "md2", "md4")
MIN_RSA_BITS = 2048
MIN_DSA_BITS = 2048
MIN_EC_BITS = 256


def _certKeyFacts(cert) -> tuple:
    """Return (key_type, key_bits) for a parsed certificate, ("", 0) if unknown."""
    try:
        pk = cert.public_key()
    except Exception:
        return "", 0
    name = type(pk).__name__.lower()
    try:
        if "rsa" in name:
            return "RSA", int(pk.key_size)
        if "dsa" in name:
            return "DSA", int(pk.key_size)
        if "ellipticcurve" in name or "ec" in name:
            return "EC", int(pk.curve.key_size)
        if "ed25519" in name:
            return "Ed25519", 256
        if "ed448" in name:
            return "Ed448", 448
    except Exception:
        pass
    return name or "", 0


def _certSigAlg(cert) -> str:
    """Signature algorithm name, lowercased, or "" when it cannot be read."""
    try:
        n = cert.signature_algorithm_oid._name
        if n and n != "Unknown OID":
            return str(n).lower()
    except Exception:
        pass
    try:
        return str(cert.signature_hash_algorithm.name).lower()
    except Exception:
        return ""


def certKeyIsWeak(keyType: str, keyBits: int) -> bool:
    if not keyType or not keyBits:
        return False
    if keyType == "RSA":
        return keyBits < MIN_RSA_BITS
    if keyType == "DSA":
        return keyBits < MIN_DSA_BITS
    if keyType == "EC":
        return keyBits < MIN_EC_BITS
    return False


def certSigIsWeak(sigAlg: str) -> bool:
    a = (sigAlg or "").lower()
    if not a:
        return False
    return any(w in a for w in WEAK_SIG_ALGS)


def auditCertificates(device: Device) -> List[Dict[str, Any]]:
    """Pull and analyze system + user certificates from the device (no artificial limit)."""
    certs: List[Dict[str, Any]] = []
    import warnings
    try:
        from cryptography.utils import CryptographyDeprecationWarning
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
    except Exception:
        # Every cryptography import belongs inside this guard. With the warning
        # filter imported above it, a missing or broken cryptography aborted the
        # whole audit here instead of reaching this branch, and the caller had
        # already spent a full device sweep by then.
        if CERT_DEBUG:
            print("[cert-debug] cryptography not available; skipping cert parse")
        return []
    warnings.filterwarnings('ignore', category=CryptographyDeprecationWarning)

    certFiles = _findCertFiles(device)
    if CERT_DEBUG:
        print(f"[cert-debug] discovered total: {len(certFiles)}")
    today = datetime.now()

    # IMPORTANT: No limit - process every discovered cert file
    for certPath in certFiles:
        try:
            rawBytes, kind = _readCertBytes(device, certPath)
            if not rawBytes:
                continue

            cert = None
            if kind == "PEM":
                try:
                    cert = x509.load_pem_x509_certificate(rawBytes, default_backend())
                except Exception:
                    cert = None
            if cert is None:
                try:
                    cert = x509.load_der_x509_certificate(rawBytes, default_backend())
                except Exception:
                    cert = None
            if cert is None:
                continue

            subject = getattr(cert, "subject", None)
            issuer = getattr(cert, "issuer", None)
            try:
                notBefore = getattr(cert, 'not_valid_before_utc')
                notAfter  = getattr(cert, 'not_valid_after_utc')
            except Exception:
                notBefore = getattr(cert, 'not_valid_before', None)
                notAfter  = getattr(cert, 'not_valid_after', None)
            if notBefore is None or notAfter is None:
                continue

            # Normalize tz-awareness to naive
            nb = notBefore.replace(tzinfo=None)
            na = notAfter.replace(tzinfo=None)

            try:
                subjectStr = subject.rfc4514_string() if subject else "Unknown"
                issuerStr  = issuer.rfc4514_string()  if issuer  else "Unknown"
            except Exception:
                subjectStr = "Unknown"
                issuerStr  = "Unknown"

            daysOld = (today - nb).days
            daysUntilExpiry = (na - today).days

            if daysUntilExpiry < 0:
                status, risk = "EXPIRED", "critical"
            elif daysUntilExpiry < 30:
                status, risk = "EXPIRING_SOON", "warning"
            elif daysUntilExpiry < 90:
                status, risk = "CHECK", "warning"
            else:
                status, risk = "VALID", "safe"

            cn = "Unknown"
            for part in subjectStr.split(","):
                p = part.strip()
                if p.startswith("CN="):
                    cn = p[3:]
                    break

            keyType, keyBits = _certKeyFacts(cert)
            sigAlg = _certSigAlg(cert)
            certs.append({
                "filename": certPath.split("/")[-1],
                "cn": cn[:50] + "..." if len(cn) > 50 else cn,
                "issuer": issuerStr[:50] + "..." if len(issuerStr) > 50 else issuerStr,
                "not_before": nb.strftime("%Y-%m-%d"),
                "not_after": na.strftime("%Y-%m-%d"),
                "days_old": daysOld,
                "days_until_expiry": daysUntilExpiry,
                "status": status,
                "risk": risk,
                # A trust anchor's key and signature matter independently of its
                # expiry: a CA certificate is typically valid for two decades, so
                # "not expired" says very little about whether it is sound.
                "key_type": keyType,
                "key_bits": keyBits,
                "sig_alg": sigAlg,
            })
        except Exception:
            # keep going on any single-file error
            continue

    # User-installed certs across all profiles (filenames only; requires root to list others)
    try:
        userRoots = device.shell("ls -d /data/misc/user/*/cacerts-added 2>/dev/null")
        userDirs = [d.strip() for d in (userRoots.split("\n") if userRoots else []) if d.strip()]
        if not userDirs:
            userDirs = ["/data/misc/user/0/cacerts-added"]
        for d in userDirs:
            ulist = device.shell(f"ls -1 {d} 2>/dev/null")
            if ulist and ulist.strip():
                for cf in [x.strip() for x in ulist.split("\n") if x.strip()]:
                    certs.append({
                        "filename": cf,
                        "cn": "USER INSTALLED CERT",
                        "issuer": "Unknown - User Added",
                        "not_before": "-",
                        "not_after": "-",
                        "days_old": 0,
                        "days_until_expiry": 0,
                        "status": "USER_CERT",
                        "risk": "critical",
                    })
    except Exception:
        pass

    # Sort: critical first, then warning, then by days until expiry
    return sorted(certs, key=lambda x: (x["risk"] != "critical", x["risk"] != "warning", x["days_until_expiry"]))

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  REPORT GENERATION - TXT
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

_EVIDENCE_REPORT_MAX = 1200


def evidenceLines(row):
    """Render a row's evidence record as report lines.

    A status on its own is not auditable: the reader cannot tell a CRITICAL
    read off a command's output from one produced by a command that never ran.
    The engine already records which observation decided the verdict and what
    the device actually returned; these lines put that in front of the reader.
    Returns [] for a row written before evidence records existed.
    """
    ev = (row or {}).get("evidence") or {}
    if not ev:
        return []
    out = []
    if ev.get("basis"):
        out.append(("Basis", ev["basis"]))
    stdout = (ev.get("stdout") or "").strip()
    stderr = (ev.get("stderr") or "").strip()
    if stdout:
        out.append(("Device stdout", stdout[:_EVIDENCE_REPORT_MAX]))
    if stderr:
        out.append(("Device stderr", stderr[:_EVIDENCE_REPORT_MAX]))
    if not stdout and not stderr:
        out.append(("Device output", "(none)"))
    code = ev.get("exit_code")
    if code is not None:
        out.append(("Exit code", str(code)))
    return out



CERT_ANALYSIS_COMMAND = ("[host-side] X.509 parsed from certificate bytes read off the "
                         "device; a shell cannot parse ASN.1")


def certificateFindings(certs: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Turn the certificate audit into ordinary check rows.

    The certificate audit is the one subsystem that parses on the host rather
    than on the device, because no Android shell can read ASN.1. Its results
    used to land in a separate table, which meant an expired or weak trust
    anchor never reached the findings counts, the risk score or the attack
    chains. These rows put them back into the normal stream, with the same
    evidence record every other check carries.
    """
    def row(ident, label, level, status, result, basis, stdout, desc, rem):
        return {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "category": "CERTIFICATE_AUDIT",
            "evidence": {"stdout": stdout[:_EVIDENCE_MAX], "stderr": "",
                         "exit_code": None, "basis": basis},
            "id": ident, "label": label, "level": level, "severity": "",
            "bucket": bucketFromLevel(level), "status": status, "matched": "False",
            "command": CERT_ANALYSIS_COMMAND, "result": result, "description": desc,
            "why": "", "risk_if_fail": "", "expected_secure_state": "",
            "control_area": "", "nist_800_53": "", "nist_800_121": "",
            "cis_id": "", "cis_level": "", "tags": [],
            "needs_verification": status == "VERIFY", "baseline": "",
            "remediation": rem,
        }

    parsed = [c for c in (certs or []) if c.get("status") != "USER_CERT"]
    if not parsed:
        unread = ("UNMEASURED no system certificate was readable or parseable "
                  "from this transport")
        basis = "check reported UNMEASURED: the property could not be measured here"
        return [
            row("CERT-WEAKKEY-001", "Trusted CA With a Weak Key", "critical",
                "VERIFY", unread, basis, unread,
                "A trust anchor's key strength is independent of its expiry.", ""),
            row("CERT-WEAKSIG-001", "Trusted CA With a Weak Signature Algorithm",
                "critical", "VERIFY", unread, basis, unread,
                "A trust anchor signed with MD5 or SHA-1 is forgeable.", ""),
            row("CERT-EXPIRED-001", "Expired Trusted CA Certificate", "warning",
                "VERIFY", unread, basis, unread,
                "An expired root left in the store is dead weight at best.", ""),
        ]

    def fmt(c):
        return "%s  key=%s-%s  sig=%s  expires=%s" % (
            c.get("cn", "?"), c.get("key_type") or "?", c.get("key_bits") or "?",
            c.get("sig_alg") or "?", c.get("not_after", "?"))

    weakKey = [c for c in parsed if certKeyIsWeak(c.get("key_type", ""), c.get("key_bits", 0))]
    weakSig = [c for c in parsed if certSigIsWeak(c.get("sig_alg", ""))]
    expired = [c for c in parsed if c.get("status") == "EXPIRED"]
    unknown = [c for c in parsed if not c.get("key_bits")]
    n = len(parsed)

    out = []
    for ident, label, level, hits, key, desc, rem in (
        ("CERT-WEAKKEY-001", "Trusted CA With a Weak Key", "critical", weakKey,
         "weak_key_cas",
         "Every certificate in the system trust store is a root of trust for TLS "
         "on this device. A root carrying an RSA or DSA key under 2048 bits, or "
         "an elliptic-curve key under 256 bits, can be attacked directly, and a "
         "forged certificate chaining to it is accepted by every app that uses "
         "the platform trust store. Key strength is independent of expiry: a CA "
         "certificate is typically valid for two decades, so a long validity "
         "window is exactly where a weak key does the most damage. Parsed on the "
         "host from bytes read off the device, because no Android shell can "
         "parse ASN.1.",
         "Remove the certificate from the system trust store and rebuild the "
         "image. If an internal CA is involved, reissue the root at 3072 bits or "
         "more and redeploy before removing the old anchor."),
        ("CERT-WEAKSIG-001", "Trusted CA With a Weak Signature Algorithm",
         "critical", weakSig, "weak_sig_cas",
         "A certificate signed with MD5 or SHA-1 rests on a hash with practical "
         "collision attacks, so a chosen-prefix collision allows a forged "
         "certificate that validates against the same signature. On a trust "
         "anchor this undermines every chain that terminates at it. Self-signed "
         "roots are a weaker case than intermediates, because the signature on a "
         "self-signed root is not the thing being relied on, but their presence "
         "still indicates a trust store that has not been curated.",
         "Remove the certificate and replace it with a SHA-256 or stronger "
         "equivalent from the same authority."),
        ("CERT-EXPIRED-001", "Expired Trusted CA Certificate", "warning", expired,
         "expired_cas",
         "An expired root in the trust store is not exploitable on its own, "
         "because validation rejects it, but it shows the store is not "
         "maintained and it masks which anchors are actually in use. On a device "
         "whose clock can be moved backwards, an expired anchor becomes live "
         "again.",
         "Remove expired roots from the shipping image and establish a review "
         "cycle tied to the platform's certificate updates."),
    ):
        if hits:
            lst = "\n".join(fmt(c) for c in hits[:20])
            more = "" if len(hits) <= 20 else "\n(and %d more)" % (len(hits) - 20)
            stdout = "%s=%d of %d examined\n%s%s" % (key, len(hits), n, lst, more)
            out.append(row(ident, label, level, "CRITICAL" if level == "critical" else "WARNING",
                           "%s=%d of %d certificates examined" % (key, len(hits), n),
                           "host-side X.509 analysis of %d certificates: %d matched" % (n, len(hits)),
                           stdout, desc, rem))
        else:
            stdout = "%s=0 of %d examined  key_facts_unavailable=%d" % (key, n, len(unknown))
            out.append(row(ident, label, level, "SAFE", stdout,
                           "host-side X.509 analysis of %d certificates: none matched" % n,
                           stdout, desc, rem))
    return out


def writeTxtReport(path: str, deviceInfo: Dict[str, str],
                   rows: List[Dict[str, Any]], counts: Dict[str, int],
                   certs: List[Dict[str, Any]], deviceIdStr: str,
                   analysis: Optional[Dict[str, Any]] = None) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"HARDAX - Hardening Audit eXaminer Report\nGenerated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        if analysis:
            f.write(_analysis.render_text(analysis) + "\n\n")
            if analysis.get("ai_narrative"):
                f.write(_ai.render_text(analysis["ai_narrative"]) + "\n\n")
        f.write("Device Information\n" + "=" * 40 + "\n")
        for k, label in DEVICE_INFO_FIELDS:
            v = deviceInfo.get(k, "")
            if v and v != "(unknown)":
                f.write(f"{label}: {v}\n")

        if certs:
            f.write("\n" + "=" * 40 + "\nTrusted Certificate Policy Audit\n" + "=" * 40 + "\n")
            f.write(f"{'CN':<40} {'Valid From':<12} {'Valid Until':<12} {'Days Old':>10} {'Expiry':>10} {'Status':<15}\n")
            f.write("-" * 100 + "\n")
            for c in certs:
                daysOld = str(c["days_old"]) if isinstance(c["days_old"], int) else "-"
                daysExp = str(c["days_until_expiry"]) if isinstance(c["days_until_expiry"], int) else "-"
                f.write(f"{c['cn']:<40} {c['not_before']:<12} {c['not_after']:<12} {daysOld:>10} {daysExp:>10} {c['status']:<15}\n")

        f.write("\n" + "=" * 40 + "\nFindings\n" + "=" * 40 + "\n")
        for r in rows:
            f.write(f"\n[{r['category']}] {r['label']}\n")
            f.write(f"Command: {r['command']}\n")
            f.write(f"Description: {r['description']}\n")
            f.write(f"Result: {r['result'][:500]}{'...' if len(r['result']) > 500 else ''}\n")
            f.write(f"Status: {r['status']}\n")
            for name, value in evidenceLines(r):
                if "\n" in value:
                    f.write(f"{name}:\n")
                    for line in value.split("\n"):
                        f.write(f"    {line}\n")
                else:
                    f.write(f"{name}: {value}\n")
            if r.get("remediation") and r["status"] not in ("SAFE", "INFO"):
                f.write(f"Remediation: {r['remediation']}\n")
            f.write("-" * 40 + "\n")

        f.write("\n" + "=" * 40 + "\n")
        f.write("AUDIT SUMMARY\n")
        f.write(f"Target: {deviceIdStr}\n")
        f.write(f"Safe: {counts['safe']} | Warnings: {counts['warning']} | Critical: {counts['critical']} | Info: {counts['info']} | Skipped: {counts.get('skipped', 0)}\n")
        if certs:
            expired = sum(1 for c in certs if c["status"] == "EXPIRED")
            userCerts = sum(1 for c in certs if c["status"] == "USER_CERT")
            f.write(f"Certificates: {len(certs)} total | {expired} expired | {userCerts} user-installed\n")
        f.write("=" * 40 + "\n")


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  REPORT GENERATION - CSV
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#  Some checks return unbounded raw device output (e.g. a shell operator-
#  precedence quirk causing a full symbol-table dump instead of a grep count).
#  Guard the CSV "result" cell so a single misbehaving check cannot produce a
#  cell that exceeds Excel's 32,767-char limit (silent truncation/corruption
#  on open) or blow past csv.reader's default field_size_limit (a hard parse
#  error for downstream tooling). Full untruncated output is always available
#  via --json-out.
_CSV_RESULT_MAX = 4000


def writeCsvReport(path: str, rows: List[Dict[str, Any]]) -> None:
    fieldnames = ["timestamp", "category", "id", "label", "level", "severity",
                  "bucket", "status", "matched", "command", "result", "description",
                  "why", "risk_if_fail", "expected_secure_state", "nist_800_53",
                  "nist_800_121", "cis_id", "cis_level", "tags", "baseline",
                  "remediation"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            out = {k: r.get(k, "") for k in fieldnames}
            if isinstance(out.get("tags"), list):
                out["tags"] = ", ".join(str(t) for t in out["tags"])
            res = str(out.get("result", "") or "")
            if len(res) > _CSV_RESULT_MAX:
                out["result"] = (res[:_CSV_RESULT_MAX] +
                                 f"... [truncated, {len(res)} chars total - "
                                 f"see the JSON report (--json-out) for the full output]")
            w.writerow(out)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  REPORT GENERATION - XLSX (detailed, technically explained)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def writeXlsxReport(path: str, deviceInfo: Dict[str, str],
                    rows: List[Dict[str, Any]], counts: Dict[str, int],
                    certs: Optional[List[Dict[str, Any]]] = None,
                    target: str = "",
                    analysis: Optional[Dict[str, Any]] = None) -> None:
    """Write a detailed, technically-explained multi-sheet Excel workbook:
    Summary (risk + per-category), Findings (every check with why / risk /
    expected state / command / output / remediation / compliance), Certificates,
    and Analysis. Skips gracefully if openpyxl is unavailable."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
    except Exception:
        print(f"{Colors.YELLOW}⚠ openpyxl not installed; skipping XLSX report "
              f"(pip install openpyxl){Colors.RESET}", file=sys.stderr)
        return

    rows = rows or []
    counts = counts or {}
    deviceInfo = deviceInfo or {}

    def _xv(v):
        """Coerce any value into something openpyxl can store in a cell.
        Author-controlled fields like nist_800_53/cis_id may be multi-valued
        lists; openpyxl raises on list/dict cell values, so normalise them."""
        if v is None:
            return ""
        if isinstance(v, (list, tuple)):
            return ", ".join(str(x) for x in v)
        if isinstance(v, dict):
            return "; ".join(f"{k}={vv}" for k, vv in v.items())
        if isinstance(v, (str, int, float, bool)):
            return v
        return str(v)

    HEADER_FILL = PatternFill("solid", fgColor="1F2D3D")
    HEADER_FONT = Font(bold=True, color="FFFFFF", size=11)
    KEY_FONT = Font(bold=True, color="1F2D3D")
    TITLE_FONT = Font(bold=True, size=16, color="1F2D3D")
    SECTION_FONT = Font(bold=True, size=12, color="1F2D3D")
    WRAP = Alignment(vertical="top", wrap_text=True)
    STATUS_FILL = {
        "CRITICAL": PatternFill("solid", fgColor="F5B7B1"),
        "WARNING":  PatternFill("solid", fgColor="FAD7A0"),
        "VERIFY":   PatternFill("solid", fgColor="D7BDE2"),
        "SAFE":     PatternFill("solid", fgColor="ABEBC6"),
        "INFO":     PatternFill("solid", fgColor="AED6F1"),
        "SKIPPED":  PatternFill("solid", fgColor="D5DBDB"),
    }

    def _hdr(ws, row, headers, widths=None):
        for ci, h in enumerate(headers, 1):
            c = ws.cell(row, ci, h)
            c.fill = HEADER_FILL
            c.font = HEADER_FONT
            c.alignment = WRAP
            if widths:
                ws.column_dimensions[get_column_letter(ci)].width = widths[ci - 1]

    wb = Workbook()

    # ---- Summary sheet ------------------------------------------------------
    ws = wb.active
    ws.title = "Summary"
    ws["A1"] = "HARDAX Security Audit Report"
    ws["A1"].font = TITLE_FONT
    ws["A2"] = f"HARDAX v{__version__}    {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    ws["A3"] = f"Target: {target}"
    ws.column_dimensions["A"].width = 26
    ws.column_dimensions["B"].width = 60
    r = 5
    if analysis:
        for k, v in (("Risk score", f"{analysis.get('risk_score')}/100  (grade {analysis.get('grade')})"),
                     ("Posture", analysis.get("posture", "")),
                     ("Profile", analysis.get("profile", ""))):
            ws.cell(r, 1, k).font = KEY_FONT
            ws.cell(r, 2, v)
            r += 1
        r += 1
    ws.cell(r, 1, "Findings by severity").font = SECTION_FONT
    r += 1
    for k in ("critical", "warning", "verify", "safe", "info", "skipped"):
        cell = ws.cell(r, 1, k.upper())
        fill = STATUS_FILL.get(k.upper())
        if fill:
            cell.fill = fill
        ws.cell(r, 2, int(counts.get(k, 0) or 0))
        r += 1
    r += 1
    ws.cell(r, 1, "Device").font = SECTION_FONT
    r += 1
    for key, label in DEVICE_INFO_FIELDS:
        v = (deviceInfo or {}).get(key, "")
        if v and v != "(unknown)":
            ws.cell(r, 1, label).font = KEY_FONT
            ws.cell(r, 2, v)
            r += 1
    r += 1
    ws.cell(r, 1, "Per-category breakdown").font = SECTION_FONT
    r += 1
    _hdr(ws, r, ["Category", "Critical", "Warning", "Verify", "Safe", "Info", "Skipped", "Total"])
    for col in "BCDEFGH":
        ws.column_dimensions[col].width = 10
    r += 1
    cat_stats = collections.defaultdict(lambda: collections.defaultdict(int))
    for row in rows:
        cat_stats[row.get("category", "?")][row.get("status", "")] += 1
        cat_stats[row.get("category", "?")]["_total"] += 1
    for cat in sorted(cat_stats):
        s = cat_stats[cat]
        for ci, val in enumerate([cat, s["CRITICAL"], s["WARNING"], s["VERIFY"],
                                  s["SAFE"], s["INFO"], s["SKIPPED"], s["_total"]], 1):
            ws.cell(r, ci, val)
        r += 1

    # ---- Findings sheet -----------------------------------------------------
    wf = wb.create_sheet("Findings")
    cols = [("Category", 16), ("ID", 16), ("Label", 34), ("Status", 11), ("Level", 9),
            ("Why it matters", 42), ("Risk if failed", 42), ("Expected secure state", 30),
            ("Command", 46), ("Output", 40),
            # Evidence: what decided the verdict, and what the device actually
            # returned. Without these a Status column is an unsupported claim.
            ("Basis", 46), ("Device stdout", 44), ("Device stderr", 34), ("Exit code", 9),
            ("Description", 46), ("Remediation", 46),
            ("NIST 800-53", 16), ("NIST 800-121", 16), ("CIS", 9),
            ("CIS level", 9), ("Tags", 20), ("Baseline", 12)]
    _hdr(wf, 1, [c[0] for c in cols], [c[1] for c in cols])
    for ri, row in enumerate(rows, start=2):
        _ev = row.get("evidence") or {}
        tags = row.get("tags") or []
        if isinstance(tags, list):
            tags = ", ".join(str(t) for t in tags)
        vals = [row.get("category", ""), row.get("id", ""), row.get("label", ""),
                row.get("status", ""), row.get("level", ""), row.get("why", ""),
                row.get("risk_if_fail", ""), row.get("expected_secure_state", ""),
                row.get("command", ""), (str(row.get("result", "")) or "")[:2000],
                _ev.get("basis", ""), (_ev.get("stdout") or "")[:2000],
                (_ev.get("stderr") or "")[:2000],
                "" if _ev.get("exit_code") is None else str(_ev.get("exit_code")),
                row.get("description", ""), row.get("remediation", ""),
                row.get("nist_800_53", ""), row.get("nist_800_121", ""),
                row.get("cis_id", ""), row.get("cis_level", ""), tags,
                row.get("baseline", "")]
        for ci, val in enumerate(vals, 1):
            wf.cell(ri, ci, _xv(val)).alignment = WRAP
        st = row.get("status", "")
        if st in STATUS_FILL:
            wf.cell(ri, 4).fill = STATUS_FILL[st]
    wf.freeze_panes = "A2"
    if rows:
        wf.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{len(rows) + 1}"

    # ---- Certificates sheet -------------------------------------------------
    if certs:
        wc = wb.create_sheet("Certificates")
        ccols = [("Common Name", 40), ("Issuer", 40), ("Valid From", 13), ("Valid Until", 13),
                 ("Days Old", 10), ("Days To Expiry", 14), ("Status", 16), ("Risk", 10),
                 ("Key Type", 10), ("Key Bits", 9), ("Signature Alg", 26)]
        _hdr(wc, 1, [c[0] for c in ccols], [c[1] for c in ccols])
        for ri, c in enumerate(certs, start=2):
            for ci, val in enumerate([c.get("cn", ""), c.get("issuer", ""), c.get("not_before", ""),
                                      c.get("not_after", ""), c.get("days_old", ""),
                                      c.get("days_until_expiry", ""), c.get("status", ""),
                                      c.get("risk", ""), c.get("key_type", ""),
                                      c.get("key_bits", ""), c.get("sig_alg", "")], 1):
                wc.cell(ri, ci, val)
        wc.freeze_panes = "A2"

    # ---- Analysis sheet -----------------------------------------------------
    if analysis:
        wa = wb.create_sheet("Analysis")
        wa.column_dimensions["A"].width = 16
        wa.column_dimensions["B"].width = 44
        wa.column_dimensions["C"].width = 52
        wa.column_dimensions["D"].width = 18
        wa.column_dimensions["E"].width = 10
        rr = 1
        wa.cell(rr, 1, "HARDAX Analysis (deterministic, offline)").font = TITLE_FONT
        rr += 2
        for k, v in (("Risk score", f"{analysis.get('risk_score')}/100"),
                     ("Grade", analysis.get("grade", "")),
                     ("Posture", analysis.get("posture", "")),
                     ("Profile", analysis.get("profile", ""))):
            wa.cell(rr, 1, k).font = KEY_FONT
            wa.cell(rr, 2, v).alignment = WRAP
            rr += 1
        rr += 1
        chains = analysis.get("attack_chains") or []
        if chains:
            wa.cell(rr, 1, "Attack chains").font = SECTION_FONT
            rr += 1
            _hdr(wa, rr, ["Severity", "Name", "Evidence (confirmed findings)"])
            rr += 1
            for ch in chains:
                wa.cell(rr, 1, str(ch.get("severity", "")).upper())
                wa.cell(rr, 2, ch.get("name", "")).alignment = WRAP
                steps = "; ".join(f"{s.get('status')}: {s.get('label')}" for s in ch.get("steps", []))
                wa.cell(rr, 3, steps).alignment = WRAP
                rr += 1
            rr += 1
        prios = analysis.get("priorities") or []
        if prios:
            wa.cell(rr, 1, "Fix in this order").font = SECTION_FONT
            rr += 1
            _hdr(wa, rr, ["#", "Status", "Finding", "Category", "In chain"])
            rr += 1
            for p in prios:
                wa.cell(rr, 1, p.get("rank"))
                wa.cell(rr, 2, p.get("status", ""))
                wa.cell(rr, 3, p.get("label", "")).alignment = WRAP
                wa.cell(rr, 4, p.get("category", ""))
                wa.cell(rr, 5, "yes" if p.get("in_attack_chain") else "")
                rr += 1

    wb.save(path)


def writeJsonReport(path: str, deviceInfo: Dict[str, str],
                    rows: List[Dict[str, Any]], counts: Dict[str, int],
                    certs: Optional[List[Dict[str, Any]]],
                    target: str,
                    analysis: Optional[Dict[str, Any]] = None) -> None:
    """Write a machine-readable JSON report for CI / tooling consumption."""
    payload = {
        "version": __version__,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target": target,
        "device": deviceInfo or {},
        "counts": counts,
        "analysis": analysis or {},
        "checks": rows,
        "certificates": certs or [],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  BASELINE (TAMPER-DETECTION) FILE I/O
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def _saveBaseline(path: str, device_info: Dict[str, str], values: Dict[str, str]) -> None:
    """Write a known-good baseline file capturing per-build integrity values
    (VBMeta digest/size, adbd SHA-256, ...) for later tamper comparison."""
    payload = {
        "hardax_baseline": "1",
        "version": __version__,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "device": {k: (device_info or {}).get(k, "") for k in
                   ("model", "build_id", "fingerprint", "serialno")},
        "values": values or {},
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def _loadBaseline(path: str) -> Dict[str, Any]:
    """Load a baseline written by --save-baseline. Exits with a clear error on a
    missing or malformed file."""
    if not os.path.isfile(path):
        print(f"ERROR: baseline file not found: {path}", file=sys.stderr)
        sys.exit(1)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        print(f"ERROR: could not parse baseline file {path}: {e}", file=sys.stderr)
        sys.exit(1)
    if not isinstance(data, dict) or not isinstance(data.get("values"), dict):
        print(f"ERROR: {path} is not a valid HARDAX baseline (missing 'values' object).",
              file=sys.stderr)
        sys.exit(1)
    return data


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  REPORT GENERATION - HTML (Hacker Aesthetic)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def writeHtmlReport(htmlPath: str, deviceInfo: Dict[str, str],
                    rows: List[Dict[str, Any]], counts: Dict[str, int],
                    certs: Optional[List[Dict[str, Any]]] = None,
                    analysis: Optional[Dict[str, Any]] = None) -> None:
    """Generate an interactive HTML report with hacker aesthetic and severity toggles."""

    # Certificate section
    certRowsHtml = ""
    expiredCount = expiringCount = userCount = validCount = 0

    if certs:
        certParts = []
        for c in certs:
            riskClass = c["risk"]
            statusEmoji = {"EXPIRED": "🔴", "EXPIRING_SOON": "🟡", "CHECK": "🟡",
                           "USER_CERT": "⚠️", "VALID": "🟢"}.get(c["status"], "⚪")
            daysInfo = f"{c['days_old']:,}" if isinstance(c["days_old"], int) else "-"
            expiryInfo = f"{c['days_until_expiry']:,}" if isinstance(c["days_until_expiry"], int) else "-"
            certParts.append(
                f'<tr class="cert-row {riskClass}" data-status="{riskClass.upper()}" data-search="{htmlEscape(c["cn"].lower())} {htmlEscape(c["issuer"].lower())}">'
                f'<td>{htmlEscape(c["cn"])}</td>'
                f'<td>{htmlEscape(c["not_before"])}</td>'
                f'<td>{htmlEscape(c["not_after"])}</td>'
                f'<td class="mono-right">{daysInfo}</td>'
                f'<td class="mono-right">{expiryInfo}</td>'
                f'<td><span class="cert-status {riskClass}">{statusEmoji} {c["status"]}</span></td>'
                f"</tr>"
            )
        certRowsHtml = "\n".join(certParts)
        expiredCount = sum(1 for c in certs if c["status"] == "EXPIRED")
        expiringCount = sum(1 for c in certs if c["status"] in ("EXPIRING_SOON", "CHECK"))
        userCount = sum(1 for c in certs if c["status"] == "USER_CERT")
        validCount = sum(1 for c in certs if c["status"] == "VALID")

    certTableHtml = (
        f'<div class="category-section cert-section" id="cert_section">'
        f'  <div class="cat-header" onclick="toggleCat(\'cert_section\')">'
        f'    <div class="cat-title">'
        f'      <span class="toggle-arrow">▶</span>'
        f'      <span class="cat-name"> Trusted Certificate Policy Audit</span>'
        f'      <span class="cat-count">({len(certs) if certs else 0} certificates)</span>'
        f'    </div>'
        f'    <div class="cat-badges">'
        f'      <span class="badge critical">{expiredCount} Expired</span>'
        f'      <span class="badge warning">{expiringCount} Expiring</span>'
        f'      <span class="badge critical">{userCount} User Installed</span>'
        f'      <span class="badge safe">{validCount} Valid</span>'
        f'    </div>'
        f'  </div>'
        f'  <div class="cat-body">'
        f'    <div class="cert-table-wrap">'
        f'      <table class="cert-table">'
        f'        <thead><tr>'
        f'          <th>Common Name (CN)</th><th>Valid From</th><th>Valid Until</th>'
        f'          <th>Days Old</th><th>Days to Expiry</th><th>Status</th>'
        f'        </tr></thead>'
        f'        <tbody>'
        f'          {certRowsHtml if certs else "<tr><td colspan=6 class=empty-note>No certificates parsed.</td></tr>"}'
        f'        </tbody>'
        f'      </table>'
        f'    </div>'
        f'  </div>'
        f'</div>'
    )

    # Group rows by category
    categories = {}
    for r in rows:
        cat = r["category"]
        if cat not in categories:
            categories[cat] = {"rows": [], "stats": {"CRITICAL": 0, "WARNING": 0, "VERIFY": 0, "SAFE": 0, "INFO": 0, "SKIPPED": 0}}
        categories[cat]["rows"].append(r)
        st = r["status"]
        if st in categories[cat]["stats"]:
            categories[cat]["stats"][st] += 1
        else:
            categories[cat]["stats"]["INFO"] += 1

    # Build category sections
    categorySections = []
    for catIdx, (catName, catData) in enumerate(sorted(categories.items())):
        stats = catData["stats"]
        catRows = catData["rows"]

        badges = []
        for key, cls in [("CRITICAL", "critical"), ("WARNING", "warning"), ("VERIFY", "verify"),
                         ("SAFE", "safe"), ("INFO", "info"), ("SKIPPED", "skipped")]:
            if stats[key] > 0:
                badges.append(f'<span class="badge {cls}">{stats[key]} {key.title()}</span>')
        badgesHtml = " ".join(badges)

        def _detailGroup(tag, text, extraCls=""):
            if not text:
                return ""
            return (f'\n            <div class="detail-group {extraCls}">'
                    f'\n              <span class="detail-tag">{tag}</span>'
                    f'\n              <p class="detail-text">{htmlEscape(str(text))}</p>'
                    f'\n            </div>')

        itemsHtml = []
        for r in catRows:
            cmdEsc = htmlEscape(r["command"])
            resEsc = htmlEscape(r["result"])
            descEsc = htmlEscape(r["description"])
            labelEsc = htmlEscape(r["label"])
            st = r["status"]
            cssClass = {"SAFE": "safe", "WARNING": "warning", "CRITICAL": "critical",
                        "VERIFY": "verify", "SKIPPED": "skipped"}.get(st, "info")

            whyHtml = _detailGroup("Why it matters", r.get("why", ""), "why-group")
            riskHtml = _detailGroup("Risk if failed", r.get("risk_if_fail", ""), "risk-group")
            expHtml = _detailGroup("Expected secure state", r.get("expected_secure_state", ""))

            # Evidence. The Output block above shows the displayed result, which
            # can be a rewritten summary; these show the raw streams and the
            # observation the verdict was actually taken from.
            _ev = r.get("evidence") or {}
            evidenceHtml = _detailGroup("Basis", _ev.get("basis", ""), "basis-group")
            _stdout = (_ev.get("stdout") or "").strip()
            _stderr = (_ev.get("stderr") or "").strip()
            if _ev:
                evidenceHtml += (
                    f'\n            <div class="detail-group">'
                    f'\n              <span class="detail-tag">Device stdout'
                    f' (exit {htmlEscape(str(_ev.get("exit_code", "?")))})</span>'
                    f'\n              <pre><code>'
                    f'{htmlEscape(_stdout) if _stdout else "(none)"}</code></pre>'
                    f'\n            </div>')
                if _stderr:
                    evidenceHtml += (
                        f'\n            <div class="detail-group">'
                        f'\n              <span class="detail-tag">Device stderr</span>'
                        f'\n              <pre><code>{htmlEscape(_stderr)}</code></pre>'
                        f'\n            </div>')

            remediationHtml = ""
            remText = r.get("remediation", "")
            if remText and st not in ("SAFE", "INFO"):
                remediationHtml = (
                    f'\n            <div class="detail-group remediation-group">'
                    f'\n              <span class="detail-tag remediation-tag">Remediation</span>'
                    f'\n              <p class="remediation-text">{htmlEscape(remText)}</p>'
                    f'\n            </div>'
                )

            chips = []
            if r.get("id"):
                chips.append(f'<span class="meta-chip id-chip">{htmlEscape(str(r["id"]))}</span>')
            if r.get("nist_800_53"):
                chips.append(f'<span class="meta-chip">NIST {htmlEscape(str(r["nist_800_53"]))}</span>')
            if r.get("nist_800_121"):
                chips.append(f'<span class="meta-chip">NIST 800-121 {htmlEscape(str(r["nist_800_121"]))}</span>')
            if r.get("cis_id"):
                cisTxt = str(r["cis_id"])
                if r.get("cis_level"):
                    cisTxt += f' ({r["cis_level"]})'
                chips.append(f'<span class="meta-chip">CIS {htmlEscape(cisTxt)}</span>')
            tagList = r.get("tags") or []
            tagList = tagList if isinstance(tagList, list) else []
            for t in tagList[:6]:
                chips.append(f'<span class="meta-chip tag-chip">{htmlEscape(str(t))}</span>')
            metaHtml = f'\n            <div class="meta-row">{"".join(chips)}</div>' if chips else ""

            searchExtra = (str(r.get("id", "")) + " " + str(r.get("nist_800_53", ""))
                           + " " + str(r.get("nist_800_121", ""))
                           + " " + str(r.get("cis_id", "")) + " "
                           + " ".join(str(x) for x in tagList)).lower().strip()

            itemsHtml.append(f'''
        <div class="check-item {cssClass}" data-status="{st}" data-search="{htmlEscape(r['label'].lower())} {htmlEscape(r['description'].lower())} {htmlEscape(searchExtra)}">
          <div class="check-head">
            <span class="check-label">{labelEsc}</span>
            <span class="status-pill {cssClass}">{st}</span>
          </div>
          <p class="check-desc">{descEsc}</p>
          <div class="check-detail">{whyHtml}{riskHtml}{expHtml}
            <div class="detail-group">
              <span class="detail-tag">Command</span>
              <pre><code>{cmdEsc}</code></pre>
            </div>
            <div class="detail-group">
              <span class="detail-tag">Output</span>
              <pre><code>{resEsc if resEsc else "(empty)"}</code></pre>
            </div>{evidenceHtml}{remediationHtml}{metaHtml}
          </div>
        </div>''')

        itemsJoined = "\n".join(itemsHtml)
        categorySections.append(f'''
    <div class="category-section" id="cat_{catIdx}">
      <div class="cat-header" onclick="toggleCat('cat_{catIdx}')">
        <div class="cat-title">
          <span class="toggle-arrow">▶</span>
          <span class="cat-name">{htmlEscape(catName)}</span>
          <span class="cat-count">({len(catRows)} checks)</span>
        </div>
        <div class="cat-badges">{badgesHtml}</div>
      </div>
      <div class="cat-body">{itemsJoined}</div>
    </div>''')

    categoriesHtml = "\n".join(categorySections)

    # Device info
    deviceItems = []
    for key, label in DEVICE_INFO_FIELDS:
        val = deviceInfo.get(key, "")
        if val and val != "(unknown)":
            deviceItems.append(f'<div class="dev-item"><span class="dev-label">{label}</span><span class="dev-value">{htmlEscape(val)}</span></div>')
    deviceHtml = "\n".join(deviceItems)

    totalChecks = len(rows)

    # ━━━ FULL HTML DOCUMENT ━━━
    _tmplPath = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates", "report.html")
    with open(_tmplPath, "r", encoding="utf-8") as _f:
        _tmpl = Template(_f.read())

    analysisHtml = _analysis.render_html(analysis) if analysis else ""
    if analysis and analysis.get("ai_narrative"):
        analysisHtml += _ai.render_html(analysis["ai_narrative"])

    doc = _tmpl.safe_substitute(
        VERSION=__version__,
        COUNT_CRITICAL=counts.get("critical", 0),
        COUNT_WARNING=counts.get("warning", 0),
        COUNT_VERIFY=counts.get("verify", 0),
        COUNT_SAFE=counts.get("safe", 0),
        COUNT_INFO=counts.get("info", 0),
        COUNT_SKIPPED=counts.get("skipped", 0),
        TOTAL_CHECKS=totalChecks,
        ANALYSIS_HTML=analysisHtml,
        DEVICE_HTML=deviceHtml,
        CERT_TABLE_HTML=certTableHtml,
        CATEGORIES_HTML=categoriesHtml,
        TIMESTAMP=time.strftime("%Y-%m-%d %H:%M:%S"),
    )

    with open(htmlPath, "w", encoding="utf-8") as f:
        f.write(doc)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  CLI BANNER
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# Shared frame width for every "earned" panel (banner, final summary, final
# analysis) so they read as one continuous report rather than three
# differently-sized boxes. The HUD dashboard has its own width (a denser,
# genuinely different split-panel layout) but shares the same rounded
# corner style, so all four boxed panels in the tool are visibly one family.
_PANEL_WIDTH = 68


def printBanner(idLine: Optional[str], checkCount: int = 0, categoryCount: int = 0) -> None:
    """Print the compact HARDAX banner: one rounded panel with the wordmark,
    version, and check/category counts, plus a plain target-device line.
    Width-safe throughout: built with _vpad/_vlen like every other boxed
    panel in the tool, never hand-counted padding."""
    C = Colors.BRIGHT_CYAN
    R = Colors.RESET
    B = Colors.BOLD
    D = Colors.DIM
    W = Colors.BRIGHT_WHITE

    def _line(content: str) -> str:
        return f"  {C}│{R}{_vpad(content, _PANEL_WIDTH)}{C}│{R}"

    checksStr = f"{checkCount} checks" if checkCount else "-- checks"
    catsStr = f"{categoryCount} categories" if categoryCount else "-- categories"

    mark = f"{B}{C}❯{R}{D}_{R} {B}{W}HARDAX{R}"
    subtitle = f"{D}Hardening Audit eXaminer{R}"
    gap = max(2, _PANEL_WIDTH - _vlen(mark) - _vlen(subtitle) - 4)
    titleLine = f"  {mark}{' ' * gap}{subtitle}"

    statsLine = f"  {D}v{__version__}   ·   {checksStr}   ·   {catsStr}{R}"

    print()
    print(f"  {C}╭{'─' * _PANEL_WIDTH}╮{R}")
    print(_line(titleLine))
    print(_line(statsLine))
    print(f"  {C}╰{'─' * _PANEL_WIDTH}╯{R}")
    print()
    if idLine:
        print(f"  {D}target device{R}  {B}{C}{idLine}{R}\n")


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  MAIN ENTRY POINT
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

def main():
    ap = argparse.ArgumentParser(
        description="HARDAX - Hardening Audit eXaminer for Android OS based Connected Devices",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --json-dir ./commands
  %(prog)s --json-dir ./commands --serial DEVICE123
  %(prog)s --mode ssh --host 192.168.1.100 --ssh-user root --ssh-pass password
  %(prog)s --mode uart --uart-port /dev/ttyUSB0
  %(prog)s --mode uart --uart-port /dev/ttyUSB0 --baud 115200
        """,
    )
    ap.add_argument("--version", action="version", version=f"HARDAX v{__version__}")
    ap.add_argument("--mode", choices=["adb", "ssh", "uart"], default="adb", help="Connection mode (default: adb)")
    ap.add_argument("--json", help="Path to a single check bundle (.toml or .json)")
    ap.add_argument("--json-dir", help="Folder of check bundles (*.toml, *.json) to merge")
    ap.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL", ""), help="ADB device serial")
    ap.add_argument("--host", help="SSH hostname/IP")
    ap.add_argument("--port", type=int, default=22, help="SSH port (or overridden by UART)")
    ap.add_argument("--ssh-user", help="SSH username")
    ap.add_argument("--ssh-pass", help="SSH password")
    ap.add_argument("--ssh-tofu", action="store_true",
                    help="SSH trust-on-first-use: silently accept and store unknown host keys. "
                         "Convenient for CI / lab networks auditing many fresh devices; "
                         "weakens the SSH MITM guarantee on the first connection. Off by default.")
    ap.add_argument("--uart-port", help="UART serial port (e.g. /dev/ttyUSB0, /dev/ttyS0, COM3)")
    ap.add_argument("--baud", type=int, default=0, help="UART baud rate (0 = auto-detect, common: 115200, 9600)")
    ap.add_argument("--out", default="hardax_output", help="Output directory")
    ap.add_argument("--progress-numbers", action="store_true", help="Show numeric progress counter")
    ap.add_argument("--show-commands", action="store_true", help="Print each command as it runs")
    ap.add_argument("--skip-certs", action="store_true", help="Skip certificate audit")
    ap.add_argument("--save-baseline", metavar="FILE", default="",
                    help="Capture a known-good baseline of integrity values (every check with a "
                         "'baseline_key': VBMeta digest/size, adbd SHA-256) to FILE for later "
                         "tamper comparison.")
    ap.add_argument("--baseline", metavar="FILE", default="",
                    help="Compare integrity values against a baseline saved with --save-baseline. "
                         "A changed value is reported CRITICAL (tamper). Mutually exclusive with "
                         "--save-baseline.")
    ap.add_argument("--category", default="",
                    help="Comma-separated category names to include (case-insensitive, e.g. SYSTEM,NETWORK)")
    ap.add_argument("--severity", default="",
                    help="Comma-separated levels to include: info,warning,critical")
    ap.add_argument("--json-out", action="store_true",
                    help="Also write a machine-readable JSON report alongside TXT/CSV/HTML")
    ap.add_argument("--exit-code", action="store_true",
                    help="Set process exit code by findings: 0=clean, 1=warning, 2=critical")
    ap.add_argument("--no-analyze", action="store_true",
                    help="Disable the deterministic analysis layer (risk score, "
                         "attack chains, prioritised remediation). Analysis is on by default.")
    ap.add_argument("--profile", default="generic",
                    choices=["generic", "pos", "medical", "kiosk", "automotive", "iot"],
                    help="Device profile used to weight analysis prioritisation (default: generic)")
    ap.add_argument("--ai", action="store_true",
                    help="Add an optional LLM narrative on top of the deterministic "
                         "analysis. Off by default. Sends only the redacted analysis "
                         "summary (never raw device output) to the chosen provider.")
    ap.add_argument("--ai-provider", default="ollama",
                    choices=["ollama", "anthropic", "openai"],
                    help="LLM backend for --ai (default: ollama, fully local/offline)")
    ap.add_argument("--ai-model", default="",
                    help="Model name, passed to the provider verbatim. Any model the "
                         "provider accepts works. Defaults: ollama llama3, anthropic "
                         "claude-haiku-5-5, openai gpt-4o-mini")
    ap.add_argument("--ai-key", default="",
                    help="API key for cloud providers (else read from ANTHROPIC_API_KEY "
                         "/ OPENAI_API_KEY env var). Never stored or logged.")
    ap.add_argument("--ai-base-url", default="",
                    help="Override the Ollama base URL (default http://localhost:11434)")
    ap.add_argument("--ai-yes", action="store_true",
                    help="Skip the cloud data-egress consent prompt (for CI). Implies "
                         "you accept sending the redacted summary to the cloud provider.")

    args = ap.parse_args()

    # Auto-detect commands/ directory
    if not args.json and not args.json_dir:
        scriptDir = os.path.dirname(os.path.abspath(__file__))
        defaultCmdDir = os.path.join(scriptDir, "commands")
        if os.path.isdir(defaultCmdDir):
            args.json_dir = defaultCmdDir

    # Load checks
    checks = loadChecks(args.json, args.json_dir)

    # Optional filters: --category and --severity
    if args.category:
        wanted = {c.strip().lower() for c in args.category.split(",") if c.strip()}
        before = len(checks)
        checks = [c for c in checks if c.get("category", "").lower() in wanted]
        print(f"{Colors.BRIGHT_CYAN}⟳ Category filter: {before} → {len(checks)} checks{Colors.RESET}")
    if args.severity:
        wanted = {s.strip().lower() for s in args.severity.split(",") if s.strip()}
        before = len(checks)
        checks = [c for c in checks if c.get("level", "").lower() in wanted]
        print(f"{Colors.BRIGHT_CYAN}⟳ Severity filter: {before} → {len(checks)} checks{Colors.RESET}")
    if not checks:
        print("ERROR: No checks remain after filtering.", file=sys.stderr)
        sys.exit(1)

    # Baseline (tamper-detection) mode setup
    if args.baseline and args.save_baseline:
        print("ERROR: --baseline and --save-baseline are mutually exclusive.", file=sys.stderr)
        sys.exit(1)
    baseline_mode: Optional[str] = None
    baseline_values: Dict[str, str] = {}
    baseline_doc: Optional[Dict[str, Any]] = None
    if args.save_baseline:
        baseline_mode = "save"
    elif args.baseline:
        baseline_mode = "compare"
        baseline_doc = _loadBaseline(args.baseline)
        # Coerce to strings so a hand-edited baseline (e.g. a numeric size) does
        # not produce a spurious type-mismatch CRITICAL against the device's
        # string output.
        baseline_values = {str(k): ("" if v is None else str(v))
                           for k, v in (baseline_doc.get("values", {}) or {}).items()}

    # Build device connection
    device: Device
    if args.mode == "adb":
        if which("adb") is None:
            print("ERROR: 'adb' not found in PATH.", file=sys.stderr)
            sys.exit(1)
        runLocal(["adb", "start-server"])

        serial = (args.serial or "").strip() or None
        serial = pickDefaultSerial(serial)
        if not serial:
            explainAdbDevicesAndExit(exitCode=2)

        adbDev = AdbDevice(serial)
        try:
            adbDev.checkConnected()
        except RuntimeError as e:
            print(str(e), file=sys.stderr)
            explainAdbDevicesAndExit(exitCode=3)
        device = adbDev

    elif args.mode == "ssh":
        missing = []
        if not args.host:
            missing.append("--host")
        if not args.ssh_user:
            missing.append("--ssh-user")
        if missing:
            print("ERROR: For --mode ssh you must provide: " + ", ".join(missing), file=sys.stderr)
            sys.exit(1)
        ssh_pass = (
            args.ssh_pass
            or os.environ.get("HARDAX_SSH_PASS")
            or getpass.getpass(f"SSH password for {args.ssh_user}@{args.host}: ")
        )
        device = SshDevice(args.host, args.port, args.ssh_user, ssh_pass,
                           trust_on_first_use=args.ssh_tofu)

    else:  # uart
        if not args.uart_port:
            print("ERROR: For --mode uart you must provide --uart-port (e.g. /dev/ttyUSB0)", file=sys.stderr)
            sys.exit(1)
        device = UartDevice(args.uart_port, args.baud)

    # Banner (dynamic counts)
    _catSet = {c.get("category", "General") for c in checks}
    printBanner(device.idString(), checkCount=len(checks), categoryCount=len(_catSet))

    # Progress callback
    def _progress(idx: int, total: int):
        if args.progress_numbers:
            sys.stdout.write("\r" + f"{idx}/{total}")
            sys.stdout.flush()

    # Output paths
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    txtDir = os.path.join(args.out, f"txt_report_{timestamp}")
    htmlDir = os.path.join(args.out, f"html_report_{timestamp}")
    os.makedirs(txtDir, exist_ok=True)
    os.makedirs(htmlDir, exist_ok=True)
    txtFile = os.path.join(txtDir, "audit_report.txt")
    htmlFile = os.path.join(htmlDir, "audit_report.html")
    csvFile = os.path.join(htmlDir, "audit_report.csv")
    xlsxFile = os.path.join(htmlDir, "audit_report.xlsx")
    jsonFile = os.path.join(htmlDir, "audit_report.json") if args.json_out else None

    # Root detection
    print(f"\n{Colors.BRIGHT_CYAN}❯{Colors.RESET} Starting security audit with {len(checks)} checks...\n")

    isRooted, rootMethod = detectRootStatus(device)
    if isRooted:
        if rootMethod in ("ssh-root", "uart-root"):
            print(f"{Colors.GREEN}✓ Root detected ({rootMethod}) - running as root directly, no su needed{Colors.RESET}")
        else:
            print(f"{Colors.GREEN}✓ Root detected ({rootMethod}) - will use su for privileged commands{Colors.RESET}")
    else:
        print(f"{Colors.YELLOW}⚠ Device not rooted - some checks may have limited output{Colors.RESET}")

    # Transport capability probe. Root alone does not imply framework access:
    # a shell confined to a vendor SELinux domain can read every file on the
    # device and still reach no binder service at all.
    capabilities = probeCapabilities(device)
    if not capabilities.get("binder"):
        gatedCount = sum(1 for c in checks if commandNeedsBinder(c.get("command", "")))
        selinuxCtx = capabilities.get("selinux", "")
        ctxNote = f" (SELinux: {selinuxCtx})" if selinuxCtx else ""
        print(f"{Colors.BRIGHT_YELLOW}⚠ No binder access from this transport{ctxNote}{Colors.RESET}")
        print(f"{Colors.YELLOW}  dumpsys / cmd / pm / settings cannot answer here, so "
              f"{gatedCount} framework checks are reported NOT APPLICABLE rather than scored.")
        print(f"  Re-run over a transport with framework access to cover them.{Colors.RESET}")
    print()

    # Device info
    deviceInfo = collectDeviceInfo(device)

    # Baseline mode banner + cross-build sanity warning
    if baseline_mode == "compare":
        print(f"{Colors.BRIGHT_CYAN}⟳ Baseline compare: {len(baseline_values)} value(s) from {args.baseline}{Colors.RESET}")
        _bdev = (baseline_doc or {}).get("device", {}) or {}
        _baseFp = _bdev.get("fingerprint", "")
        _curFp = deviceInfo.get("fingerprint", "")
        if _baseFp and _curFp and _baseFp != _curFp:
            print(f"{Colors.YELLOW}  ⚠ baseline build differs from this device "
                  f"(baseline={_baseFp} vs current={_curFp}); integrity values may "
                  f"legitimately differ across builds.{Colors.RESET}")
    elif baseline_mode == "save":
        print(f"{Colors.BRIGHT_CYAN}⟳ Baseline capture: recording integrity values to {args.save_baseline}{Colors.RESET}")

    # ADB pre-flight
    if isinstance(device, AdbDevice):
        preflight = device.shell("echo HARDAX_PREFLIGHT_OK")
        if "HARDAX_PREFLIGHT_OK" not in preflight:
            print(f"{Colors.BRIGHT_RED}✗ ADB pre-flight check failed!{Colors.RESET}")
            print(f"  Response: {preflight}")
            print(f"  {Colors.YELLOW}Attempting reconnect...{Colors.RESET}")
            runLocal(device.adbArgs() + ["reconnect"])
            time.sleep(3)
            runLocal(device.adbArgs() + ["wait-for-device"], timeout=15)
            time.sleep(2)
            preflight2 = device.shell("echo HARDAX_PREFLIGHT_OK")
            if "HARDAX_PREFLIGHT_OK" not in preflight2:
                print(f"  {Colors.BRIGHT_RED}✗ Device still not responding. Please check:{Colors.RESET}")
                print(f"    • USB cable connected and device unlocked")
                print(f"    • Run: adb kill-server && adb start-server")
                print(f"    • Accept USB debugging prompt on device")
                sys.exit(1)
            print(f"  {Colors.GREEN}✓ Reconnected successfully!{Colors.RESET}")
        else:
            print(f"{Colors.GREEN}✓ ADB connection verified{Colors.RESET}")
        print()

    # SSH pre-flight
    elif isinstance(device, SshDevice):
        preflight = device.shell("echo HARDAX_PREFLIGHT_OK")
        if "HARDAX_PREFLIGHT_OK" not in preflight:
            print(f"{Colors.BRIGHT_RED}✗ SSH pre-flight check failed!{Colors.RESET}")
            print(f"  Response: {preflight!r}")
            print(f"  Check that the SSH server on {device.host}:{device.port} allows command execution.")
            sys.exit(1)
        print(f"{Colors.GREEN}✓ SSH connection verified ({device.host}:{device.port}){Colors.RESET}")

        # Probe shell environment so the user knows what will work
        shellPath   = device.shell("which sh 2>/dev/null || command -v sh 2>/dev/null").strip()
        bashPath    = device.shell("which bash 2>/dev/null || command -v bash 2>/dev/null").strip()
        idOut       = device.shell("id 2>/dev/null").strip()
        unameOut    = device.shell("uname -a 2>/dev/null").strip()
        isAndroid   = bool(device.shell("test -f /system/build.prop && echo YES 2>/dev/null").strip() == "YES")
        hasGetprop  = bool(device.shell("command -v getprop >/dev/null 2>&1 && echo YES").strip() == "YES")
        hasBusybox  = bool(device.shell("command -v busybox >/dev/null 2>&1 && echo YES").strip() == "YES")
        hasToybox   = bool(device.shell("command -v toybox >/dev/null 2>&1 && echo YES").strip() == "YES")
        pathOut     = device.shell("echo $PATH").strip()

        print(f"  Shell     : {shellPath or '(not found)'}"
              + (f"  |  bash: {bashPath}" if bashPath else ""))
        print(f"  Identity  : {idOut or '(unknown)'}")
        print(f"  Kernel    : {unameOut or '(unknown)'}")
        print(f"  PATH      : {pathOut or '(empty)'}")
        tools = []
        if isAndroid:  tools.append("Android/getprop" if hasGetprop else "Android(no getprop)")
        if hasBusybox: tools.append("busybox")
        if hasToybox:  tools.append("toybox")
        if tools:
            print(f"  Tools     : {', '.join(tools)}")
        if not isAndroid:
            print(f"  {Colors.YELLOW}⚠ /system/build.prop not found - device may not be Android."
                  f" Android-specific checks will return empty results.{Colors.RESET}")
        print()

    # UART pre-flight
    elif isinstance(device, UartDevice):
        preflight = device.shell("echo HARDAX_PREFLIGHT_OK")
        if "HARDAX_PREFLIGHT_OK" not in preflight:
            print(f"{Colors.BRIGHT_RED}✗ UART pre-flight check failed!{Colors.RESET}")
            print(f"  Response: {preflight!r}")
            print(f"  {Colors.YELLOW}Check that:{Colors.RESET}")
            print(f"    • UART TX/RX/GND are wired correctly")
            print(f"    • Baud rate is correct (current: {device.baud})")
            print(f"    • The device has a shell on this UART port")
            print(f"    • Try pressing Enter on the serial console first")
            sys.exit(1)
        print(f"{Colors.GREEN}✓ UART connection verified ({device.port} @ {device.baud} baud){Colors.RESET}")

        # Probe shell environment
        uart_info = device.probeShell()

        shellType = "root shell" if uart_info["is_root"] else "user shell"
        print(f"  {Colors.BRIGHT_WHITE}Shell type : {Colors.BOLD}{shellType}{Colors.RESET}")
        print(f"  Shell     : {uart_info['shell'] or '(not found)'}"
              + (f"  |  bash: {uart_info['bash']}" if uart_info["bash"] else ""))
        print(f"  Identity  : {uart_info['uid'] or '(unknown)'}")
        print(f"  Kernel    : {uart_info['uname'] or '(unknown)'}")
        print(f"  PATH      : {uart_info['path'] or '(empty)'}")
        tools = []
        if uart_info["is_android"]:
            tools.append("Android/getprop" if uart_info["has_getprop"] else "Android(no getprop)")
        if uart_info["has_busybox"]: tools.append("busybox")
        if uart_info["has_toybox"]:  tools.append("toybox")
        if tools:
            print(f"  Tools     : {', '.join(tools)}")

        if uart_info["is_root"]:
            print(f"  {Colors.BRIGHT_RED}⚠ UART drops directly into ROOT shell - no authentication!{Colors.RESET}")
        if not uart_info["is_android"]:
            print(f"  {Colors.YELLOW}⚠ /system/build.prop not found - device may not be Android."
                  f" Android-specific checks will return empty results.{Colors.RESET}")
        print()

    # Set up HUD dashboard (only in default mode, not --show-commands)
    global _active_dashboard
    _hud = None
    useShowCommands = args.show_commands

    if not useShowCommands and sys.stdout.isatty():
        # HUD Tactical dashboard mode - but only if the panel fits the terminal
        # height. If it is taller than the screen, in-place redraw is impossible
        # and the table would stack on every refresh, so fall back to the
        # compact single-line progress bar (handled in runChecks when _hud=None).
        _candidate = HUDDashboard(checks, deviceInfo=device.idString())
        if _candidate.fitsTerminal():
            signal.signal(signal.SIGINT, _signalHandler)
            _hud = _candidate
            _active_dashboard = _hud
            _hud.start()
        else:
            _hud = None

    # Run all checks
    rows, counts = runChecks(
        device, checks,
        onProgress=_progress,
        showCommands=useShowCommands,
        isRooted=isRooted,
        rootMethod=rootMethod,
        dashboard=_hud,
        baseline_mode=baseline_mode,
        baseline_values=baseline_values,
        capabilities=capabilities,
    )

    if _hud:
        _hud.finish()
        _active_dashboard = None

    # Baseline capture / compare summary
    if baseline_mode == "save":
        try:
            _saveBaseline(args.save_baseline, deviceInfo, baseline_values)
            print(f"{Colors.GREEN}✓ Baseline saved: {len(baseline_values)} value(s) -> {args.save_baseline}{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.BRIGHT_RED}✗ Could not write baseline {args.save_baseline}: {e}{Colors.RESET}", file=sys.stderr)
    elif baseline_mode == "compare":
        _bkeyLabels = {c.get("label") for c in checks if c.get("baseline_key")}
        _bMatch = sum(1 for r in rows if r.get("baseline") == "match")
        _bTamper = sum(1 for r in rows if r.get("baseline") in ("mismatch", "unreadable"))
        _bMissing = sum(1 for r in rows if r.get("baseline") == "missing")
        _bSkip = sum(1 for r in rows if r.get("label") in _bkeyLabels and r.get("status") == "SKIPPED")
        _bCol = Colors.BRIGHT_RED if _bTamper else Colors.GREEN
        print(f"{_bCol}● Baseline: {_bMatch} matched, {_bTamper} tampered, "
              f"{_bMissing} no-baseline, {_bSkip} skipped{Colors.RESET}")

    if args.progress_numbers:
        print()

    # Certificate audit
    # Works over both ADB and SSH - cert paths (/system/etc/security/cacerts, etc.)
    # are filesystem-level reads that the shell can perform on any Android device.
    certs = []
    if not args.skip_certs:
        certs = auditCertificates(device)
        # Fold the certificate audit back into the normal check stream. Parsing
        # happens on the host because no Android shell reads ASN.1, but the
        # result is an ordinary finding: it belongs in the counts, the risk
        # score and the attack chains like any other.
        certRows = certificateFindings(certs)
        rows.extend(certRows)
        for r in certRows:
            counts[r["status"].lower()] = counts.get(r["status"].lower(), 0) + 1

    # Deterministic analysis layer: operates only on the confirmed findings
    # above (no device commands, no network). On by default; --no-analyze skips.
    analysis = None
    if not args.no_analyze:
        analysis = _analysis.analyze_findings(
            rows, counts, deviceInfo, certs, profile=args.profile)

        # Optional LLM narrative layer (opt-in via --ai). Operates only on the
        # structured analysis above; raw device output is never sent. Any
        # failure leaves the deterministic analysis intact.
        if args.ai:
            key = _ai.resolve_key(args.ai_provider, args.ai_key or None)
            if _ai.egress_consent(args.ai_provider, args.ai_yes):
                print(f"{Colors.DIM}[ai] querying {args.ai_provider}...{Colors.RESET}")
                narrative = _ai.llm_narrative(
                    analysis,
                    provider=args.ai_provider,
                    model=args.ai_model or None,
                    api_key=key,
                    base_url=args.ai_base_url or None,
                )
                if narrative:
                    analysis["ai_narrative"] = narrative

    # Generate reports
    writeTxtReport(txtFile, deviceInfo, rows, counts, certs, device.idString(), analysis)
    writeCsvReport(csvFile, rows)
    try:
        writeXlsxReport(xlsxFile, deviceInfo, rows, counts, certs, device.idString(), analysis)
    except Exception as _xlsxErr:
        print(f"{Colors.YELLOW}⚠ XLSX report skipped ({_xlsxErr}){Colors.RESET}", file=sys.stderr)
    writeHtmlReport(htmlFile, deviceInfo, rows, counts, certs, analysis)
    if jsonFile:
        writeJsonReport(jsonFile, deviceInfo, rows, counts, certs, device.idString(), analysis)

    # Close SSH / UART if used
    if isinstance(device, (SshDevice, UartDevice)):
        device.close()

    # Summary panel
    total_checks = sum(counts.values())

    # ── Visual‑width helpers (ANSI safe) ─────────────────────────────────
    def _lpad_vis(s: str, width: int) -> str:
        need = width - _vlen(s)
        return s if need <= 0 else (' ' * need) + s

    # ── Box geometry + safe printers ─────────────────────────────────────
    C = Colors.BRIGHT_CYAN
    R = Colors.RESET
    B = Colors.BOLD
    D = Colors.DIM

    # Same rounded-corner family and width as the banner (_PANEL_WIDTH), so
    # the banner / summary / analysis panels all read as one continuous
    # report instead of three differently-styled boxes.
    FRAME_WIDTH = _PANEL_WIDTH
    INNER_WIDTH = FRAME_WIDTH  # inner content width between the two │

    def _box_top():
        print(f"\n{C}  ╭{'─' * FRAME_WIDTH}╮{R}")
    def _box_sep():
        print(f"{C}  ├{'─' * FRAME_WIDTH}┤{R}")

    def _box_bottom():
        print(f"{C}  ╰{'─' * FRAME_WIDTH}╯{R}\n")
    def _box_line(content: str):
        print(f"{C}  │{R}{_vpad(content, INNER_WIDTH)}{C}│{R}")

    # ── Fixed-width progress bar (exact visual width) ────────────────────
    def _bar_fixed(n: int, tot: int, width: int = 16, col: str = Colors.GREEN) -> str:
        filled = int(round((n / tot) * width)) if tot else 0
        filled = max(0, min(width, filled))
        filled_seg = f"{col}{'█' * filled}{R}" if filled else ""
        empty_seg  = f"{D}{'░' * (width - filled)}{R}" if width - filled > 0 else ""
        bar = filled_seg + empty_seg
        return _vpad(bar, width)

    # ── Header lines (left title + right checks) ─────────────────────────
    title_left  = f"  {B}{Colors.BRIGHT_WHITE}HARDAX  AUDIT COMPLETE{R}"
    title_right = f"{D}{total_checks} checks{R}"

    used = _vlen(title_left) + _vlen(title_right)
    mid_spaces = max(0, INNER_WIDTH - used)
    _box_top()
    _box_line(title_left + (" " * mid_spaces) + title_right)

    # target line
    target_line = f"  {D}target{R}  {Colors.BRIGHT_WHITE}{device.idString()}{R}"
    _box_line(target_line)

    _box_sep()

    # ── Summary rows: exact column plan ──────────────────────────────────
    # Layout (visual widths):
    #   2 spaces + sym(1) + space(1) + label(8 L) + 2 + count(4 R) + 2 + pct(6 R) + 2 + bar(16)
    def _summary_row(col, sym, lbl, cnt, tot):
        pct = f"{(cnt / tot * 100):5.1f}%" if tot else "  0.0%"
        bar = _bar_fixed(cnt, tot, width=16, col=col)

        part1 = "  " + f"{col}{sym}{R}" + " "
        part2 = _vpad(f"{col}{lbl}{R}", 8)
        part3 = "  " + _lpad_vis(f"{B}{col}{cnt}{R}", 4)
        part4 = "  " + _lpad_vis(pct, 6)
        part5 = "  " + _vpad(bar, 16)

        _box_line(part1 + part2 + part3 + part4 + part5)

    summaryRows = [
        (Colors.BRIGHT_RED,     '✗', 'CRITICAL', counts['critical']),
        (Colors.YELLOW,         '⚠', 'WARNING',  counts['warning']),
        (Colors.BRIGHT_MAGENTA, '?', 'VERIFY',   counts['verify']),
        (Colors.GREEN,          '✓', 'SAFE',     counts['safe']),
        (Colors.CYAN,           'ℹ', 'INFO',     counts['info']),
    ]
    if counts.get('skipped', 0):
        summaryRows.append((D, '⊘', 'SKIPPED', counts['skipped']))

    for col, sym, lbl, cnt in summaryRows:
        _summary_row(col, sym, lbl, cnt, total_checks)

    _box_sep()

    # footer file paths. A long --out directory (arbitrary user input, plus a
    # timestamped subfolder) can be longer than the panel is wide, so the
    # path itself must be truncated to fit BEFORE it is wrapped in a colour
    # code - otherwise it silently overflows the right border, since _vpad()
    # only pads short content and is correctly a no-op (not a truncator) on
    # content that is already too wide.
    _pathBudget = INNER_WIDTH - len("  " + "X" * 4 + "  ")  # 2-indent + 4-char tag + 2 spaces
    def _reportLine(tag: str, path: str) -> None:
        _box_line(f"  {D}{tag:<4}{R}  {D}{_vtruncFront(path, _pathBudget)}{R}")
    _reportLine("TXT", txtFile)
    _reportLine("HTML", htmlFile)
    _reportLine("CSV", csvFile)
    _reportLine("XLSX", xlsxFile)
    if jsonFile:
        _reportLine("JSON", jsonFile)

    _box_bottom()

    # ── Analysis panel (deterministic risk engine) ──────────────────────
    if analysis:
        gradeColors = {
            "A": Colors.GREEN, "B": Colors.GREEN, "C": Colors.YELLOW,
            "D": Colors.BRIGHT_RED, "F": Colors.BRIGHT_RED,
        }
        gc = gradeColors.get(analysis["grade"], Colors.CYAN)
        _box_top()
        head_left = f"  {B}{Colors.BRIGHT_WHITE}HARDAX ANALYSIS{R}"
        head_right = f"{gc}{B}{analysis['risk_score']}/100  grade {analysis['grade']}{R}"
        used2 = _vlen(head_left) + _vlen(head_right)
        _box_line(head_left + (" " * max(0, INNER_WIDTH - used2)) + head_right)
        _box_line(f"  {D}{analysis['posture']}{R}")
        _box_line(f"  {D}profile {analysis['profile']}{R}")

        if analysis["attack_chains"]:
            _box_sep()
            _box_line(f"  {B}{Colors.BRIGHT_RED}ATTACK CHAINS{R}")
            for ch in analysis["attack_chains"][:4]:
                cc = Colors.BRIGHT_RED if ch["severity"] == "critical" else Colors.YELLOW
                _box_line(f"  {cc}▸{R} {ch['name'][:60]}")

        if analysis["priorities"]:
            _box_sep()
            _box_line(f"  {B}{Colors.BRIGHT_WHITE}FIX IN THIS ORDER{R}")
            for p in analysis["priorities"][:5]:
                pc = Colors.BRIGHT_RED if p["status"] == "CRITICAL" else Colors.YELLOW
                tag = f" {Colors.BRIGHT_RED}[chain]{R}" if p["in_attack_chain"] else ""
                _box_line(f"  {pc}{p['rank']}.{R} {p['label'][:48]}{tag}")
        _box_bottom()

        # AI narrative (only if --ai produced one)
        nar = analysis.get("ai_narrative")
        if nar:
            print(f"  {Colors.BRIGHT_MAGENTA}{B}AI NARRATIVE{R} "
                  f"{D}({nar.get('provider')}/{nar.get('model')}){R}\n")
            import textwrap as _tw
            for para in nar.get("text", "").split("\n"):
                for line in _tw.wrap(para, width=72) or [""]:
                    print(f"  {line}")
            print(f"\n  {D}{nar.get('disclaimer', '')}{R}\n")

    # Opt-in: map findings to process exit code for CI integration.
    # 0 = clean (no critical, no warning), 1 = warnings only, 2 = critical present.
    # Off by default to avoid breaking existing scripts that rely on exit 0.
    if args.exit_code:
        if counts.get("critical", 0) > 0:
            sys.exit(2)
        if counts.get("warning", 0) > 0:
            sys.exit(1)
        sys.exit(0)

if __name__ == "__main__":
    main()
