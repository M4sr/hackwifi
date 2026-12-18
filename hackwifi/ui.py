"""
ui.py - Advanced hacker-themed UI with arrow-key navigation.

Features:
    - Arrow-key / WASD navigation (raw ANSI, no curses dependency)
    - 2-panel layout: menu + live info panel (selected item details / system)
    - Matrix boot animation + glitch reveal
    - 5 hacker themes (matrix / cyberpunk / ghost / blood / terminal)
    - ANSI/unicode aware width math (boxes never break)
    - Graceful fallback for non-TTY (piped input, tests)

Entry:
    from hackwifi.ui import HackerUI
    ui = HackerUI()
    choice = ui.menu("Title", ["Item 1", "Item 2"])
"""

import os
import re
import sys
import time
import random
import select
import shutil
import textwrap
import threading
import unicodedata
import datetime
from collections import deque

from . import utils

try:
    import termios
    import tty
    _HAS_TERMIOS = True
except ImportError:  # pragma: no cover
    _HAS_TERMIOS = False


# ---------------------------------------------------------------------------
# ANSI escape codes
# ---------------------------------------------------------------------------
class ANSI:
    RESET      = "\033[0m"
    BOLD       = "\033[1m"
    DIM        = "\033[2m"
    ITALIC     = "\033[3m"
    UNDERLINE  = "\033[4m"
    BLINK      = "\033[5m"
    REVERSE    = "\033[7m"

    BLACK      = "\033[30m"
    RED        = "\033[31m"
    GREEN      = "\033[32m"
    YELLOW     = "\033[33m"
    BLUE       = "\033[34m"
    MAGENTA    = "\033[35m"
    CYAN       = "\033[36m"
    WHITE      = "\033[37m"

    BRIGHT_BLACK   = "\033[90m"
    BRIGHT_RED     = "\033[91m"
    BRIGHT_GREEN   = "\033[92m"
    BRIGHT_YELLOW  = "\033[93m"
    BRIGHT_BLUE    = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN    = "\033[96m"
    BRIGHT_WHITE   = "\033[97m"

    BG_BLACK   = "\033[40m"
    BG_RED     = "\033[41m"
    BG_GREEN   = "\033[42m"
    BG_YELLOW  = "\033[43m"
    BG_BLUE    = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN    = "\033[46m"
    BG_WHITE   = "\033[47m"

    HIDE_CURSOR  = "\033[?25l"
    SHOW_CURSOR  = "\033[?25h"
    CLEAR_SCREEN = "\033[2J"
    CLEAR_LINE   = "\033[K"
    HOME         = "\033[H"

    # Box drawing
    TL, TR, BL, BR = "┏", "┓", "┗", "┛"
    H, V = "━", "┃"
    DTL, DTR, DBL, DBR = "╔", "╗", "╚", "╝"
    DH, DV = "═", "║"
    RTL, RTR, RBL, RBR = "╭", "╮", "╰", "╯"
    RH, RV = "─", "│"


# ---------------------------------------------------------------------------
# Width helpers (ANSI + unicode aware)
# ---------------------------------------------------------------------------
def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from text."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\033":
            i += 1
            if i < n and text[i] == "[":
                i += 1
                while i < n and not ("@" <= text[i] <= "~"):
                    i += 1
                i += 1
            else:
                i += 1
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def visible_width(text: str) -> int:
    """Display width of text, ignoring ANSI codes and counting wide chars."""
    plain = strip_ansi(text)
    width = 0
    for ch in plain:
        if unicodedata.combining(ch):
            continue
        ea = unicodedata.east_asian_width(ch)
        width += 2 if ea in ("W", "F") else 1
    return width


def pad(text: str, width: int, align: str = "left") -> str:
    """Pad text to a visible width (ANSI aware). Truncates if too long."""
    current = visible_width(text)
    if current > width:
        # Truncate visible characters while keeping ANSI intact-ish
        plain = strip_ansi(text)
        cut = ""
        w = 0
        for ch in plain:
            cw = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
            if w + cw > width:
                break
            cut += ch
            w += cw
        return cut
    gap = width - current
    if align == "right":
        return " " * gap + text
    if align == "center":
        left = gap // 2
        return " " * left + text + " " * (gap - left)
    return text + " " * gap


# ---------------------------------------------------------------------------
# Themes
# ---------------------------------------------------------------------------
THEMES = {
    "matrix": {
        "name": "Matrix",
        "desc": "Hujan fosfor hijau. Klasik abadi.",
        "primary": ANSI.BRIGHT_GREEN,
        "secondary": ANSI.GREEN,
        "accent": ANSI.BRIGHT_CYAN,
        "muted": ANSI.BRIGHT_BLACK,
        "border": ANSI.GREEN,
        "title": ANSI.BRIGHT_GREEN + ANSI.BOLD,
        "selected": ANSI.BRIGHT_GREEN + ANSI.BOLD,
        "status": ANSI.GREEN + ANSI.DIM,
        "danger": ANSI.BRIGHT_RED,
        "rain": "01ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜﾝ",
        "cursor": "▶",
        "art": "matrix",
        "scanlines": True,
    },
    "cyberpunk": {
        "name": "Cyberpunk",
        "desc": "Neon magenta & cyan. Kota malam.",
        "primary": ANSI.BRIGHT_MAGENTA,
        "secondary": ANSI.BRIGHT_CYAN,
        "accent": ANSI.BRIGHT_YELLOW,
        "muted": ANSI.BRIGHT_BLACK,
        "border": ANSI.MAGENTA,
        "title": ANSI.BRIGHT_MAGENTA + ANSI.BOLD,
        "selected": ANSI.BRIGHT_MAGENTA + ANSI.BOLD,
        "status": ANSI.BRIGHT_CYAN + ANSI.DIM,
        "danger": ANSI.BRIGHT_RED,
        "rain": "01<>/\\[]{}#$%&*+=~",
        "cursor": "►",
        "art": "cyberpunk",
        "scanlines": False,
    },
    "ghost": {
        "name": "Ghost",
        "desc": "Statis putih dingin. Ada yang mengawasi.",
        "primary": ANSI.BRIGHT_WHITE,
        "secondary": ANSI.WHITE,
        "accent": ANSI.BRIGHT_CYAN,
        "muted": ANSI.BRIGHT_BLACK,
        "border": ANSI.WHITE,
        "title": ANSI.BRIGHT_WHITE + ANSI.BOLD,
        "selected": ANSI.BRIGHT_WHITE + ANSI.BOLD,
        "status": ANSI.WHITE + ANSI.DIM,
        "danger": ANSI.BRIGHT_RED,
        "rain": "░▒▓█▄▀■□▪▫",
        "cursor": "◆",
        "art": "ghost",
        "scanlines": True,
    },
    "blood": {
        "name": "Blood",
        "desc": "Merah di atas hitam. Tanpa ampun.",
        "primary": ANSI.BRIGHT_RED,
        "secondary": ANSI.RED,
        "accent": ANSI.BRIGHT_YELLOW,
        "muted": ANSI.BRIGHT_BLACK,
        "border": ANSI.RED,
        "title": ANSI.BRIGHT_RED + ANSI.BOLD,
        "selected": ANSI.BRIGHT_RED + ANSI.BOLD,
        "status": ANSI.RED + ANSI.DIM,
        "danger": ANSI.BRIGHT_RED,
        "rain": "01ᚠᚢᚦᚨᚱᚲᚷᚹᚺᚾᛁᛃᛇᛈᛉᛊᛏᛒᛖᛗᛚᛜᛞᛟ",
        "cursor": "☠",
        "art": "blood",
        "scanlines": True,
    },
    "terminal": {
        "name": "Terminal",
        "desc": "CRT amber. Intrusi sekolah lama.",
        "primary": ANSI.BRIGHT_YELLOW,
        "secondary": ANSI.YELLOW,
        "accent": ANSI.WHITE,
        "muted": ANSI.BRIGHT_BLACK,
        "border": ANSI.YELLOW,
        "title": ANSI.BRIGHT_YELLOW + ANSI.BOLD,
        "selected": ANSI.BRIGHT_YELLOW + ANSI.BOLD,
        "status": ANSI.YELLOW + ANSI.DIM,
        "danger": ANSI.BRIGHT_RED,
        "rain": "0123456789ABCDEF",
        "cursor": ">",
        "art": "terminal",
        "scanlines": False,
    },
}

DEFAULT_THEME = "matrix"


def _term_size(default=(100, 30)):
    """Real terminal size via ioctl, ignoring stale COLUMNS/LINES env vars."""
    for fd in (1, 0):
        try:
            s = os.get_terminal_size(fd)
            if s.columns > 0 and s.lines > 0:
                return s.columns, s.lines
        except Exception:
            continue
    return default


# ---------------------------------------------------------------------------
# Raw terminal input
# ---------------------------------------------------------------------------
class RawInput:
    """Capture arrow keys / WASD without curses."""

    def __init__(self):
        self._old_settings = None
        self._active = False

    def __enter__(self):
        self._active = True
        if _HAS_TERMIOS and sys.stdin.isatty():
            try:
                self._old_settings = termios.tcgetattr(sys.stdin)
                # cbreak: no line buffering / no echo, but OUTPUT stays normal
                # (ONLCR kept) so "\n" doesn't cascade diagonally.
                tty.setcbreak(sys.stdin.fileno())
            except Exception:
                self._old_settings = None
        return self

    def __exit__(self, *args):
        self._active = False
        if self._old_settings is not None and sys.stdin.isatty():
            try:
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self._old_settings)
            except Exception:
                pass
        if sys.stdin.isatty():
            sys.stdout.write(ANSI.SHOW_CURSOR)
            sys.stdout.flush()

    def read_key(self, timeout=0.2):
        """
        Returns: 'UP', 'DOWN', 'LEFT', 'RIGHT', 'SELECT', 'BACK', 'QUIT',
                 a digit char, or None on timeout.
        """
        if not sys.stdin.isatty():
            line = sys.stdin.readline()
            if not line:
                return "QUIT"
            line = line.strip()
            if line in ("0", "q", "Q", "quit", "exit"):
                return "BACK"
            if line in ("b", "B"):
                return "BACK"
            if line in ("", "\n"):
                return "SELECT"
            return line  # digits or arbitrary -> handled by caller

        fd = sys.stdin.fileno()
        if not select.select([fd], [], [], timeout)[0]:
            return None

        first = os.read(fd, 1)
        if not first:
            return "QUIT"
        ch = first.decode("latin-1")

        if ch == "\x1b":
            seq = b""
            for _ in range(2):
                if select.select([fd], [], [], 0.05)[0]:
                    seq += os.read(fd, 1)
                else:
                    break
            if seq[:1] == b"[" or seq[:1] == b"O":
                return {
                    b"A": "UP", b"B": "DOWN", b"C": "RIGHT", b"D": "LEFT",
                    b"P": "UP", b"Q": "DOWN", b"R": "RIGHT", b"S": "LEFT",
                }.get(seq[1:2])
            return "BACK"
        if ch in ("\r", "\n"):
            return "SELECT"
        if ch == "\x03":  # Ctrl+C
            return "QUIT"
        return ch


# ---------------------------------------------------------------------------
# In-box process screen (log streaming + result + pause)
# ---------------------------------------------------------------------------
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _plain_line(text):
    """Bersihkan ANSI + karakter kontrol, rapikan spasi."""
    t = strip_ansi(str(text))
    t = _CTRL_RE.sub("", t)
    return t.replace("\t", "    ").rstrip()


class _StreamCatcher:
    """Ganti sys.stdout sementara agar print/rich masuk ke ProcessScreen."""

    encoding = "utf-8"

    def __init__(self, screen):
        self.screen = screen
        self._buf = ""
        self._lock = threading.RLock()

    def isatty(self):
        return False

    def write(self, data):
        if not isinstance(data, str):
            data = str(data)
        chunks = []
        with self._lock:
            self._buf += data
            while True:
                idx = -1
                for sep in ("\n", "\r"):
                    i = self._buf.find(sep)
                    if i != -1 and (idx == -1 or i < idx):
                        idx = i
                if idx == -1:
                    break
                chunks.append(self._buf[:idx])
                sep = self._buf[idx]
                self._buf = self._buf[idx + 1:]
                if sep == "\r" and self._buf.startswith("\n"):
                    self._buf = self._buf[1:]
        for chunk in chunks:
            self.screen.captured_line(chunk)
        return len(data)

    def flush(self):
        with self._lock:
            if self._buf:
                chunk, self._buf = self._buf, ""
            else:
                chunk = ""
        if chunk:
            self.screen.captured_line(chunk)

    def fileno(self):
        raise OSError("stream tidak punya fileno")


class ProcessScreen:
    """Layar proses di dalam box UI: log live, hasil, dan pause tanpa scroll."""

    _MARKERS = {
        "info": ("[*]", "secondary"),
        "ok": ("[+]", "primary"),
        "warn": ("[!]", "accent"),
        "error": ("[-]", "danger"),
        "attack": ("[>]", "accent"),
        "crack": ("[#]", "primary"),
    }
    _SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, ui, title, subtitle=""):
        self.ui = ui
        self.title = title
        self.subtitle = subtitle or ""
        self._lines = deque(maxlen=8000)
        self._lock = threading.RLock()
        self._status = "berjalan..."
        self._done = False
        self._active = False
        self._raw_active = False
        self._stdout_prev = None
        self._stderr_prev = None
        self._sink_prev = None
        self._catcher = None
        self._last_draw = 0.0
        self._frame = 0
        self._stop = threading.Event()
        self._thread = None

    # -- lifecycle ---------------------------------------------------------
    def __enter__(self):
        self._active = True
        self.ui._raw.__enter__()
        self._raw_active = True
        self._stdout_prev = sys.stdout
        self._stderr_prev = sys.stderr
        self._stdout_prev.write(ANSI.HIDE_CURSOR)
        self._stdout_prev.flush()
        self._catcher = _StreamCatcher(self)
        sys.stdout = self._catcher
        sys.stderr = self._catcher
        self._sink_prev = utils.set_log_sink(self._on_log)
        self._thread = threading.Thread(target=self._ticker, daemon=True)
        self._thread.start()
        self.draw(force=True)
        return self

    def __exit__(self, exc_type, exc, tb):
        self._stop.set()
        self._active = False
        try:
            if self._catcher:
                self._catcher.flush()
        except Exception:
            pass
        sys.stdout = self._stdout_prev or sys.__stdout__
        sys.stderr = getattr(self, "_stderr_prev", None) or sys.__stderr__
        try:
            utils.set_log_sink(self._sink_prev)
        except Exception:
            pass
        try:
            if self._stdout_prev:
                self._stdout_prev.flush()
        except Exception:
            pass
        if self._raw_active:
            self.ui._raw.__exit__(None, None, None)
            self._raw_active = False
        return False

    def _ticker(self):
        while not self._stop.wait(0.22):
            self._frame += 1
            try:
                self.draw()
            except Exception:
                pass

    # -- input from logs / captured stdout ---------------------------------
    def _on_log(self, level, tag, msg):
        marker, style = self._MARKERS.get(level, ("[?]", "muted"))
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        prefix = f"{ts} {marker}"
        if tag:
            prefix += f" {tag}"
        self.add_line(style, f"{prefix} {msg}")

    def captured_line(self, raw):
        text = _plain_line(raw)
        if text.strip():
            self.add_line("secondary", text.strip())

    def add_line(self, style, text):
        inner = max(12, self._inner_width())
        pieces = str(text).replace("\r", "").split("\n")
        with self._lock:
            for piece in pieces:
                wrapped = textwrap.wrap(piece, width=inner, break_long_words=True,
                                        break_on_hyphens=False) or [""]
                self._lines.append((style, wrapped[0]))
                for cont in wrapped[1:]:
                    self._lines.append(("muted", cont))
        self.draw()

    # -- content blocks -----------------------------------------------------
    def show_result(self, title, rows, ok=True, pause_label="tekan Enter untuk lanjut"):
        """Tampilkan blok hasil di dalam layar proses."""
        with self._lock:
            self._lines.append(("", ""))
            icon = "✓" if ok else "✗"
            self._lines.append(("primary" if ok else "danger", f"{icon} {title}"))
            label_w = max([visible_width(str(k)) for k, _ in rows] or [0])
            inner = max(12, self._inner_width())
            for k, v in rows:
                ks = str(k)
                vs = str(v)
                pad_k = " " * max(0, label_w - visible_width(ks))
                line = f"  {ks}{pad_k} : {vs}"
                wrapped = textwrap.wrap(line, width=inner, break_long_words=True,
                                        break_on_hyphens=False) or [""]
                self._lines.append(("secondary", wrapped[0]))
                for cont in wrapped[1:]:
                    self._lines.append(("muted", "      " + cont))
        self._done = True
        self._status = pause_label
        self.draw(force=True)

    def show_table(self, title, headers, rows, ok=True, note="",
                   pause_label="tekan Enter untuk lanjut"):
        """Tampilkan tabel sederhana di dalam layar proses."""
        headers = [str(h) for h in headers]
        rows = [[str(c) for c in r] for r in rows]
        ncols = len(headers)
        widths = [visible_width(headers[i]) for i in range(ncols)]
        for r in rows:
            for i in range(min(ncols, len(r))):
                widths[i] = max(widths[i], visible_width(r[i]))
        with self._lock:
            inner = max(12, self._inner_width())
            sep_w = 3 * (ncols - 1)
            budget = inner - sep_w
            while sum(widths) > budget and max(widths) > 4:
                i = widths.index(max(widths))
                widths[i] -= 1
            sep = self._c_plain("muted", " │ ")

            def fmt(cells, style):
                cells = list(cells) + [""] * (ncols - len(cells))
                parts = [pad(cells[i], widths[i]) for i in range(ncols)]
                return sep.join(parts)

            self._lines.append(("", ""))
            icon = "✓" if ok else "✗"
            self._lines.append(("primary" if ok else "danger", f"{icon} {title}"))
            sep_line = "─" * min(inner, max(10, sum(widths) + sep_w))
            self._lines.append(("muted", sep_line))
            self._lines.append(("accent", fmt(headers, "accent")))
            self._lines.append(("muted", sep_line))
            for r in rows:
                self._lines.append(("secondary", fmt(r, "secondary")))
            if not rows:
                self._lines.append(("secondary", "  (kosong)"))
            if note:
                self._lines.append(("muted", note))
        self._done = True
        self._status = pause_label
        self.draw(force=True)

    def _c_plain(self, style, text):
        return self.ui._c(self.ui.theme.get(style, self.ui.theme["primary"]), text)

    def status(self, text):
        self._status = str(text)
        self.draw()

    # -- pause --------------------------------------------------------------
    def pause(self, label=None):
        self._done = True
        if label:
            self._status = label
        elif "enter" not in self._status.lower():
            self._status = "tekan Enter untuk lanjut"
        self.draw(force=True)
        while True:
            key = self.ui._raw.read_key(timeout=0.2)
            if key is None:
                if self.ui.sync_size():
                    self.draw(force=True)
                continue
            if key in ("SELECT", "BACK", "QUIT", "q", "Q", "\x1b"):
                return
            # abaikan tombol lain

    # -- rendering ----------------------------------------------------------
    def _inner_width(self):
        term_w, _ = _term_size()
        W = self.ui.width if self.ui.fixed_width else max(36, term_w - 2)
        return W - 4

    def draw(self, force=False):
        with self._lock:
            if not self._active:
                return
            now = time.time()
            if not force and (now - self._last_draw) < 0.04:
                return
            self._last_draw = now

            term_w, rows = _term_size()
            W = self.ui.width if self.ui.fixed_width else max(36, term_w - 2)
            self.ui.width = W
            self.ui.height = rows
            theme = self.ui.theme
            margin_x = max(0, (term_w - W) // 2)

            try:
                header = self.ui.header_lines(compact=True) if rows >= 14 else []
            except Exception:
                header = []
            has_sub = bool(self.subtitle)
            fixed = len(header) + 5 + (1 if has_sub else 0)
            body_h = max(1, rows - 1 - fixed)

            with self._lock:
                visible = list(self._lines)[-body_h:]
            while len(visible) < body_h:
                visible.append(("", ""))

            out = list(header)
            out.append(self.ui._top(self.title, W))
            if has_sub:
                out.append(self.ui._row(self._c_plain("secondary", self.subtitle), W))
            out.append(self.ui._row(self._c_plain("muted", ANSI.RH * max(0, W - 4)), W))
            for style, text in visible:
                if not text:
                    out.append(self.ui._row("", W))
                else:
                    code = theme.get(style, theme["primary"])
                    out.append(self.ui._row(self.ui._c(code, text), W))
            out.append(self.ui._row(self._c_plain("muted", ANSI.RH * max(0, W - 4)), W))
            spin = "" if self._done else self._SPIN[self._frame % len(self._SPIN)] + " "
            status_line = f"{spin}{self._status}"
            help_txt = " · Ctrl+C batal" if not self._done else ""
            out.append(self.ui._row(
                self._c_plain("accent" if not self._done else "primary", status_line)
                + self._c_plain("muted", help_txt), W))
            out.append(self.ui._bottom(W))

            # Jangan pernah melebihi layar supaya terminal tidak scroll
            max_lines = max(1, rows - 1)
            if len(out) > max_lines:
                out = out[-max_lines:]
            prefix = " " * margin_x
            if margin_x:
                out = [prefix + ln for ln in out]
            buf = ANSI.HOME + ANSI.CLEAR_SCREEN + "\n".join(out)
            try:
                self._stdout_prev.write(buf)
                self._stdout_prev.flush()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# HackerUI
# ---------------------------------------------------------------------------
class HackerUI:
    """
    Advanced hacker-themed UI with arrow-key navigation.

        ui = HackerUI(theme="matrix")
        choice = ui.menu("Select Target", [("AP1", "wpa2"), "AP2"])
        ui.section("Scanning")
        ui.success("done")
    """

    def __init__(self, theme: str = DEFAULT_THEME, width: int = None):
        self.theme_name = theme if theme in THEMES else DEFAULT_THEME
        self.theme = THEMES[self.theme_name]
        self.fixed_width = width is not None
        term_w, term_h = _term_size()
        self.width = width if self.fixed_width else max(36, term_w - 2)
        self.height = term_h
        self._raw = RawInput()

    def sync_size(self):
        """Refresh width/height from the real terminal. Returns True if changed."""
        term_w, term_h = _term_size()
        w = self.width if self.fixed_width else max(36, term_w - 2)
        changed = (w != self.width) or (term_h != self.height)
        self.width, self.height = w, term_h
        return changed

    def _center_line(self, content, width=None):
        width = self.width if width is None else width
        gap = max(0, width - visible_width(content))
        return " " * (gap // 2) + content

    # -- styling -----------------------------------------------------------
    def _c(self, code, text):
        return f"{code}{text}{ANSI.RESET}"

    # -- panel primitives --------------------------------------------------
    def _top(self, title, w):
        t = self.theme
        inner = w - 2
        label = f" {title} " if title else ""
        fill = max(0, inner - visible_width(label) - 1)
        left = ANSI.DH
        return (self._c(t["border"], ANSI.DTL + left)
                + (self._c(t["title"], label) if label else "")
                + self._c(t["border"], ANSI.DH * fill + ANSI.DTR))

    def _bottom(self, w):
        t = self.theme
        return self._c(t["border"], ANSI.DBL + ANSI.DH * (w - 2) + ANSI.DBR)

    def _row(self, content, w):
        t = self.theme
        inner = w - 4  # space + content + space
        body = pad(content, inner)
        return (self._c(t["border"], ANSI.DV) + " " + body + " "
                + self._c(t["border"], ANSI.DV))

    # -- header art --------------------------------------------------------
    def _art(self):
        """Big HACKWIFI block art + skull tagline, colored with the active theme."""
        t = self.theme
        out = []
        for line in utils.HACKWIFI_ART:
            out.append(self._c(t["primary"], line))
        skull = self._c(t["danger"], "☠")
        tag = self._c(t["accent"], "  S U I T E   S E R A N G A N   W I F I  ")
        ver = self._c(t["muted"], "  //  v3.0")
        out.append(f"{skull}{tag}{skull}{ver}")
        return "\n".join(out)

    def header_lines(self, compact=False):
        """Header block that sits directly on top of the menu frame."""
        t = self.theme
        W = self.width
        if not compact:
            W = self.width
            lines = [self._center_line(self._c(t["primary"], line), W)
                     for line in utils.HACKWIFI_ART]
            skull = self._c(t["danger"], "☠")
            tag = (" " + skull
                   + self._c(t["accent"], "  S U I T E   S E R A N G A N   W I F I  ")
                   + skull
                   + self._c(t["muted"], "  //  v3.0"))
            lines.append(self._center_line(tag, W))
            # full-width credit box that connects straight into the menu frame
            inner = W - 2
            badge = (self._c(t["accent"], "» ")
                     + self._c(t["title"] + ANSI.REVERSE, " dev by M4sr ")
                     + self._c(t["accent"], " «"))
            lines.append(self._c(t["border"], "╔" + ANSI.DH * inner + "╗"))
            lines.append(self._c(t["border"], ANSI.DV)
                         + pad(badge, inner, "center")
                         + self._c(t["border"], ANSI.DV))
            lines.append(self._c(t["border"], "╚" + ANSI.DH * inner + "╝"))
            return lines

        # compact 2-line header, exactly the menu width, attached to the frame
        inner = W - 2
        title = " ☠ HACKWIFI  //  SUITE SERANGAN WIFI  //  v3.0 "
        if visible_width(title) > inner - 3:
            title = " ☠ HACKWIFI // SERANGAN WIFI "
        if visible_width(title) > inner - 3:
            title = " HACKWIFI "
        fill = max(0, inner - 1 - visible_width(title))
        line1 = (self._c(t["border"], "╔" + ANSI.DH)
                 + self._c(t["title"], title)
                 + self._c(t["border"], ANSI.DH * fill + "╗"))
        badge = (self._c(t["accent"], "» ")
                 + self._c(t["title"] + ANSI.REVERSE, " dev by M4sr ")
                 + self._c(t["accent"], " «"))
        tag_full = "  ·  KUASAI UDARA · KENDALIKAN SINYAL"
        if inner >= 17 + len(tag_full) + 2:
            content = pad(badge + self._c(t["muted"], tag_full), inner, "center")
        else:
            content = pad(badge, inner, "center")
        line2 = (self._c(t["border"], ANSI.DV) + content
                 + self._c(t["border"], ANSI.DV))
        return [line1, line2]

    # -- boot animation ----------------------------------------------------
    def boot(self, fast=False):
        """Matrix rain intro. Skipped when not a TTY; header is drawn by the menu."""
        if not sys.stdin.isatty():
            return
        t = self.theme
        cols = max(20, min(self.width, max(20, _term_size()[0] - 2)))
        rows = max(4, min(12, self.height - 4))
        charset = t["rain"]
        try:
            sys.stdout.write(ANSI.HIDE_CURSOR + ANSI.CLEAR_SCREEN + ANSI.HOME)
            for frame in range(10 if not fast else 4):
                lines = []
                for r in range(rows):
                    density = 0.10 + (r / rows) * 0.35
                    line = "".join(
                        random.choice(charset) if random.random() < density else " "
                        for _ in range(cols)
                    )
                    lines.append(self._c(t["secondary"], line))
                sys.stdout.write(ANSI.HOME + "\n".join(lines))
                sys.stdout.flush()
                time.sleep(0.05 if not fast else 0.02)
            sys.stdout.write(ANSI.CLEAR_SCREEN + ANSI.HOME)
            sys.stdout.flush()
        except Exception:
            pass

    def banner(self, glitch=False):
        """Print the themed banner."""
        self.clear()
        t = self.theme
        art = self._art()
        art_lines = art.splitlines()
        fits = bool(art_lines) and max(visible_width(l) for l in art_lines) <= self.width
        if not fits:
            # narrow terminal: skip the big ASCII art instead of wrapping it
            print(self._c(t["primary"], "  ▓▒░ HACKWIFI ░▒▓"))
            print(self._c(t["accent"], "  SUITE SERANGAN WIFI  ·  dev by M4sr"))
        else:
            if glitch:
                # brief glitch flicker over the art
                chars = "!@#$%^&*()_+-=[]{}|;:,.<>?/"
                for _ in range(2):
                    noisy = "".join(
                        c if (c.isspace() or random.random() > 0.25)
                        else random.choice(chars)
                        for c in strip_ansi(art)
                    )
                    sys.stdout.write(ANSI.HOME + self._c(t["danger"], noisy))
                    sys.stdout.flush()
                    time.sleep(0.05)
                sys.stdout.write(ANSI.HOME)
            print(art)

        # Highlighted credit badge
        box_w = max(34, min(60, self.width - 4))
        inner = box_w - 2
        print("  " + self._c(t["border"], "╔" + ANSI.DH * inner + "╗"))
        badge = (self._c(t["accent"], "» ")
                 + self._c(t["title"] + ANSI.REVERSE, " dev by M4sr ")
                 + self._c(t["accent"], " «"))
        print("  " + self._c(t["border"], ANSI.DV)
              + pad(badge, inner, "center")
              + self._c(t["border"], ANSI.DV))
        tagline = "KUASAI UDARA  ·  KENDALIKAN SINYAL"
        if visible_width(tagline) + 2 <= inner:
            print("  " + self._c(t["border"], ANSI.DV)
                  + pad(self._c(t["status"], tagline), inner, "center")
                  + self._c(t["border"], ANSI.DV))
        print("  " + self._c(t["border"], "╚" + ANSI.DH * inner + "╝"))
        print(self._c(t["muted"],
                      "  scan · deauth · handshake · pmkid · wps · crack · portal"))
        print()

    # -- info panel --------------------------------------------------------
    def _info_lines(self, item, info, cfg_hint=None, wrap_w=26):
        t = self.theme
        label, desc = item if isinstance(item, tuple) else (item, "")
        lines = []
        lines.append(self._c(t["title"], " TARGET "))
        lines.append(self._c(t["muted"], " " + ANSI.RH * min(12, max(4, wrap_w - 2))))
        lines.append(self._c(t["primary"], " " + label))
        # wrap description to the panel width
        wrap_w = max(12, wrap_w)
        words = (desc or "—").split()
        cur = ""
        for w in words:
            if len(cur) + len(w) + 1 > wrap_w:
                lines.append(self._c(t["secondary"], " " + cur))
                cur = w
            else:
                cur = (cur + " " + w).strip()
        if cur:
            lines.append(self._c(t["secondary"], " " + cur))
        lines.append("")
        lines.append(self._c(t["title"], " SISTEM "))
        lines.append(self._c(t["muted"], " " + ANSI.RH * min(12, max(4, wrap_w - 2))))
        now = datetime.datetime.now().strftime("%H:%M:%S")
        rows = [
            ("iface", (cfg_hint or {}).get("iface", "wlan0")),
            ("tema", self.theme_name),
            ("waktu", now),
            ("status", "SIAGA"),
        ]
        for k, v in rows:
            color = t["danger"] if k == "status" else t["status"]
            lines.append(self._c(t["muted"], f" {k:<6} ") + self._c(color, v))
        return lines

    # -- menu --------------------------------------------------------------
    def render_menu(self, title, items, selected=0, subtitle="",
                    cfg_hint=None, help_text="↑↓ pilih · Enter pilih · Esc kembali · q keluar",
                    header=None):
        t = self.theme
        term_w, rows = _term_size()
        is_tty = sys.stdout.isatty()
        # Responsive width: always adapt to the real terminal width.
        if self.fixed_width:
            W = self.width
        else:
            W = max(36, term_w - 2)   # 1 column breathing room each side
            self.width = W
            self.height = rows
        compact = W < 78 or rows < 16
        left_w = W if compact else max(46, W - 32)
        right_w = 0 if compact else W - left_w - 1
        margin_x = max(0, (term_w - W) // 2) if is_tty else 0

        # Header block attached to the top of the frame when it fits
        overhead = 7 if compact else 6
        hdr = []
        if header:
            full = self.header_lines(compact=False)
            short = self.header_lines(compact=True)
            full_ok = bool(full) and max(visible_width(l) for l in full) <= W
            if full_ok and rows - overhead - len(items) >= len(full):
                hdr = full
            elif rows - overhead - len(short) >= 3:
                hdr = short

        # Scroll window if terminal is too short to show every line
        max_items = max(3, rows - overhead - len(hdr) - 1)
        start_idx = 0
        if len(items) > max_items:
            start_idx = max(0, min(selected - max_items // 2, len(items) - max_items))
        window = list(enumerate(items))[start_idx:start_idx + max_items]

        left = [self._top(title, left_w)]
        if subtitle:
            sub = subtitle
            if start_idx > 0 or start_idx + max_items < len(items):
                sub = f"{subtitle}  [{start_idx + 1}-{start_idx + len(window)}/{len(items)}]"
            left.append(self._row(self._c(t["secondary"], sub), left_w))
            left.append(self._row(self._c(t["muted"], ANSI.RH * (left_w - 4)), left_w))
        for i, item in window:
            label = item[0] if isinstance(item, tuple) else item
            num = f"{i + 1:>2}"
            if i == selected:
                cur = self._c(t["accent"], t["cursor"])
                body = f"{cur} {self._c(t['muted'], '[' + num + ']')} {self._c(t['selected'], label)}"
            else:
                body = f"  {self._c(t['muted'], '[' + num + ']')} {self._c(t['secondary'], label)}"
            left.append(self._row(body, left_w))

        footer = []
        if compact:
            sel_item = items[selected]
            desc = sel_item[1] if isinstance(sel_item, tuple) else ""
            footer.append(self._row("", left_w))
            footer.append(self._row(self._c(t["accent"], "▸ " + (desc or "")), left_w))
            footer.append(self._row(self._c(t["status"], help_text), left_w))
        else:
            footer.append(self._row("", left_w))
            footer.append(self._row(self._c(t["status"], help_text), left_w))
        # Fill available terminal height (leaving 1 row top/bottom) by
        # stretching the panel box; the block stays centered and full-screen.
        extra = 0
        if is_tty and rows >= 8:
            total = len(hdr) + len(left) + len(footer) + 1  # + bottom border
            if total < rows - 2:
                extra = rows - 2 - total
        panel = left + [""] * extra + footer + [self._bottom(left_w)]

        if compact:
            out = [self._row("", left_w) if ln == "" else ln for ln in panel]
        else:
            right = [self._top("INFO", right_w)]
            info_lines = self._info_lines(items[selected], None, cfg_hint,
                                          wrap_w=max(12, right_w - 4))
            for ln in info_lines:
                right.append(self._row(ln, right_w))
            while len(right) < len(panel) - 1:
                right.append(self._row("", right_w))
            right.append(self._bottom(right_w))

            out = []
            for i in range(len(panel)):
                l = self._row("", left_w) if panel[i] == "" else panel[i]
                r = right[i] if i < len(right) else ""
                out.append(l + " " + r)

        # Vertical centering (only when it still fits inside the terminal)
        body = hdr + out
        top_pad = 0
        if is_tty and len(body) < rows:
            top_pad = (rows - len(body)) // 2
        pad_line = " " * margin_x
        if margin_x:
            body = [pad_line + ln if ln.strip() else ln for ln in body]
        sys.stdout.write("\n".join([""] * top_pad + body) + "\n")
        sys.stdout.flush()

    def menu(self, title, items, subtitle="", cfg_hint=None, start=0, header=None):
        """
        Arrow-key menu. Returns selected index, or -1 for back/quit.
        """
        if not items:
            return -1
        selected = start % len(items)
        self._raw.__enter__()
        try:
            sys.stdout.write(ANSI.HIDE_CURSOR)
            dirty = True
            last_size = _term_size()
            while True:
                if dirty:
                    sys.stdout.write(ANSI.HOME + ANSI.CLEAR_SCREEN)
                    self.render_menu(title, items, selected, subtitle, cfg_hint,
                                     header=header)
                    dirty = False
                    last_size = _term_size()
                try:
                    key = self._raw.read_key(timeout=0.15)
                except KeyboardInterrupt:
                    return -1
                if key is None:
                    # live resize: redraw when the terminal changes size
                    now_size = _term_size()
                    if now_size != last_size:
                        self.sync_size()
                        dirty = True
                    continue
                if key == "UP":
                    selected = (selected - 1) % len(items)
                    dirty = True
                elif key == "DOWN":
                    selected = (selected + 1) % len(items)
                    dirty = True
                elif key == "SELECT":
                    return selected
                elif key in ("BACK", "LEFT"):
                    return -1
                elif key in ("QUIT", "q", "Q"):
                    return -1
                elif key and key.isdigit():
                    idx = int(key)
                    if 1 <= idx <= len(items):
                        return idx - 1
                    if idx == 0:
                        return -1
                elif key == "RIGHT":
                    return selected
        finally:
            self._raw.__exit__()

    # -- feedback ----------------------------------------------------------
    def section(self, title, subtitle=""):
        """Clear screen and print a themed section header."""
        self.clear()
        t = self.theme
        line = ANSI.DH * self.width
        print(self._c(t["border"], line))
        print(self._c(t["title"], f"  ▸ {title}"))
        if subtitle:
            print(self._c(t["secondary"], f"    {subtitle}"))
        print(self._c(t["border"], line))
        print()

    def _msg(self, icon, message, code):
        print(f"  {self._c(code, icon)} {self._c(code, message)}")

    def info(self, message, style=None):
        code = {
            "success": self.theme["accent"],
            "warning": self.theme["secondary"],
            "error": self.theme["danger"],
        }.get(style, self.theme["primary"])
        icon = {"success": "✓", "warning": "!", "error": "✗"}.get(style, "◆")
        self._msg(icon, message, code)

    def success(self, message):
        self._msg("✓", message, self.theme["accent"])

    def warn(self, message):
        self._msg("!", message, self.theme["secondary"])

    def error(self, message):
        self._msg("✗", message, self.theme["danger"])

    def prompt(self, label, default=""):
        """Themed text prompt. Returns stripped input or default."""
        t = self.theme
        suffix = f" [{default}]" if default else ""
        try:
            raw = input(self._c(t["accent"], f"  ❯ {label}{suffix}: ") + ANSI.RESET)
        except (EOFError, KeyboardInterrupt):
            return default
        return raw.strip() or default

    def confirm(self, label, default=True):
        d = "Y/t" if default else "y/T"
        ans = self.prompt(f"{label} ({d})", "y" if default else "t").lower()
        return ans.startswith("y") or ans.startswith("t")

    def pause(self, label="tekan Enter untuk kembali"):
        try:
            input(self._c(self.theme["muted"], f"  ⏎ {label}..."))
        except (EOFError, KeyboardInterrupt):
            pass

    def progress(self, current, total, label="Progres", width=40):
        t = self.theme
        pct = current / total if total else 0
        filled = int(width * pct)
        bar = "█" * filled + "░" * (width - filled)
        sys.stdout.write(
            f"\r  {self._c(t['primary'], label)} "
            f"[{self._c(t['accent'], bar)}] "
            f"{self._c(t['secondary'], f'{current}/{total} ({pct*100:.0f}%)')}"
        )
        sys.stdout.flush()
        if current >= total:
            sys.stdout.write("\n")

    def clear(self):
        sys.stdout.write(ANSI.CLEAR_SCREEN + ANSI.HOME)
        sys.stdout.flush()

    # -- process screen ----------------------------------------------------
    def process(self, title, subtitle=""):
        """Context manager layar proses di dalam box UI."""
        return ProcessScreen(self, title, subtitle)

    def prompt_box(self, label, default="", subtitle=""):
        """Prompt teks di dalam box UI. Return string, atau None kalau Esc."""
        self._raw.__enter__()
        buf = ""
        try:
            sys.stdout.write(ANSI.HIDE_CURSOR)
            while True:
                self.sync_size()
                term_w, rows = _term_size()
                W = self.width if self.fixed_width else max(36, term_w - 2)
                self.width = W
                margin_x = max(0, (term_w - W) // 2)
                t = self.theme
                out = []
                if rows >= 14:
                    out += self.header_lines(compact=True)
                out.append(self._top(f" {label} ", W))
                if subtitle:
                    out.append(self._row(self._c(t["secondary"], subtitle), W))
                out.append(self._row(self._c(t["muted"], ANSI.RH * max(0, W - 4)), W))
                caret = self._c(t["accent"], "▏")
                line = self._c(t["accent"], "❯ ") + self._c(t["primary"], buf) + caret
                out.append(self._row(line, W))
                if default:
                    out.append(self._row(self._c(t["muted"], f"default: {default}"), W))
                out.append(self._row(
                    self._c(t["status"], "ketik nilai · Enter simpan · Esc batal"), W))
                out.append(self._bottom(W))
                if len(out) > max(1, rows - 1):
                    out = out[:max(1, rows - 1)]
                prefix = " " * margin_x
                body = "\n".join((prefix + ln) if margin_x else ln for ln in out)
                sys.stdout.write(ANSI.HOME + ANSI.CLEAR_SCREEN + body)
                sys.stdout.flush()
                key = self._raw.read_key(timeout=0.15)
                if key is None:
                    continue
                if key == "SELECT":
                    return buf.strip() or default
                if key in ("BACK", "QUIT"):
                    return None
                if key in ("\x7f", "\b"):
                    buf = buf[:-1]
                    continue
                if key in ("UP", "DOWN", "LEFT", "RIGHT"):
                    continue
                if len(key) == 1 and key.isprintable():
                    buf += key
        finally:
            self._raw.__exit__(None, None, None)

    # -- themes ------------------------------------------------------------
    def list_themes(self):
        return [(k, v["name"], v["desc"]) for k, v in THEMES.items()]

    def set_theme(self, theme_name):
        if theme_name in THEMES:
            self.theme_name = theme_name
            self.theme = THEMES[theme_name]
            return True
        return False
