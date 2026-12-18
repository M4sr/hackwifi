"""
utils.py - Shared utilities for HackWiFi toolkit.
Banners, ANSI colors, logging, and common helpers.
"""

import os
import re
import shutil
import sys
import time
import random
import string
import logging
from datetime import datetime

# ---------------------------------------------------------------------------
# Tool discovery (airodump-ng/aireplay-ng/iw sering di /usr/sbin)
# ---------------------------------------------------------------------------
_STANDARD_TOOL_DIRS = ("/usr/local/sbin", "/usr/sbin", "/sbin")


def _augment_tool_path():
    """Tambahkan direktori sbin standar ke PATH bila belum ada."""
    path = os.environ.get("PATH", "")
    parts = path.split(os.pathsep) if path else []
    changed = False
    for d in _STANDARD_TOOL_DIRS:
        if os.path.isdir(d) and d not in parts:
            parts.append(d)
            changed = True
    if changed:
        os.environ["PATH"] = os.pathsep.join(parts)


_augment_tool_path()


def find_tool(name):
    """Cari binary di PATH maupun direktori sbin standar."""
    found = shutil.which(name)
    if found:
        return found
    for d in _STANDARD_TOOL_DIRS:
        cand = os.path.join(d, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def is_root():
    """True kalau proses berjalan sebagai root."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def require_root(action: str, tag: str = "ROOT") -> bool:
    """Log error + return False kalau bukan root."""
    if is_root():
        return True
    log(f"{action} butuh akses root. Jalankan ulang dengan: sudo python3 main.py",
        "error", tag)
    return False


# ---------------------------------------------------------------------------
# ANSI color codes (fallback when 'rich' or terminal color is unavailable)
# ---------------------------------------------------------------------------
class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[31m"
    GREEN   = "\033[32m"
    YELLOW  = "\033[33m"
    BLUE    = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN    = "\033[36m"
    WHITE   = "\033[37m"
    BRED    = "\033[91m"
    BGREEN  = "\033[92m"
    BYELLOW = "\033[93m"
    BBLUE   = "\033[94m"
    BMAGENTA= "\033[95m"
    BCYAN   = "\033[96m"


def color(text, *codes):
    """Wrap text in ANSI codes."""
    return "".join(codes) + str(text) + C.RESET


HACKWIFI_ART = [
    r" ██╗  ██╗ █████╗  ██████╗██╗  ██╗    ██╗    ██╗██╗███████╗██╗",
    r" ██║  ██║██╔══██╗██╔════╝██║ ██╔╝    ██║    ██║██║██╔════╝██║",
    r" ███████║███████║██║     █████╔╝     ██║ █╗ ██║██║█████╗  ██║",
    r" ██╔══██║██╔══██║██║     ██╔═██╗     ██║███╗██║██║██╔══╝  ██║",
    r" ██║  ██║██║  ██║╚██████╗██║  ██╗    ╚███╔███╔╝██║██║     ██║",
    r" ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝     ╚══╝╚══╝ ╚═╝╚═╝     ╚═╝",
]


def banner():
    """Print the HackWiFi ASCII banner with a highlighted 'dev by M4sr' credit."""
    art = HACKWIFI_ART
    skull = color("☠", C.BRED, C.BOLD)
    tag = "S U I T E   S E R A N G A N   W I F I"
    print()
    for line in art:
        print("  " + color(line, C.BGREEN, C.BOLD))
    print(f"  {skull}  " + color(tag, C.BYELLOW, C.BOLD)
          + f"  {skull}   " + color("v3.0", C.BCYAN, C.BOLD))
    inner = 58
    tail_plain = "   //   KUASAI UDARA · KENDALIKAN SINYAL"
    print("  " + color("  ╔" + "═" * inner + "╗", C.BMAGENTA, C.BOLD))
    badge_plain = "» dev by M4sr «"
    badge = ("\033[1;97;41m " + badge_plain + " \033[0m")  # white on red, bold
    tail = color(tail_plain, C.BMAGENTA, C.BOLD)
    total = len(badge_plain) + 2 + len(tail_plain)
    lp = max(0, (inner - total) // 2)
    rp = max(0, inner - total - lp)
    print("  " + color("  ║", C.BMAGENTA, C.BOLD) + " " * lp
          + badge + tail + " " * rp + color("║", C.BMAGENTA, C.BOLD))
    print("  " + color("  ╚" + "═" * inner + "╝", C.BMAGENTA, C.BOLD))
    print("  " + color("  scan · deauth · handshake · pmkid · wps · crack · portal",
                      C.BCYAN, C.DIM))
    print()


# Sink log opsional (dipakai UI untuk menampilkan log di dalam box)
_LOG_SINK = None


def set_log_sink(sink):
    """Pasang callback sink(level, tag, msg). Return sink sebelumnya."""
    global _LOG_SINK
    prev = _LOG_SINK
    _LOG_SINK = sink
    return prev


def log(msg, level="info", tag=None):
    """Colored, timestamped console logging."""
    if _LOG_SINK is not None:
        try:
            _LOG_SINK(level, tag, msg)
            return
        except Exception:
            pass
    ts = datetime.now().strftime("%H:%M:%S")
    tags = {
        "info":    (C.BCYAN,   "[*]"),
        "ok":      (C.BGREEN,  "[+]"),
        "warn":    (C.BYELLOW, "[!]"),
        "error":   (C.BRED,    "[-]"),
        "attack":  (C.BMAGENTA,"[>"),
        "crack":   (C.BYELLOW, "[#]"),
    }
    code, marker = tags.get(level, (C.WHITE, "[?]"))
    if tag:
        marker = f"{marker} {tag}"
    print(f"{C.DIM}{ts}{C.RESET} {color(marker, code)} {msg}")


def spinner(message, duration=1.0):
    """Simple animated spinner for long operations."""
    frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    end = time.time() + duration
    i = 0
    while time.time() < end:
        sys.stdout.write(f"\r{color(frames[i % len(frames)], C.BCYAN)} {message}")
        sys.stdout.flush()
        time.sleep(0.08)
        i += 1
    sys.stdout.write("\r" + " " * (len(message) + 4) + "\r")
    sys.stdout.flush()


def progress(current, total, prefix="Progres", width=40):
    """Render a text progress bar."""
    pct = (current / total) if total else 0
    filled = int(width * pct)
    bar = "█" * filled + "░" * (width - filled)
    sys.stdout.write(
        f"\r{prefix} [{color(bar, C.BGREEN)}] {current}/{total} ({pct*100:.1f}%)"
    )
    sys.stdout.flush()
    if current >= total:
        sys.stdout.write("\n")


def random_mac():
    """Generate a random MAC address (locally administered)."""
    return "42:" + ":".join(f"{random.randint(0,255):02x}" for _ in range(5))


def random_ssid(length=8):
    """Generate a random SSID."""
    chars = string.ascii_letters + string.digits
    return "".join(random.choice(chars) for _ in range(length))


def now_stamp():
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def safe_filename(name, max_len=40, fallback=""):
    """Ubah teks (mis. SSID) menjadi komponen nama file yang aman & terbaca.

    Spasi/simbol diganti garis bawah, aksen dinormalisasi ke ASCII, dan
    panjang dibatasi agar tidak melebihi batas nama file filesystem.
    """
    import unicodedata
    text = unicodedata.normalize("NFKD", str(name or ""))
    text = text.encode("ascii", "ignore").decode("ascii")
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("._-")
    if len(text) > max_len:
        text = text[:max_len].rstrip("._-")
    return text or fallback


def ensure_dir(path):
    """Create directory if it doesn't exist."""
    os.makedirs(path, exist_ok=True)
    return path


def setup_logging(logfile=None, level=logging.INFO):
    """Configure logging to file + console."""
    handlers = [logging.StreamHandler(sys.stdout)]
    if logfile:
        ensure_dir(os.path.dirname(logfile))
        handlers.append(logging.FileHandler(logfile))
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
        handlers=handlers,
    )
    return logging.getLogger("hackwifi")