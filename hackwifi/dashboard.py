"""
dashboard.py - Dashboard monitoring live bergaya hacker UI.

Menampilkan (semua di dalam satu frame, tanpa scroll):
    - Jaringan WiFi hasil scan live (otomatis + tombol r untuk pindai ulang)
    - Ringkasan sesi: jaringan, capture, laporan, wordlist
    - Feed aktivitas / log terakhir
    - Status interface, tema, jam, dan lama sesi

Penggunaan:
    from hackwifi import dashboard
    dash = dashboard.HackWiFiDashboard(interface="wlx...", theme="matrix")
    dash.run()  # blocking, q/Esc untuk keluar
    # Atau isi state secara manual:
    dash.add_network(network)
    dash.update_attack("deauth", status="running")
"""

import glob
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional

from . import scanner, utils
from . import ui as ui_mod

try:  # tetap kompatibel dengan kode lama yang mengecek flag ini
    from rich.console import Console  # noqa: F401
    RICH_AVAILABLE = True
except ImportError:  # pragma: no cover - rich opsional
    RICH_AVAILABLE = False


@dataclass
class DashboardState:
    """Shared state for the dashboard."""
    interface: str = "wlan0"
    networks: List[dict] = field(default_factory=list)
    attacks: List[dict] = field(default_factory=list)
    handshakes: List[dict] = field(default_factory=list)
    cracks: List[dict] = field(default_factory=list)
    portal_captures: int = 0
    status: str = "idle"
    start_time: float = field(default_factory=time.time)


class HackWiFiDashboard:
    """Dashboard live bertema hacker UI, responsif dan tanpa scroll."""

    _SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    _MARKERS = {
        "info": ("[*]", "secondary"),
        "ok": ("[+]", "primary"),
        "warn": ("[!]", "accent"),
        "error": ("[-]", "danger"),
        "attack": ("[>]", "accent"),
        "crack": ("[#]", "primary"),
    }

    def __init__(self, interface: str = "wlan0", refresh_rate: float = 1.0,
                 theme: Optional[str] = None, scan_duration: Optional[int] = None,
                 output_dir: str = "captures", report_dir: str = "reports",
                 auto_rescan: float = 15.0):
        self.ui = ui_mod.HackerUI(theme=theme or ui_mod.DEFAULT_THEME)
        self.state = DashboardState(interface=interface)
        self.refresh_rate = max(0.2, float(refresh_rate or 1.0))
        self.scan_duration = int(scan_duration or 8)
        self.output_dir = output_dir or "captures"
        self.report_dir = report_dir or "reports"
        self.auto_rescan = max(5.0, float(auto_rescan))

        self._lock = threading.RLock()
        self._events = deque(maxlen=400)
        self._fs = {"captures": [], "reports": [], "wordlists": []}
        self._scanning = False
        self._scan_started = 0.0
        self._last_scan_done = 0.0
        self._last_scan_count = 0
        self._scan_thread = None
        self._running = False
        self._active = False
        self._frame = 0
        self._last_fs_refresh = 0.0

    # ------------------------------------------------------------------
    # State update methods (kompatibel dengan API lama)
    # ------------------------------------------------------------------
    @staticmethod
    def _net_dict(net):
        if hasattr(net, "__dict__"):
            return {
                "ssid": getattr(net, "ssid", "?"),
                "bssid": getattr(net, "bssid", "?"),
                "channel": getattr(net, "channel", 0),
                "signal": getattr(net, "signal", 0),
                "security": getattr(net, "security", "?"),
                "strength": getattr(net, "strength_label", "?"),
            }
        if isinstance(net, dict):
            return dict(net)
        return {"ssid": str(net), "bssid": "?", "channel": 0,
                "signal": 0, "security": "?", "strength": "?"}

    def add_network(self, net):
        """Tambahkan / perbarui satu jaringan (BSSID sama akan diganti)."""
        data = self._net_dict(net)
        with self._lock:
            for i, old in enumerate(self.state.networks):
                if old.get("bssid") == data.get("bssid"):
                    self.state.networks[i] = data
                    return
            self.state.networks.append(data)

    def add_networks(self, nets):
        for n in nets or []:
            self.add_network(n)

    def update_attack(self, name: str, status: str = "running", **kwargs):
        """Update or add an attack entry."""
        with self._lock:
            for a in self.state.attacks:
                if a["name"] == name:
                    a["status"] = status
                    a.update(kwargs)
                    return
            self.state.attacks.append({"name": name, "status": status, **kwargs})

    def add_handshake(self, result: dict):
        with self._lock:
            self.state.handshakes.append(result)
        self._log_event("ok" if (result or {}).get("handshake_captured") else "warn",
                        f"Handshake: {'tertangkap' if (result or {}).get('handshake_captured') else 'gagal'}")

    def add_crack(self, result):
        if hasattr(result, "__dict__"):
            data = {
                "ssid": result.ssid, "password": result.password,
                "found": result.found, "backend": result.backend,
                "attempts": result.attempts, "speed": result.speed,
            }
        elif isinstance(result, dict):
            data = result
        else:
            data = {"found": False, "password": None}
        with self._lock:
            self.state.cracks.append(data)
        self._log_event("ok" if data.get("found") else "warn",
                        f"Crack: {data.get('password') or 'tidak ditemukan'}")

    def set_status(self, status: str):
        self.state.status = status

    def increment_portal_captures(self, n: int = 1):
        self.state.portal_captures += n

    def stop(self):
        """Stop the dashboard loop."""
        self._running = False

    # ------------------------------------------------------------------
    # Event feed & filesystem stats
    # ------------------------------------------------------------------
    def _log_event(self, level, text, tag=""):
        ts = datetime.now().strftime("%H:%M:%S")
        with self._lock:
            self._events.append((ts, level, tag, str(text)))

    def _on_log(self, level, tag, msg):
        """Sink utils.log agar log tidak mencetak keluar frame."""
        self._log_event(level, msg, tag or "")

    def _refresh_fs(self, force=False):
        now = time.time()
        if not force and now - self._last_fs_refresh < 1.0:
            return
        self._last_fs_refresh = now
        caps, reps, wls = [], [], []

        def _collect(patterns, base):
            out = []
            for pat in patterns:
                try:
                    out += glob.glob(os.path.join(base, pat))
                except OSError:
                    pass
            return [p for p in out if os.path.isfile(p)]

        caps = _collect(("*.cap", "*.pcap", "*.pcapng", "*.hcxtrace"), self.output_dir)
        caps.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        reps = _collect(("hackwifi_*.json",), self.report_dir)
        reps.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        wls = _collect(("wordlist*.txt", "*.lst", "*.dict"), self.output_dir)
        wls += _collect(("*.txt",), "wordlists")
        wls = sorted(set(wls), key=lambda p: os.path.getmtime(p), reverse=True)

        with self._lock:
            self._fs = {"captures": caps, "reports": reps, "wordlists": wls}

    # ------------------------------------------------------------------
    # Live scan
    # ------------------------------------------------------------------
    def _start_scan(self, reason: str = ""):
        with self._lock:
            if self._scanning:
                return
            self._scanning = True
            self._scan_started = time.time()
        self._log_event("info", f"Memulai pemindaian{(' (' + reason + ')') if reason else ''}...",
                        "SCAN")
        self._scan_thread = threading.Thread(target=self._scan_worker, daemon=True)
        self._scan_thread.start()

    def _scan_worker(self):
        try:
            nets = scanner.scan(self.state.interface, self.scan_duration)
            nets = scanner.sort_networks(nets, "signal")
            with self._lock:
                self.state.networks = [self._net_dict(n) for n in nets]
                self._last_scan_count = len(nets)
                self._last_scan_done = time.time()
                self._scanning = False
            self._log_event("ok" if nets else "warn",
                            f"Pemindaian selesai: {len(nets)} jaringan", "SCAN")
        except Exception as exc:  # jangan pernah mematikan dashboard
            with self._lock:
                self._scanning = False
                self._last_scan_done = time.time()
            self._log_event("error", f"Pemindaian gagal: {exc}", "SCAN")

    # ------------------------------------------------------------------
    # Rendering helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _security_label(security: str) -> str:
        sec = str(security).strip()
        up = sec.upper()
        if not up or up == "OPEN":
            return "TERBUKA"
        if up == "UNKNOWN":
            return "tidak diketahui"
        return sec.replace("OPEN", "TERBUKA")

    @staticmethod
    def _status_label(status: str) -> str:
        return {
            "idle": "diam", "monitoring": "memantau", "stopped": "berhenti",
            "complete": "selesai", "snapshot": "snapshot",
            "auto-running": "auto berjalan", "running": "berjalan",
            "done": "selesai", "failed": "gagal", "queued": "antre",
        }.get(status, status)

    def _status_text(self):
        if self._scanning:
            elapsed = max(0, int(time.time() - self._scan_started))
            return f"memindai {self.state.interface} · {elapsed}s"
        if self._last_scan_done:
            ts = datetime.fromtimestamp(self._last_scan_done).strftime("%H:%M:%S")
            return f"memantau · scan terakhir {ts} · {self._last_scan_count} jaringan"
        return self._status_label(self.state.status)

    def _c(self, style, text):
        t = self.ui.theme
        return self.ui._c(t.get(style, t["primary"]), str(text))

    def _row(self, styled, W):
        return self.ui._row(styled, W)

    def _table_columns(self, inner):
        if inner >= 82:
            return [("SSID", 26), ("BSSID", 17), ("Kanal", 5), ("Sinyal", 7),
                    ("Keamanan", 11), ("Kekuatan", 11)]
        if inner >= 66:
            return [("SSID", 24), ("BSSID", 17), ("Kanal", 5), ("Sinyal", 7),
                    ("Keamanan", 11)]
        if inner >= 48:
            return [("SSID", 20), ("Kanal", 5), ("Sinyal", 7), ("Keamanan", 11)]
        return [("SSID", 16), ("Sinyal", 7)]

    def _network_rows(self, nets, budget, inner):
        """Bangun baris tabel jaringan (header + data) yang muat di budget."""
        cols = self._table_columns(inner)
        ncols = len(cols)
        widths = [w for _, w in cols]
        sep_w = 3 * (ncols - 1)
        if sum(widths) + sep_w > inner:
            while sum(widths) + sep_w > inner and max(widths) > 4:
                i = widths.index(max(widths))
                widths[i] -= 1
        sep = self._c("muted", " │ ")

        def fmt(cells, style):
            cells = list(cells)[:ncols]
            cells += [""] * (ncols - len(cells))
            body = sep.join(ui_mod.pad(str(cells[i]), widths[i]) for i in range(ncols))
            return self._c(style, body)

        def cells_for(n):
            sec = self._security_label(n.get("security", "?"))
            sig = f"{n.get('signal', 0)} dBm"
            if ncols == 6:
                return [n.get("ssid", "?"), n.get("bssid", "?"),
                        str(n.get("channel", 0)), sig, sec, n.get("strength", "?")]
            if ncols == 5:
                return [n.get("ssid", "?"), n.get("bssid", "?"),
                        str(n.get("channel", 0)), sig, sec]
            if ncols == 4:
                return [n.get("ssid", "?"), str(n.get("channel", 0)), sig, sec]
            return [n.get("ssid", "?"), sig]

        header = fmt([h for h, _ in cols], "accent")
        sep_line = self._c("muted", "─" * inner)
        rows = [header, sep_line]
        for idx, n in enumerate(nets[:max(0, budget)]):
            rows.append(fmt(cells_for(n), "primary" if idx == 0 else "secondary"))
        return rows

    @staticmethod
    def _human_size(n):
        try:
            n = float(n)
        except (TypeError, ValueError):
            return "?"
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024 or unit == "GB":
                return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
            n /= 1024
        return f"{n:.1f}GB"

    @staticmethod
    def _age(path):
        try:
            secs = max(0, time.time() - os.path.getmtime(path))
        except OSError:
            return ""
        if secs < 60:
            return f"{int(secs)}s lalu"
        if secs < 3600:
            return f"{int(secs // 60)}m lalu"
        if secs < 86400:
            return f"{int(secs // 3600)}j lalu"
        return f"{int(secs // 86400)}h lalu"

    def _content_rows(self, W, body_h):
        inner = max(8, W - 4)
        with self._lock:
            nets = list(self.state.networks)
            caps = list(self._fs["captures"])
            reps = list(self._fs["reports"])
            wls = list(self._fs["wordlists"])
            events = list(self._events)[-40:]
            scanning = self._scanning

        open_n = sum(1 for n in nets
                     if self._security_label(n.get("security", "")) == "TERBUKA")
        locked_n = max(0, len(nets) - open_n)
        summary = (f"📡 {len(nets)} jaringan · 🔓 {open_n} terbuka · 🔐 {locked_n} terkunci"
                   f" · 🗂 {len(caps)} capture · 📄 {len(reps)} laporan"
                   f" · 📝 {len(wls)} wordlist")
        if ui_mod.visible_width(summary) > inner:
            summary = (f"📡 {len(nets)} jaringan · 🔓 {open_n} terbuka"
                       f" · 🗂 {len(caps)} capture · 📄 {len(reps)} laporan")
        if ui_mod.visible_width(summary) > inner:
            summary = f"📡 {len(nets)} jaringan · 🗂 {len(caps)} capture"
        rows = [self._row(self._c("primary", summary), W)]

        # Terminal sangat pendek: tampilkan versi ringkas tanpa tabel.
        if body_h < 8:
            for n in nets[:max(0, body_h - 1)]:
                line = (f"  {n.get('ssid', '?')} · {n.get('signal', 0)} dBm"
                        f" · {self._security_label(n.get('security', '?'))}")
                rows.append(self._row(self._c("secondary", line), W))
            return rows[:body_h]

        section = f"📡 Jaringan Terdeteksi ({len(nets)})"
        if scanning:
            section += f"  · memindai {self._SPIN[self._frame % len(self._SPIN)]}"
        rows.append(self._row(self._c("accent", section), W))
        rows.append(self._row(self._c("muted", ANSI_RH * inner), W))

        # Sisakan ruang untuk feed aktivitas di bawah tabel jaringan.
        reserve = min(5, max(3, body_h // 5)) if body_h >= 10 else 0
        net_budget = max(0, body_h - len(rows) - 2 - reserve)

        if nets and net_budget >= 1:
            table = self._network_rows(nets, net_budget, inner)
            rows.extend(self._row(line, W) for line in table)
            if len(nets) > net_budget and net_budget >= 2:
                more = f"… +{len(nets) - (net_budget - 1)} jaringan lain"
                rows[-1] = self._row(self._c("muted", more), W)
        elif nets:
            rows.append(self._row(self._c("muted", "  (perbesar terminal untuk tabel)"), W))
        else:
            msg = ("  memindai jaringan..." if scanning
                   else "  belum ada jaringan · tekan r untuk pindai ulang")
            rows.append(self._row(self._c("muted", msg), W))

        def add_section(title, entries, empty_text, max_entries=99):
            """Tambahkan satu panel kecil; otomatis berhenti kalau layar penuh."""
            room = body_h - len(rows)
            if room < 3:
                return
            rows.append(self._row(self._c("muted", ANSI_RH * inner), W))
            rows.append(self._row(self._c("accent", title), W))
            room -= 2
            shown = entries[:max(0, min(max_entries, room))]
            if shown:
                for text, style in shown:
                    rows.append(self._row(self._c(style, text), W))
            elif room >= 1:
                rows.append(self._row(self._c("muted", empty_text), W))

        # 1) Aktivitas terbaru
        ev_entries = []
        for ts, level, tag, text in reversed(events):
            marker, style = self._MARKERS.get(level, ("[?]", "muted"))
            line = f"  {ts} {marker}"
            if tag:
                line += f" {tag}"
            line += f" {text}"
            ev_entries.append((line, style))
        add_section("▸ Aktivitas Terakhir", ev_entries,
                    "  belum ada aktivitas", max_entries=reserve or 3)

        # 2) File capture terbaru
        cap_entries = []
        for path in caps[:6]:
            try:
                size = self._human_size(os.path.getsize(path))
            except OSError:
                size = "?"
            cap_entries.append((f"  • {os.path.basename(path)}  · {size}"
                                f"  · {self._age(path)}", "secondary"))
        add_section("🗂 File Capture Terbaru", cap_entries,
                    "  belum ada file capture", max_entries=5)

        # 3) Laporan terbaru
        rep_entries = []
        for path in reps[:4]:
            rep_entries.append((f"  • {os.path.basename(path)}  · {self._age(path)}",
                                "secondary"))
        add_section("📄 Laporan Terbaru", rep_entries,
                    "  belum ada laporan", max_entries=4)

        # 4) Wordlist terbaru
        wl_entries = []
        for path in wls[:4]:
            try:
                size = self._human_size(os.path.getsize(path))
            except OSError:
                size = "?"
            wl_entries.append((f"  • {os.path.basename(path)}  · {size}",
                               "secondary"))
        add_section("📝 Wordlist Tersedia", wl_entries,
                    "  belum ada wordlist", max_entries=4)

        return rows[:body_h]

    def _build_screen(self, W, rows, hints=True):
        ui = self.ui
        t = ui.theme
        inner = max(8, W - 4)
        out = []
        if rows >= 18 and W >= 62:
            out += ui.header_lines(compact=True)
        out.append(ui._top("📊 Dashboard Live", W))
        subtitle = (f"{self.state.interface} · tema {ui.theme_name}"
                    f" · {datetime.now().strftime('%H:%M:%S')}")
        out.append(self._row(self._c("secondary", subtitle), W))
        out.append(self._row(self._c("muted", ANSI_RH * inner), W))

        fixed = len(out) + 3  # separator + status + bottom border
        body_h = max(1, rows - 1 - fixed)
        content = self._content_rows(W, body_h)[:body_h]
        while len(content) < body_h:
            content.append(self._row("", W))
        out += content

        out.append(self._row(self._c("muted", ANSI_RH * inner), W))
        status = self._status_text()
        spin = (self._SPIN[self._frame % len(self._SPIN)] + " "
                if self._scanning else "● ")
        status_line = spin + status
        hint = "r pindai ulang · q/Esc keluar"
        if (hints and ui_mod.visible_width(status_line)
                + ui_mod.visible_width(hint) + 5 <= inner):
            line = (self._c("accent" if self._scanning else "primary", status_line)
                    + self._c("muted", "  ·  " + hint))
        else:
            line = self._c("accent" if self._scanning else "primary", status_line)
        out.append(self._row(line, W))
        out.append(ui._bottom(W))
        return out

    def _draw(self):
        term_w, rows = ui_mod._term_size()
        W = self.ui.width if self.ui.fixed_width else max(36, term_w - 2)
        self.ui.width = W
        self.ui.height = rows
        margin_x = max(0, (term_w - W) // 2)
        out = self._build_screen(W, rows)
        max_lines = max(1, rows - 1)
        if len(out) > max_lines:
            out = out[:max_lines]
        prefix = " " * margin_x
        if margin_x:
            out = [prefix + ln if ln else ln for ln in out]
        body = ANSI_HOME_CLEAR + "\n".join(out)
        try:
            sys.stdout.write(body)
            sys.stdout.flush()
        except Exception:
            pass

    def render_once(self):
        """Render satu frame (untuk snapshot / non-interaktif)."""
        self._refresh_fs(force=True)
        term_w, rows = ui_mod._term_size()
        W = self.ui.width if self.ui.fixed_width else max(36, term_w - 2)
        self.ui.width = W
        self.ui.height = rows
        out = self._build_screen(W, rows, hints=False)
        try:
            sys.stdout.write("\n".join(out) + "\n")
            sys.stdout.flush()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Run loop
    # ------------------------------------------------------------------
    def run(self, duration: float = 0, interactive: bool = True):
        """
        Jalankan dashboard live (blocking).

        Args:
            duration: berjalan N detik (0 = sampai q/Esc/Ctrl+C)
            interactive: False = hanya menjaga state, tanpa menggambar layar
        """
        main_thread = threading.current_thread() is threading.main_thread()
        full = bool(interactive and main_thread and sys.stdin.isatty()
                    and sys.stdout.isatty())
        self._running = True
        self._active = True
        self.set_status("monitoring")
        start = time.time()
        raw_entered = False
        sink_set = False

        try:
            if full:
                prev_sink = utils.set_log_sink(self._on_log)
                sink_set = True
                self.ui._raw.__enter__()
                raw_entered = True
                sys.stdout.write(ui_mod.ANSI.HIDE_CURSOR)
                sys.stdout.flush()
                self._refresh_fs(force=True)
                self._start_scan("otomatis")

            while self._running:
                if duration > 0 and time.time() - start >= duration:
                    break
                if full:
                    self._refresh_fs()
                    self._frame += 1
                    try:
                        self._draw()
                    except Exception:
                        pass
                    key = self.ui._raw.read_key(timeout=0.12)
                    if key is not None:
                        if key in ("QUIT", "BACK", "q", "Q"):
                            break
                        if key in ("r", "R"):
                            self._start_scan("manual")
                    if (not self._scanning and self._last_scan_done
                            and time.time() - self._last_scan_done >= self.auto_rescan):
                        self._start_scan("otomatis")
                else:
                    time.sleep(max(0.05, min(0.5, self.refresh_rate)))
        except KeyboardInterrupt:
            pass
        finally:
            self._running = False
            self._active = False
            self.set_status("stopped")
            if raw_entered:
                try:
                    self.ui._raw.__exit__(None, None, None)
                except Exception:
                    pass
            if sink_set:
                try:
                    utils.set_log_sink(prev_sink)
                except Exception:
                    utils.set_log_sink(None)
            if full:
                try:
                    sys.stdout.write(ui_mod.ANSI.SHOW_CURSOR)
                    sys.stdout.flush()
                except Exception:
                    pass


# Escape codes used by the live dashboard (HOME + clear, no scroll)
ANSI_HOME_CLEAR = ui_mod.ANSI.HOME + ui_mod.ANSI.CLEAR_SCREEN
ANSI_RH = ui_mod.ANSI.RH


# ---------------------------------------------------------------------------
# Convenience: run dashboard in a background thread while attacks run
# ---------------------------------------------------------------------------
def run_dashboard_threaded(interface: str = "wlan0", duration: float = 0):
    """
    Start the dashboard in a daemon thread (non-blocking).
    Returns the dashboard instance for state updates.
    """
    dash = HackWiFiDashboard(interface=interface)
    t = threading.Thread(target=dash.run, kwargs={"duration": duration,
                                                   "interactive": False},
                         daemon=True)
    t.start()
    return dash
