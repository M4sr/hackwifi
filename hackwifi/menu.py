"""
menu.py - Interactive menu-driven interface for HackWiFi.

Super-simple TUI: pick a number, press Enter. Minimal typing.
Beautiful rich rendering with fallback to plain ANSI colors.

Entry point:
    from hackwifi.menu import run
    run()
"""

import glob
import json
import os
from dataclasses import dataclass, asdict, fields

from . import utils, scanner, attacks, handshake, cracker, wps, report, portal, dashboard, wordgen, ui

# Optional: readline for arrow-key history in input()
try:
    import readline  # noqa: F401
except ImportError:
    pass

# Rich (pretty rendering) with plain fallback
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich import box
    RICH = True
except ImportError:
    RICH = False

CONFIG_FILE = "hackwifi_config.json"


# ---------------------------------------------------------------------------
# Config / settings persistence
# ---------------------------------------------------------------------------
@dataclass
class Config:
    """User-configurable defaults, persisted to hackwifi_config.json."""
    interface: str = "wlan0"
    scan_duration: int = 10
    deauth_duration: int = 30
    capture_duration: int = 60
    wordlist_path: str = "wordlists/sample.txt"
    crack_backend: str = "auto"
    portal_theme: str = "cafe"
    portal_port: int = 80
    output_dir: str = "captures"
    report_dir: str = "reports"
    theme: str = "matrix"  # hacker UI theme (matrix/cyberpunk/ghost/blood/terminal)

    @classmethod
    def load(cls) -> "Config":
        cfg = cls()
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE) as f:
                    data = json.load(f)
                valid = {fl.name for fl in fields(cls)}
                cfg = cls(**{k: v for k, v in data.items() if k in valid})
            except Exception:
                pass
        # If the configured interface no longer exists (e.g. first run with a
        # USB dongle named wlx...), pick the real wireless adapter.
        resolved = scanner.resolve_interface(cfg.interface)
        if resolved != cfg.interface:
            cfg.interface = resolved
            try:
                cfg.save()
            except Exception:
                pass
        return cfg

    def save(self):
        with open(CONFIG_FILE, "w") as f:
            json.dump(asdict(self), f, indent=2)


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------
def _console():
    return Console() if RICH else None


def render_menu(console, title, options, subtitle=""):
    """
    Render a menu panel.

    options: list of (key, emoji, label, description)
    """
    if RICH:
        lines = []
        for key, emoji, label, desc in options:
            lines.append(
                f"[bold cyan][{key}][/bold cyan] {emoji}  [bold white]{label}[/bold white]"
                f"  [dim]— {desc}[/dim]" if desc else
                f"[bold cyan][{key}][/bold cyan] {emoji}  [bold white]{label}[/bold white]"
            )
        content = "\n".join(lines)
        panel = Panel(
            content,
            title=f"[bold magenta]{title}[/bold magenta]",
            subtitle=f"[dim]{subtitle}[/dim]" if subtitle else "",
            border_style="cyan", box=box.ROUNDED, padding=(1, 2),
        )
        console.print(panel)
    else:
        print(f"\n  ╭─ {title} " + "─" * 30)
        if subtitle:
            print(f"  │  {subtitle}")
        for key, emoji, label, desc in options:
            d = f" — {desc}" if desc else ""
            print(f"  │  [{key}] {emoji} {label}{d}")
        print("  ╰" + "─" * 45 + "\n")


def get_choice(console, prompt="❯ ", valid=None):
    """Get a menu choice (string). Re-prompts on invalid input."""
    while True:
        try:
            if _current_ui:
                raw = input(_current_ui._c(_current_ui.theme["accent"], prompt))
            else:
                raw = input(utils.color(prompt, utils.C.BCYAN, utils.C.BOLD))
            choice = raw.strip()
            if not choice:
                continue
            if valid and choice not in valid:
                msg = f"Pilihan tidak valid: {choice}. Pilihan valid: {', '.join(sorted(valid))}"
                if _current_ui:
                    _current_ui.warn(msg)
                elif console:
                    console.print(f"[yellow]{msg}[/yellow]")
                else:
                    print(f"  {msg}")
                continue
            return choice
        except (EOFError, KeyboardInterrupt):
            return "0"


def pause(console):
    """Wait for Enter before returning to menu."""
    if _current_ui:
        _current_ui.pause("tekan Enter untuk lanjut")
        return
    try:
        input(utils.color("\n  ⏎ Tekan Enter untuk kembali ke menu... ", utils.C.DIM))
    except (EOFError, KeyboardInterrupt):
        pass


RESULT_LABELS = {
    "tool": "alat", "frames_sent": "frame_terkirim", "target": "target",
    "error": "kesalahan", "output": "output", "ssid": "ssid", "bssid": "bssid",
    "password": "kata_sandi", "attempts": "percobaan", "speed": "kecepatan",
    "backend": "backend", "found": "ditemukan", "method": "metode",
    "pixie_dust": "pixie_dust", "pin": "pin", "word_count": "jumlah_kata",
    "sample": "contoh", "handshake_captured": "handshake_didapat",
    "capture_file": "file_capture", "channel": "kanal", "deauth_used": "pakai_deauth",
    "hop_channels": "hopping_kanal", "ap_beacons_seen": "beacon_ap",
    "passive_beacons_seen": "beacon_fase_pasif",
    "eapol_messages": "pesan_eapol", "log": "log", "aps": "access_point",
    "duration": "durasi", "config": "konfigurasi", "elapsed": "waktu",
    "total_captured": "total_didapat", "json_file": "file_json",
    "csv_file": "file_csv", "words": "jumlah_kata",
    "aps_sent": "ap_terkirim", "networks": "jaringan",
}


def _show_result(console, name, result):
    """Pretty-print an action result (✓ sukses / ✗ gagal)."""
    ok = True
    if isinstance(result, dict):
        if result.get("error"):
            ok = False
        if result.get("handshake_captured") is False:
            ok = False
        if "found" in result and result.get("found") is False:
            ok = False
    icon = "✓" if ok else "✗"
    if RICH:
        if isinstance(result, dict):
            table = Table(title=f"{icon} {name}", box=box.SIMPLE_HEAVY, show_header=True)
            for k, v in result.items():
                label = RESULT_LABELS.get(k, k).replace("_", " ").title()
                table.add_row(label, str(v)[:80])
            console.print(table)
        else:
            style = "green" if ok else "red"
            console.print(f"[{style}]{icon} {name}:[/{style}] {result}")
    else:
        print(f"\n  {icon} {name}:")
        if isinstance(result, dict):
            for k, v in result.items():
                label = RESULT_LABELS.get(k, k)
                print(f"    {label}: {str(v)[:80]}")
        else:
            print(f"    {result}")


def _screen_result(scr, title, data):
    """Tampilkan hasil operasi di dalam ProcessScreen lalu pause."""
    ok = True
    if isinstance(data, dict):
        if data.get("error"):
            ok = False
        if data.get("handshake_captured") is False:
            ok = False
        if "found" in data and data.get("found") is False:
            ok = False
    rows = []
    if isinstance(data, dict):
        for k, v in data.items():
            label = RESULT_LABELS.get(k, k).replace("_", " ").title()
            rows.append((label, str(v)))
    else:
        rows.append(("Hasil", str(data)))
    scr.show_result(title, rows, ok=ok)
    scr.pause()


def _do_process(console, title, subtitle, fn, result_title=None, result_map=None):
    """Jalankan operasi di layar proses dalam box UI; fallback ke console biasa."""
    result_title = result_title or title
    if _current_ui:
        with _current_ui.process(title, subtitle) as scr:
            try:
                r = fn()
            except KeyboardInterrupt:
                scr.show_result(result_title, [("Status", "dibatalkan pengguna")], ok=False)
                scr.pause()
                return None
            except Exception as e:
                scr.show_result(result_title, [("Kesalahan", str(e))], ok=False)
                scr.pause()
                return None
            data = result_map(r) if result_map else r
            _screen_result(scr, result_title, data)
            return r
    r = fn()
    data = result_map(r) if result_map else r
    if isinstance(data, dict):
        _show_result(console, result_title, data)
    else:
        if console:
            console.print(f"[green]✓ {result_title}:[/green] {data}")
        else:
            print(f"✓ {result_title}: {data}")
    pause(console)
    return r


def _discover_captures(cfg):
    """Cari file capture di folder output, terbaru di urutan pertama."""
    d = getattr(cfg, "output_dir", "captures")
    files = []
    if d and os.path.isdir(d):
        for pat in ("*.cap", "*.pcap", "*.pcapng", "*.hcxtrace"):
            files += glob.glob(os.path.join(d, pat))
    files = [f for f in files if os.path.isfile(f)]
    files.sort(key=lambda f: os.path.getmtime(f), reverse=True)
    return files


CAPTURE_FILE_EXTS = (".cap", ".pcap", ".pcapng", ".hcxtrace")


def _cleanup_files(cfg, kind="all"):
    """Daftar file yang akan dihapus untuk kind: 'captures', 'reports', 'all'.

    - captures: file capture (hs_* dan ekstensi capture) + sidecar airodump
      (.csv/.kismet.*/.log.csv) di output_dir. Wordlist tidak disentuh.
    - reports: semua file laporan di report_dir (json/html/txt).
    """
    out_dir = getattr(cfg, "output_dir", "captures")
    rep_dir = getattr(cfg, "report_dir", "reports")
    files = []
    if kind in ("captures", "all") and out_dir and os.path.isdir(out_dir):
        try:
            names = os.listdir(out_dir)
        except OSError:
            names = []
        for name in names:
            full = os.path.join(out_dir, name)
            if name.startswith(".") or not os.path.isfile(full):
                continue
            low = name.lower()
            if name.startswith("hs_") or low.endswith(CAPTURE_FILE_EXTS):
                files.append(full)
    if kind in ("reports", "all") and rep_dir and os.path.isdir(rep_dir):
        try:
            names = os.listdir(rep_dir)
        except OSError:
            names = []
        for name in names:
            full = os.path.join(rep_dir, name)
            if name.startswith(".") or not os.path.isfile(full):
                continue
            files.append(full)
    return sorted(set(files))


def _files_total_size(files):
    total = 0
    for f in files:
        try:
            total += os.path.getsize(f)
        except OSError:
            pass
    return total


def _delete_files(files):
    """Hapus file; return (jumlah_terhapus, byte_dibebaskan, daftar_error)."""
    removed, freed, errors = 0, 0, []
    for f in files:
        try:
            size = os.path.getsize(f)
            os.remove(f)
            removed += 1
            freed += size
        except OSError as exc:
            errors.append(f"{os.path.basename(f)}: {exc}")
    return removed, freed, errors


def _select_capture(cfg, console):
    """Pilih file capture dari daftar (UI) atau ketik path manual."""
    files = _discover_captures(cfg)
    default = files[0] if files else None
    if _current_ui:
        items = [(os.path.basename(p), f"{p} · {_human_size(os.path.getsize(p))}")
                 for p in files]
        manual_idx = len(items)
        items.append(("✍ Ketik path manual", "masukkan lokasi file capture sendiri"))
        items.append(("↩ Kembali", "batal pilih capture"))
        subtitle = (f"{len(files)} file capture · terbaru di atas · ↑↓ pilih · Enter pilih · Esc batal"
                    if files else "Belum ada file capture · pilih ketik manual atau Esc batal")
        sel = _current_ui.menu("📁 Pilih File Capture", items, subtitle=subtitle)
        if sel < 0 or sel >= len(items) - 1:
            return None
        if sel == manual_idx:
            raw = _current_ui.prompt_box("Path File Capture", "",
                                         "contoh: captures/hs_xxx-01.cap")
            if not raw:
                return None
            if not os.path.isfile(raw):
                return None
            return raw
        return files[sel]
    hint = default or "(belum ada capture)"
    try:
        f = input(utils.color(f"  📁 File capture [{hint}]: ", utils.C.BCYAN)).strip() or default
    except (EOFError, KeyboardInterrupt):
        f = default
    return f


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------
def _select_target(cfg, console, nets_out=None):
    """Scan lalu biarkan pengguna memilih target (default: sinyal terkuat).

    Jika ``nets_out`` (list) diberikan, hasil scan terurut diisi ke sana.
    """
    if _current_ui:
        with _current_ui.process("📡 Memindai Jaringan",
                                 f"interface {cfg.interface} · durasi {cfg.scan_duration}s") as scr:
            try:
                nets = scanner.scan(cfg.interface, cfg.scan_duration)
            except KeyboardInterrupt:
                scr.show_result("Memindai Jaringan", [("Status", "dibatalkan pengguna")], ok=False)
                scr.pause()
                return None
            except Exception as exc:
                scr.show_result("Memindai Jaringan", [("Kesalahan", str(exc))], ok=False)
                scr.pause()
                return None
            if not nets:
                scr.show_result("Memindai Jaringan",
                                [("Status", "Tidak ada jaringan ditemukan. "
                                            "Coba scan lebih lama atau cek interface.")], ok=False)
                scr.pause()
                return None
    else:
        if console:
            console.print(f"[cyan]📡 Memindai di {cfg.interface}...[/cyan]")
        else:
            print(f"Memindai di {cfg.interface}...")
        nets = scanner.scan(cfg.interface, cfg.scan_duration)
        if not nets:
            if console:
                console.print("[red]✗ Tidak ada jaringan ditemukan.[/red]")
            else:
                print("Tidak ada jaringan ditemukan.")
            return None

    nets = scanner.sort_networks(nets, "signal")
    if nets_out is not None:
        nets_out.extend(nets)
    target = None

    # Menu panah (UI hacker) — Enter langsung memilih target teratas.
    if _current_ui:
        items = [
            (f"{n.ssid}  ({n.bssid})",
             f"kanal {n.channel} · {n.signal} dBm · {n.strength_label} · {n.security_label}")
            for n in nets
        ]
        items.append(("↩ Kembali", "batal memilih target"))
        sel = _current_ui.menu(
            " Pilih Target ",
            items,
            subtitle=(f"{cfg.interface} · {len(nets)} jaringan · "
                      "↑↓ pilih · Enter pilih · Esc batal · default terkuat"),
        )
        if sel < 0 or sel >= len(nets):
            return None
        target = nets[sel]
    else:
        # Fallback non-UI: daftar bernomor.
        opts = [(str(i + 1), "📶", n.ssid,
                 f"{n.bssid} · kanal {n.channel} · {n.signal} dBm · {n.security_label}")
                for i, n in enumerate(nets)]
        opts.append(("0", "↩️", "Kembali", ""))
        render_menu(console, "🎯 Pilih Target", opts,
                    f"{len(nets)} jaringan · pilih angka (default terkuat: {nets[0].ssid})")
        c = get_choice(console, "  Target ❯ ",
                       {str(i) for i in range(1, len(nets) + 1)} | {"0"})
        if c == "0":
            return None
        target = nets[int(c) - 1]

    if not _current_ui:
        if console:
            console.print(f"[green]✓ Target: {target.ssid} ({target.bssid}) "
                          f"kanal {target.channel} {target.signal}dBm[/green]")
        else:
            print(f"Target: {target.ssid} ({target.bssid})")
    return target


def _latest_capture(directory):
    """Find the most recent capture file in a directory."""
    if not os.path.isdir(directory):
        return None
    pats = ["*.cap", "*.pcap", "*.pcapng", "*.hcxtrace"]
    caps = []
    for p in pats:
        caps += glob.glob(os.path.join(directory, p))
    if not caps:
        return None
    return max(caps, key=os.path.getmtime)


# ---------------------------------------------------------------------------
# Menu handlers (one per main-menu option)
# ---------------------------------------------------------------------------
def handler_scan(cfg):
    console = _console()
    if _current_ui:
        with _current_ui.process("📡 Scan Jaringan",
                                 f"interface {cfg.interface} · durasi {cfg.scan_duration}s") as scr:
            try:
                nets = scanner.scan(cfg.interface, cfg.scan_duration)
            except KeyboardInterrupt:
                scr.show_result("Jaringan Ditemukan", [("Status", "dibatalkan pengguna")], ok=False)
                scr.pause()
                return
            except Exception as exc:
                scr.show_result("Jaringan Ditemukan", [("Kesalahan", str(exc))], ok=False)
                scr.pause()
                return
            nets = scanner.sort_networks(nets, "signal")
            rows = [[n.ssid, n.bssid, str(n.channel), f"{n.signal} dBm",
                     n.security_label, n.strength_label] for n in nets]
            note = (f"{len(nets)} jaringan · diurutkan dari sinyal terkuat" if nets
                    else "Tidak ada jaringan. Coba scan lebih lama atau cek interface.")
            scr.show_table("Jaringan Ditemukan",
                           ["SSID", "BSSID", "Kanal", "Sinyal", "Keamanan", "Kekuatan"],
                           rows, ok=bool(nets), note=note)
            scr.pause()
        return

    # Fallback non-UI
    nets = scanner.scan(cfg.interface, cfg.scan_duration)
    nets = scanner.sort_networks(nets, "signal")
    if RICH and nets:
        t = Table(title=f"📡 Jaringan Ditemukan ({len(nets)})", box=box.ROUNDED,
                  header_style="bold magenta")
        t.add_column("SSID", style="cyan", no_wrap=True)
        t.add_column("BSSID")
        t.add_column("Kanal", justify="center")
        t.add_column("Sinyal", justify="right")
        t.add_column("Keamanan")
        t.add_column("Kekuatan")
        for n in nets[:25]:
            sig = n.signal
            sc = "green" if sig >= -50 else "yellow" if sig >= -60 else "red"
            t.add_row(n.ssid, n.bssid, str(n.channel),
                      f"[{sc}]{sig} dBm[/]", n.security_label, n.strength_label)
        console.print(t)
    else:
        for n in nets:
            print(f"  {n.summary_line()}")
    if not nets:
        if console:
            console.print("[yellow]Tidak ada jaringan. Coba scan lebih lama atau cek interface.[/yellow]")
        else:
            print("Tidak ada jaringan ditemukan.")
    pause(console)

def handler_attacks(cfg):
    console = _console()
    options = [
        ("💨 Serangan Deauth", "Putuskan koneksi klien (paksa reconnect)"),
        ("📡 Banjir Beacon", "Spam BSSID palsu"),
        ("👯 Evil Twin", "Access point palsu"),
        ("🔑 Serangan PMKID", "Tangkap PMKID (tanpa klien)"),
        ("🚫 Auth DoS", "Banjiri permintaan autentikasi"),
        ("↩ Kembali", ""),
    ]
    legacy_opts = [
        ("1", "💨", "Serangan Deauth", "Putuskan koneksi klien (paksa reconnect)"),
        ("2", "📡", "Banjir Beacon", "Spam BSSID palsu"),
        ("3", "👯", "Evil Twin", "Access point palsu"),
        ("4", "🔑", "Serangan PMKID", "Tangkap PMKID (tanpa klien)"),
        ("5", "🚫", "Auth DoS", "Banjiri permintaan autentikasi"),
        ("0", "↩️", "Kembali", ""),
    ]
    while True:
        if _current_ui:
            sel = _current_ui.menu("⚔️  Serangan", options,
                                   subtitle="dev by M4sr · ↑↓ pilih · Enter pilih · Esc kembali")
            if sel < 0 or sel >= len(options) - 1:
                break
            c = str(sel + 1)
        else:
            render_menu(console, "⚔️  Serangan", legacy_opts, "dev by M4sr  ·  pilih angka")
            c = get_choice(console, "  Serangan ❯ ", {"1", "2", "3", "4", "5", "0"})
            if c == "0":
                break

        # Beacon flood tidak butuh target; serangan lain minta pilih target dulu.
        if c == "2":
            _do_process(console, "📡 Banjir Beacon", f"interface {cfg.interface}",
                        lambda: attacks.beacon_flood(cfg.interface), "Banjir Beacon")
            continue

        target = _select_target(cfg, console)
        if not target:
            continue
        sub = f"{target.ssid} ({target.bssid})"
        if c == "1":
            _do_process(console, "💨 Serangan Deauth", f"{sub} · durasi {cfg.deauth_duration}s",
                        lambda: attacks.deauth_attack(target, cfg.deauth_duration, cfg.interface),
                        "Serangan Deauth")
        elif c == "3":
            _do_process(console, "👯 Evil Twin",
                        f"{target.ssid} · kanal {target.channel or 6} · {cfg.capture_duration}s",
                        lambda: attacks.evil_twin(cfg.interface, ssid=target.ssid,
                                                  channel=target.channel or 6,
                                                  duration=cfg.capture_duration),
                        "Evil Twin")
        elif c == "4":
            _do_process(console, "🔑 Serangan PMKID", sub,
                        lambda: attacks.pmkid_attack(target, cfg.interface, cfg.capture_duration),
                        "Serangan PMKID")
        elif c == "5":
            _do_process(console, "🚫 Auth DoS", f"{sub} · durasi {cfg.deauth_duration}s",
                        lambda: attacks.auth_dos(target, cfg.interface, cfg.deauth_duration),
                        "Auth DoS")


def handler_handshake(cfg):
    console = _console()
    target = _select_target(cfg, console)
    if not target:
        return
    utils.ensure_dir(cfg.output_dir)
    _do_process(console, "🤝 Tangkap Handshake",
                f"{target.ssid} ({target.bssid}) · kanal {target.channel} · {cfg.capture_duration}s · brutal s/d 3 ronde",
                lambda: handshake.capture_handshake(target, cfg.interface,
                                                    cfg.capture_duration, cfg.output_dir),
                "Tangkapan Handshake")


def _human_size(n: int) -> str:
    """Format ukuran file agar mudah dibaca."""
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def _discover_wordlists(cfg):
    """Cari semua file wordlist yang tersedia di folder umum."""
    exts = (".txt", ".lst", ".dic", ".dict", ".words")
    dirs = []
    for d in ("wordlists", getattr(cfg, "output_dir", "captures"), "."):
        if d and os.path.isdir(d) and d not in dirs:
            dirs.append(d)

    found = []
    for d in dirs:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names:
            if name.startswith("."):
                continue
            low = name.lower()
            if not low.endswith(exts):
                continue
            full = os.path.join(d, name)
            if not os.path.isfile(full):
                continue
            if d == "wordlists":
                pass  # semua file wordlist di folder ini dianggap kandidat
            elif d == ".":
                # di root proyek hanya ambil nama yang mirip wordlist
                if not any(k in low for k in ("word", "pass", "rockyou")):
                    continue
            else:
                # di folder output hanya ambil hasil generator (wordlist_*.txt)
                if not low.startswith("wordlist"):
                    continue
            found.append(full)

    default = getattr(cfg, "wordlist_path", "")
    if default and os.path.isfile(default):
        norm_default = os.path.normpath(default)
        found = [f for f in found if os.path.normpath(f) != norm_default]
        found.insert(0, default)

    seen, unique = set(), []
    for f in found:
        nf = os.path.normpath(f)
        if nf not in seen:
            seen.add(nf)
            unique.append(nf)
    return unique


def _select_wordlist(cfg, console):
    """Tampilkan daftar wordlist tersedia dan biarkan pengguna memilih."""
    files = _discover_wordlists(cfg)
    default = getattr(cfg, "wordlist_path", "")

    def _desc(p):
        try:
            return f"{p} · {_human_size(os.path.getsize(p))}"
        except OSError:
            return p

    # Jalur UI hacker (panah / angka / Enter)
    if _current_ui:
        items = [(os.path.basename(p), _desc(p)) for p in files]
        manual_idx = len(items)
        items.append(("✍ Ketik path manual", "masukkan lokasi file wordlist sendiri"))
        items.append(("↩ Kembali", "batal pilih wordlist"))
        subtitle = (f"{len(files)} file tersedia · ↑↓ pilih · Enter pilih · Esc batal"
                    if files else "Belum ada file · pilih ketik manual atau Esc batal")
        sel = _current_ui.menu("📄 Pilih Wordlist", items, subtitle=subtitle)
        if sel < 0 or sel >= len(items) - 1:
            return None
        if sel == manual_idx:
            raw = _current_ui.prompt_box("Path File Wordlist", "",
                                         "contoh: wordlists/rockyou.txt")
            if not raw:
                return None
            if not os.path.isfile(raw):
                return None
            return raw
        return files[sel]

    # Fallback non-UI (daftar bernomor)
    if files:
        opts = [(str(i + 1), "📄", os.path.basename(p), _desc(p)) for i, p in enumerate(files)]
        opts.append(("m", "✍️", "Ketik path manual", ""))
        opts.append(("0", "↩️", "Kembali", ""))
        render_menu(console, "📄 Pilih Wordlist", opts,
                    f"{len(files)} file tersedia · pilih angka atau m")
        valid = {str(i + 1) for i in range(len(files))} | {"m", "0"}
        c = get_choice(console, "  Wordlist ❯ ", valid)
        if c == "0":
            return None
        if c != "m":
            return files[int(c) - 1]

    try:
        raw = input(utils.color(f"  📄 Wordlist [{default}]: ", utils.C.BCYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return None
    return raw or (default if os.path.isfile(default) else None)


def handler_crack(cfg):
    console = _console()
    f = _select_capture(cfg, console)
    if not f:
        if _current_ui:
            return
        if console:
            console.print("[red]✗ Tidak ada file capture. Jalankan tangkap handshake dulu.[/red]")
        else:
            print("Tidak ada file capture.")
        pause(console)
        return

    modes = [
        ("dictionary", "📖 Kamus", "Serangan wordlist"),
        ("brute", "🔨 Brute-force", "Semua kombinasi karakter"),
        ("mask", "🎭 Mask", "Berdasarkan pola (?l?d...)"),
        ("rule", "📜 Aturan", "Wordlist + mutasi"),
    ]
    if _current_ui:
        items = [(label, desc) for _, label, desc in modes]
        items.append(("↩ Kembali", "batal crack"))
        sel = _current_ui.menu("🔑 Mode Crack", items,
                               subtitle=f"{os.path.basename(f)} · ↑↓ pilih · Enter pilih · Esc batal")
        if sel < 0 or sel >= len(modes):
            return
        mode = modes[sel][0]
    else:
        render_menu(console, "🔑 Mode Crack",
                    [(str(i + 1), "🔑", label, desc)
                     for i, (_, label, desc) in enumerate(modes)]
                    + [("0", "↩️", "Kembali", "")], "dev by M4sr")
        c = get_choice(console, "  Mode ❯ ", {"1", "2", "3", "4", "0"})
        if c == "0":
            return
        mode = modes[int(c) - 1][0]

    # Wordlist (untuk mode kamus/aturan) — pilih dari daftar file tersedia
    wl = None
    if mode in ("dictionary", "rule"):
        wl = _select_wordlist(cfg, console)
        if not wl:
            return
    config = cracker.CrackConfig(mode=mode, wordlist=wl, backend=cfg.crack_backend)
    subtitle = f"{os.path.basename(f)} · mode {mode}"
    if wl:
        subtitle += f" · {os.path.basename(wl)}"
    _do_process(
        console, "🔑 Crack Password", subtitle,
        lambda: cracker.crack(f, "", "", config),
        "Hasil Crack",
        result_map=lambda r: {
            "found": r.found,
            "password": r.password if r.password else "—",
            "attempts": r.attempts,
            "speed": f"{r.speed:,.0f}/s",
            "backend": r.backend,
        },
    )

def handler_wps(cfg):
    console = _console()
    options = [
        ("🔢 Brute-force PIN", "8 digit PIN WPS (filter checksum)"),
        ("✨ Pixie Dust", "Serangan offline RNG lemah"),
        ("↩ Kembali", ""),
    ]
    legacy_options = [
        ("1", "🔢", "Brute-force PIN", "8 digit PIN WPS (filter checksum)"),
        ("2", "✨", "Pixie Dust", "Serangan offline RNG lemah"),
        ("0", "↩️", "Kembali", ""),
    ]
    while True:
        if _current_ui:
            sel = _current_ui.menu("📶  Serangan WPS", options,
                                   subtitle="dev by M4sr · ↑↓ pilih · Enter pilih · Esc kembali")
            if sel < 0 or sel >= len(options) - 1:
                break
            c = str(sel + 1)
        else:
            render_menu(console, "📶  Serangan WPS", legacy_options, "dev by M4sr")
            c = get_choice(console, "  WPS ❯ ", {"1", "2", "0"})
            if c == "0":
                break
        target = _select_target(cfg, console)
        if not target:
            continue
        sub = f"{target.ssid} ({target.bssid})"
        if c == "1":
            title, fn = ("🔢 Brute-force PIN WPS",
                         lambda: wps.wps_pin_bruteforce(target, cfg.interface,
                                                        duration=cfg.capture_duration))
        else:
            title, fn = ("✨ Pixie Dust",
                         lambda: wps.pixie_dust_attack(target, cfg.interface,
                                                       cfg.capture_duration))
        _do_process(console, title, sub, fn, "Hasil Serangan WPS",
                    result_map=lambda r: {
                        "pin": r.pin, "found": r.found, "method": r.method,
                        "attempts": r.attempts, "pixie_dust": r.pixie_dust,
                    })


def handler_portal(cfg):
    console = _console()
    themes = portal.list_themes()
    if _current_ui:
        items = [(t["name"], f"kolom: {', '.join(t['fields'])}") for t in themes]
        items.append(("↩ Kembali", "batal portal"))
        sel = _current_ui.menu("🎣  Portal Captive (Phishing)", items,
                               subtitle=f"port {cfg.portal_port} · ↑↓ pilih · Enter pilih · Esc kembali")
        if sel < 0 or sel >= len(themes):
            return
        theme = themes[sel]["key"]
        with _current_ui.process("🎣 Portal Captive",
                                 f"tema {theme} · port {cfg.portal_port} · Ctrl+C untuk berhenti") as scr:
            try:
                res = portal.run_portal(ssid=f"HackWiFi_{theme}", theme=theme,
                                        port=cfg.portal_port,
                                        output_dir=f"{cfg.output_dir}/portal",
                                        block_duration=0)
                if isinstance(res, dict) and res.get("error"):
                    scr.show_result("Portal Captive", [
                        ("Status", "gagal dijalankan"),
                        ("Kesalahan", res["error"]),
                    ], ok=False)
                else:
                    total = (res or {}).get("total_captured", 0) if isinstance(res, dict) else 0
                    scr.show_result("Portal Captive", [
                        ("Status", "portal berhenti"),
                        ("Kredensial", total),
                    ], ok=True)
            except KeyboardInterrupt:
                scr.show_result("Portal Captive", [("Status", "dihentikan pengguna")], ok=False)
            except Exception as exc:
                scr.show_result("Portal Captive", [("Kesalahan", str(exc))], ok=False)
            scr.pause()
        return

    # Fallback non-UI
    options = [(str(i + 1), t["name"].split()[0],
                " ".join(t["name"].split()[1:]) or t["name"],
                f"kolom: {', '.join(t['fields'])}") for i, t in enumerate(themes)]
    options.append(("0", "↩️", "Kembali", ""))
    while True:
        render_menu(console, "🎣  Portal Captive (Phishing)", options,
                    "dev by M4sr  ·  pilih tema")
        c = get_choice(console, "  Tema ❯ ", {str(i) for i in range(1, len(themes) + 1)} | {"0"})
        if c == "0":
            break
        theme = themes[int(c) - 1]["key"]
        if console:
            console.print(f"[cyan]🚀 Menjalankan portal (tema={theme}, port={cfg.portal_port}). "
                          f"Ctrl+C untuk berhenti.[/cyan]")
        else:
            print(f"Menjalankan portal (tema={theme}, port={cfg.portal_port}). Ctrl+C untuk berhenti.")
        try:
            portal.run_portal(ssid=f"HackWiFi_{theme}", theme=theme, port=cfg.portal_port,
                              output_dir=f"{cfg.output_dir}/portal", block_duration=0)
        except KeyboardInterrupt:
            if console:
                console.print("[yellow]Portal dihentikan.[/yellow]")
            else:
                print("Portal dihentikan.")
        break


def handler_cleanup(cfg):
    """Bersihkan hasil capture & laporan lama supaya folder tidak menyemak."""
    console = _console()
    choices = [
        ("captures", "🗂 Hapus Semua Capture", "file capture + sidecar airodump"),
        ("reports", "📄 Hapus Semua Laporan", "laporan JSON/HTML/TXT"),
        ("all", "🧹 Bersihkan Semua", "capture + laporan sekaligus"),
    ]

    if not _current_ui:
        # Fallback non-UI (bernomor)
        while True:
            opts = []
            for i, (kind, label, desc) in enumerate(choices, 1):
                files = _cleanup_files(cfg, kind)
                info = (f"{len(files)} file · {_human_size(_files_total_size(files))}"
                        if files else "tidak ada file")
                opts.append((str(i), "🗑️", label.replace("🗂 ", "").replace("📄 ", "")
                             .replace("🧹 ", ""), f"{info} · {desc}"))
            opts.append(("0", "↩️", "Kembali", ""))
            render_menu(console, "🧹  Bersihkan Data", opts,
                        "dev by M4sr  ·  hapus capture / laporan lama")
            c = get_choice(console, "  Pilih ❯ ", {"1", "2", "3", "0"})
            if c == "0":
                return
            kind = choices[int(c) - 1][0]
            files = _cleanup_files(cfg, kind)
            if not files:
                if console:
                    console.print("[yellow]Tidak ada file untuk dihapus.[/yellow]")
                else:
                    print("Tidak ada file untuk dihapus.")
                pause(console)
                continue
            try:
                ans = input(utils.color(
                    f"  Hapus {len(files)} file ({_human_size(_files_total_size(files))}) permanen? [y/t]: ",
                    utils.C.BYELLOW, utils.C.BOLD)).strip().lower()
            except (EOFError, KeyboardInterrupt):
                return
            if not ans.startswith(("y", "t")):
                continue
            removed, freed, errors = _delete_files(files)
            if console:
                console.print(f"[green]✓ Dihapus {removed}/{len(files)} file · "
                              f"{_human_size(freed)} dibebaskan[/green]")
                for err in errors:
                    console.print(f"[red]✗ {err}[/red]")
            else:
                print(f"✓ Dihapus {removed}/{len(files)} file · {_human_size(freed)} dibebaskan")
                for err in errors:
                    print(f"✗ {err}")
            pause(console)

    while True:
        items = []
        for kind, label, desc in choices:
            files = _cleanup_files(cfg, kind)
            if files:
                info = f"{len(files)} file · {_human_size(_files_total_size(files))} · {desc}"
            else:
                info = f"tidak ada file · {desc}"
            items.append((label, info))
        items.append(("↩ Kembali", "kembali ke menu utama"))
        sel = _current_ui.menu(
            "🧹 Bersihkan Data", items,
            subtitle="hapus hasil capture & laporan lama · ↑↓ pilih · Enter pilih · Esc kembali")
        if sel < 0 or sel >= len(choices):
            return
        kind, label, _ = choices[sel]
        files = _cleanup_files(cfg, kind)
        if not files:
            with _current_ui.process("🧹 Bersihkan Data",
                                     f"tidak ada file di {cfg.output_dir if kind != 'reports' else cfg.report_dir}") as scr:
                scr.show_result("Bersihkan Data",
                                [("Status", "Tidak ada file untuk dihapus")], ok=True)
                scr.pause()
            continue

        total = _files_total_size(files)
        folder = (cfg.report_dir if kind == "reports"
                  else cfg.output_dir if kind == "captures"
                  else f"{cfg.output_dir} + {cfg.report_dir}")
        confirm_items = [
            (f"✓ Ya, hapus {len(files)} file", f"{_human_size(total)} · permanen · tidak bisa dikembalikan"),
            ("↩ Batal", "tidak jadi menghapus"),
        ]
        csel = _current_ui.menu(
            "⚠ Konfirmasi Hapus", confirm_items,
            subtitle=f"{folder} · {len(files)} file · {_human_size(total)}")
        if csel != 0:
            continue

        with _current_ui.process("🧹 Menghapus Data",
                                 f"{label} · {len(files)} file · {_human_size(total)}") as scr:
            removed, freed, errors = _delete_files(files)
            for f in files[:60]:
                scr.add_line("ok", f"dihapus: {os.path.basename(f)}")
            if len(files) > 60:
                scr.add_line("info", f"... dan {len(files) - 60} file lain")
            for err in errors:
                scr.add_line("error", err)
            rows = [
                ("Terhapus", f"{removed}/{len(files)} file"),
                ("Ruang dibebaskan", _human_size(freed)),
                ("Lokasi", folder),
            ]
            if errors:
                rows.append(("Gagal", "; ".join(errors)))
            scr.show_result("Bersihkan Data", rows, ok=not errors)
            scr.pause()


def handler_dashboard(cfg):
    """Dashboard live bertema hacker UI (scan otomatis, q/Esc keluar)."""
    theme = _current_ui.theme_name if _current_ui else getattr(cfg, "theme", None)
    try:
        dash = dashboard.HackWiFiDashboard(
            interface=cfg.interface,
            theme=theme,
            scan_duration=cfg.scan_duration,
            output_dir=cfg.output_dir,
            report_dir=cfg.report_dir,
        )
        dash.run(duration=0)
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        if _current_ui:
            _current_ui.error(f"Dashboard gagal dijalankan: {exc}")
            _current_ui.pause("tekan Enter untuk kembali")
        else:
            print(f"Dashboard gagal dijalankan: {exc}")


def handler_wordgen(cfg):
    console = _console()
    target = _select_target(cfg, console)
    default_ssid = target.ssid if target else "JaringanSaya"
    default_safe = utils.safe_filename(default_ssid, 40, "wordlist")
    if _current_ui:
        s = _current_ui.prompt_box("SSID", default_ssid, "Wordlist dibuat dari SSID target")
        if s is None:
            return
        safe_s = utils.safe_filename(s, 40, "wordlist")
        extra_raw = _current_ui.prompt_box("Kata Tambahan", "",
                                           "pisahkan dengan spasi · Enter = kosong")
        if extra_raw is None:
            return
        extra = extra_raw.split()
        out = _current_ui.prompt_box("Output File", f"{cfg.output_dir}/wordlist_{safe_s}.txt",
                                     "lokasi file wordlist yang akan dibuat")
        if out is None:
            return
        if not out:
            out = f"{cfg.output_dir}/wordlist_{safe_s}.txt"
    else:
        try:
            s = input(utils.color(f"  📝 SSID [{default_ssid}]: ", utils.C.BCYAN)).strip() or default_ssid
            safe_s = utils.safe_filename(s, 40, "wordlist")
            extra = input(utils.color("  ➕ Kata tambahan (pisah spasi, Enter=kosong): ", utils.C.BCYAN)).strip().split()
            out = input(utils.color(f"  💾 Output [{cfg.output_dir}/wordlist_{safe_s}.txt]: ", utils.C.BCYAN)).strip()
            if not out:
                out = f"{cfg.output_dir}/wordlist_{safe_s}.txt"
        except (EOFError, KeyboardInterrupt):
            s, extra, out = default_ssid, [], f"{cfg.output_dir}/wordlist_{default_safe}.txt"

    _do_process(
        console, "📝 Generator Wordlist",
        f"SSID {s} · {len(extra)} kata tambahan",
        lambda: wordgen.auto_generate(ssid=s, extra=extra, output=out),
        "Wordlist Dibuat",
        result_map=lambda r: {
            "ssid": r["ssid"], "words": r["word_count"], "output": r["output"],
            "sample": ", ".join(r["sample"][:6]),
        },
    )


def handler_auto(cfg):
    """Alur auto penuh: pilih target dulu, lalu scan → wordlist → deauth → handshake → crack → laporan."""
    console = _console()
    nets = []
    target = _select_target(cfg, console, nets_out=nets)
    if not target:
        return

    if _current_ui:
        with _current_ui.process(
                "🤖 Mode Auto",
                f"target {target.ssid} ({target.bssid}) · "
                "wordlist → deauth → handshake → crack → laporan") as scr:
            try:
                utils.ensure_dir(cfg.output_dir)
                utils.ensure_dir(cfg.report_dir)
                stamp = utils.now_stamp()

                # 1. Target sudah dipilih pengguna
                scr.add_line("ok", f"✓ Target: {target.ssid} ({target.bssid})")

                # 2. Wordgen
                wl_label = (utils.safe_filename(target.ssid, 32)
                            or target.bssid.replace(":", ""))
                wg = wordgen.auto_generate(ssid=target.ssid, bssid=target.bssid,
                                           output=f"{cfg.output_dir}/wordlist_{wl_label}_{stamp}.txt")
                scr.add_line("ok", f"✓ Wordlist: {wg['word_count']:,} kata -> {wg['output']}")

                # 3. Deauth + handshake
                scr.status("deauth + tangkap handshake...")
                attacks.deauth_attack(target, cfg.deauth_duration, cfg.interface)
                hs = handshake.capture_handshake(target, cfg.interface,
                                                 cfg.capture_duration, cfg.output_dir)
                captured = bool(hs.get("handshake_captured"))
                scr.add_line("ok" if captured else "warn",
                             f"✓ Handshake: {'tertangkap' if captured else 'tidak tertangkap'}")

                # 4. Crack
                crack_txt = "tidak dijalankan"
                if captured:
                    scr.status("crack password...")
                    config = cracker.CrackConfig(wordlist=wg["output"], mode="dictionary",
                                                 backend=cfg.crack_backend)
                    r = cracker.crack(hs.get("capture_file", ""), target.ssid,
                                      target.bssid, config)
                    crack_txt = r.password or "tidak ditemukan"
                    scr.add_line("ok" if r.password else "warn", f"✓ Crack: {crack_txt}")

                # 5. Report
                srep = report.SessionReport(ssid=target.ssid, bssid=target.bssid,
                                            interface=cfg.interface)
                for n in nets:
                    srep.add_network(n)
                srep.add_wordgen(wg)
                srep.add_attack("auto", {"tool": "menu", "target": target.ssid})
                srep.add_handshake(hs)
                srep.export_json(f"{cfg.report_dir}/hackwifi_{stamp}.json")
                srep.export_html(f"{cfg.report_dir}/hackwifi_{stamp}.html")
                srep.export_text(f"{cfg.report_dir}/hackwifi_{stamp}.txt")
                scr.show_result("Mode Auto Selesai", [
                    ("Target", f"{target.ssid} ({target.bssid})"),
                    ("Wordlist", f"{wg['output']} ({wg['word_count']:,} kata)"),
                    ("Handshake", "tertangkap" if captured else "tidak tertangkap"),
                    ("Password", crack_txt),
                    ("Laporan", f"{cfg.report_dir}/hackwifi_{stamp}.*"),
                ], ok=captured)
            except KeyboardInterrupt:
                scr.show_result("Mode Auto", [("Status", "dibatalkan pengguna")], ok=False)
            except Exception as exc:
                scr.show_result("Mode Auto", [("Kesalahan", str(exc))], ok=False)
            scr.pause()
        return

    # Fallback non-UI
    if console:
        console.print("[magenta]🤖 MODE AUTO: wordlist → deauth → handshake → crack → laporan[/magenta]")
    else:
        print("MODE AUTO: wordlist → deauth → handshake → crack → laporan")
    utils.ensure_dir(cfg.output_dir)
    utils.ensure_dir(cfg.report_dir)

    # 1. Target sudah dipilih pengguna
    if console:
        console.print(f"[green]✓ Target: {target.ssid}[/green]")

    # 2. Wordgen
    wl_label = (utils.safe_filename(target.ssid, 32)
                or target.bssid.replace(":", ""))
    wg = wordgen.auto_generate(ssid=target.ssid, bssid=target.bssid,
                               output=f"{cfg.output_dir}/wordlist_{wl_label}_auto.txt")
    if console:
        console.print(f"[green]✓ Wordlist: {wg['word_count']:,} kata[/green]")

    # 3. Deauth + handshake
    if console:
        console.print("[magenta]⚔️ Deauth + tangkap handshake...[/magenta]")
    attacks.deauth_attack(target, cfg.deauth_duration, cfg.interface)
    hs = handshake.capture_handshake(target, cfg.interface, cfg.capture_duration, cfg.output_dir)
    if console:
        console.print(f"[green]✓ Handshake: {hs.get('handshake_captured')}[/green]")

    # 4. Crack
    if hs.get("handshake_captured"):
        if console:
            console.print("[yellow]🔑 Melakukan crack...[/yellow]")
        config = cracker.CrackConfig(wordlist=wg["output"], mode="dictionary",
                                     backend=cfg.crack_backend)
        r = cracker.crack(hs.get("capture_file", ""), target.ssid, target.bssid, config)
        if console:
            console.print(f"[green]✓ Crack: {r.password or 'tidak ditemukan'}[/green]")

    # 5. Report
    s = report.SessionReport(ssid=target.ssid, bssid=target.bssid, interface=cfg.interface)
    for n in nets:
        s.add_network(n)
    s.add_wordgen(wg)
    s.add_attack("auto", {"tool": "menu", "target": target.ssid})
    s.add_handshake(hs)
    stamp = utils.now_stamp()
    s.export_json(f"{cfg.report_dir}/hackwifi_{stamp}.json")
    s.export_html(f"{cfg.report_dir}/hackwifi_{stamp}.html")
    s.export_text(f"{cfg.report_dir}/hackwifi_{stamp}.txt")
    if console:
        console.print(f"[green]✓ Laporan: {cfg.report_dir}/hackwifi_{stamp}.*[/green]")
    else:
        print(f"Laporan: {cfg.report_dir}/hackwifi_{stamp}.*")
    pause(console)


def handler_report(cfg):
    console = _console()
    if _current_ui:
        with _current_ui.process("📄 Laporan", f"folder {cfg.report_dir}") as scr:
            try:
                candidates = sorted(glob.glob(f"{cfg.report_dir}/hackwifi_*.json"))
                if not candidates:
                    scr.show_result("Laporan",
                                    [("Status", "Belum ada laporan — jalankan Mode Auto dulu")],
                                    ok=False)
                    scr.pause()
                    return
                latest = candidates[-1]
                scr.add_line("info", f"Memuat: {latest}")
                with open(latest) as f:
                    data = json.load(f)
                sess = report.SessionReport(
                    ssid=data["session"]["ssid"], bssid=data["session"]["bssid"],
                    interface=data["session"]["interface"])
                sess.networks = data.get("networks", [])
                sess.attacks = data.get("attacks", [])
                sess.handshakes = data.get("handshakes", [])
                sess.cracks = data.get("cracks", [])
                sess.wps = data.get("wps", [])
                sess.wordgen = data.get("wordgen", {})
                sess.portal_captures = data.get("portal_captures", [])
                sess.notes = data.get("notes", [])
                base = os.path.splitext(latest)[0]
                sess.export_json(base + ".json")
                sess.export_html(base + ".html")
                sess.export_text(base + ".txt")
                scr.show_result("Laporan Diekspor Ulang", [
                    ("Sumber", latest),
                    ("Output", f"{base}.{{json,html,txt}}"),
                    ("SSID", data["session"]["ssid"]),
                    ("Jaringan", len(sess.networks)),
                ], ok=True)
            except Exception as exc:
                scr.show_result("Laporan", [("Kesalahan", str(exc))], ok=False)
            scr.pause()
        return

    # Fallback non-UI
    candidates = sorted(glob.glob(f"{cfg.report_dir}/hackwifi_*.json"))
    if not candidates:
        if console:
            console.print("[yellow]Tidak ada laporan ditemukan. Jalankan Mode Auto dulu.[/yellow]")
        else:
            print("Tidak ada laporan ditemukan.")
        pause(console)
        return
    latest = candidates[-1]
    if console:
        console.print(f"[cyan]📄 Memuat: {latest}[/cyan]")
    else:
        print(f"Memuat: {latest}")
    with open(latest) as f:
        data = json.load(f)
    sess = report.SessionReport(
        ssid=data["session"]["ssid"], bssid=data["session"]["bssid"],
        interface=data["session"]["interface"])
    sess.networks = data.get("networks", [])
    sess.attacks = data.get("attacks", [])
    sess.handshakes = data.get("handshakes", [])
    sess.cracks = data.get("cracks", [])
    sess.wps = data.get("wps", [])
    sess.wordgen = data.get("wordgen", {})
    sess.portal_captures = data.get("portal_captures", [])
    sess.notes = data.get("notes", [])
    base = os.path.splitext(latest)[0]
    sess.export_json(base + ".json")
    sess.export_html(base + ".html")
    sess.export_text(base + ".txt")
    if console:
        console.print(f"[green]✓ Diekspor ulang: {base}.{{json,html,txt}}[/green]")
    else:
        print(f"Diekspor ulang: {base}.*")
    pause(console)


def handler_settings(cfg):
    console = _console()
    field_list = [
        ("interface", "Interface wireless", cfg.interface),
        ("scan_duration", "Durasi scan (detik)", cfg.scan_duration),
        ("deauth_duration", "Durasi deauth (detik)", cfg.deauth_duration),
        ("capture_duration", "Durasi capture (detik)", cfg.capture_duration),
        ("wordlist_path", "Wordlist default", cfg.wordlist_path),
        ("crack_backend", "Backend crack (auto/hashcat/aircrack/python)", cfg.crack_backend),
        ("portal_theme", "Tema portal", cfg.portal_theme),
        ("portal_port", "Port portal", cfg.portal_port),
        ("output_dir", "Direktori output", cfg.output_dir),
        ("report_dir", "Direktori laporan", cfg.report_dir),
    ]
    if _current_ui:
        warnings = []
        for i, (fname, desc, val) in enumerate(field_list, 1):
            raw = _current_ui.prompt_box(
                desc, str(val),
                f"Pengaturan {i}/{len(field_list)} · Enter = pakai nilai sekarang")
            if raw is None or raw == str(val):
                continue
            try:
                new = type(val)(raw) if not isinstance(val, str) else raw
            except ValueError:
                warnings.append((desc, f"'{raw}' tidak valid, tetap {val}"))
                continue
            setattr(cfg, fname, new)
        with _current_ui.process("⚙️  Pengaturan", "menyimpan konfigurasi") as scr:
            try:
                cfg.save()
            except Exception as exc:
                scr.show_result("Pengaturan", [("Kesalahan", str(exc))], ok=False)
                scr.pause()
                return
            rows = [("File", CONFIG_FILE), ("Status", "disimpan")]
            if warnings:
                rows.append(("Peringatan", "; ".join(f"{d}: {m}" for d, m in warnings)))
            scr.show_result("Pengaturan Disimpan", rows, ok=not warnings)
            scr.pause()
        return

    # Fallback non-UI
    if console:
        console.print("[cyan]⚙️  Pengaturan (Enter untuk pakai nilai sekarang)[/cyan]")
    else:
        print("Pengaturan (Enter untuk pakai nilai sekarang)")
    for i, (fname, desc, val) in enumerate(field_list, 1):
        try:
            new = input(utils.color(f"  [{i}] {desc} [{val}]: ", utils.C.BCYAN)).strip()
        except (EOFError, KeyboardInterrupt):
            new = ""
        if new:
            try:
                new = type(val)(new) if not isinstance(val, str) else new
            except ValueError:
                if console:
                    console.print(f"[yellow]  Nilai tidak valid, tetap '{val}'[/yellow]")
                else:
                    print(f"  Nilai tidak valid, tetap '{val}'")
                continue
            setattr(cfg, fname, new)
    cfg.save()
    if console:
        console.print(f"[green]✓ Pengaturan disimpan ke {CONFIG_FILE}[/green]")
    else:
        print(f"Pengaturan disimpan ke {CONFIG_FILE}")
    pause(console)


# ---------------------------------------------------------------------------
# Main interactive loop
# ---------------------------------------------------------------------------
def handler_theme(cfg, hacker_ui):
    """Theme selection submenu (arrow-key navigation)."""
    themes = hacker_ui.list_themes()
    items = [(name, desc) for _, name, desc in themes]
    sel = hacker_ui.menu("Pilih Tema Hacker", items,
                         subtitle="Pilih gaya tampilanmu · dev by M4sr")
    if 0 <= sel < len(themes):
        theme_key, theme_name, theme_desc = themes[sel]
        hacker_ui.set_theme(theme_key)
        cfg.theme = theme_key
        cfg.save()
        with hacker_ui.process("🎨 Tema Hacker", f"tema aktif: {theme_name}") as scr:
            scr.show_result("Tema Disimpan", [
                ("Tema", theme_key),
                ("Nama", theme_name),
                ("Gaya", theme_desc),
            ], ok=True)
            scr.pause()


# Module-level UI reference (set by run(), available to handlers)
_current_ui = None


def run(theme=None):
    """Launch the interactive HackWiFi menu (arrow-key nav + hacker theme)."""
    global _current_ui
    cfg = Config.load()
    theme_name = theme or cfg.theme or "matrix"
    hacker_ui = ui.HackerUI(theme=theme_name)
    _current_ui = hacker_ui

    handlers = [
        ("Scan Jaringan", "Temukan WiFi di sekitar"),
        ("Serangan", "Deauth / beacon / evil-twin / PMKID / auth-DoS"),
        ("Tangkap Handshake", "Handshake WPA 4-way"),
        ("Crack Password", "Kamus / brute / mask / aturan"),
        ("Serangan WPS", "Brute-force PIN / Pixie Dust"),
        ("Captive Portal", "Halaman login phishing"),
        ("Dashboard", "Monitor jaringan & sesi live (auto scan)"),
        ("Generator Wordlist", "Buat otomatis dari SSID"),
        ("Mode Auto", "Rantai otomatis penuh + laporan"),
        ("Laporan", "Ekspor ulang sesi terakhir"),
        ("Bersihkan Data", "Hapus capture & laporan lama"),
        ("Pengaturan", "Atur nilai default"),
        ("Tema", "Ganti tema hacker"),
        ("Keluar", "Tinggalkan toolkit"),
    ]
    actions = [
        handler_scan, handler_attacks, handler_handshake, handler_crack,
        handler_wps, handler_portal, handler_dashboard, handler_wordgen,
        handler_auto, handler_report, handler_cleanup, handler_settings,
        lambda c: handler_theme(c, hacker_ui), None,
    ]

    hacker_ui.boot()
    while True:
        sel = hacker_ui.menu(
            " Menu Utama ", handlers,
            subtitle=f"iface={cfg.interface} · {len(handlers) - 1} operasi siap · dev by M4sr",
            cfg_hint={"iface": cfg.interface},
            header=True,
        )
        if sel < 0:
            hacker_ui.clear()
            hacker_ui.info("Sampai jumpa! Selamat berburu.", "success")
            break
        if sel == len(handlers) - 1:  # Keluar
            hacker_ui.clear()
            hacker_ui.info("Sampai jumpa! Selamat berburu.", "success")
            break
        hacker_ui.section(handlers[sel][0], handlers[sel][1])
        try:
            actions[sel](cfg)
        except KeyboardInterrupt:
            hacker_ui.info("Dibatalkan — kembali ke menu.", "warning")
        except Exception as e:
            hacker_ui.info(f"Kesalahan: {e}", "error")