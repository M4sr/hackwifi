"""
report.py - Session reporting & export for HackWiFi.

Generates JSON, HTML, and plain-text reports of attack sessions,
including networks found, attacks run, handshakes captured, and
cracking results.
"""

import json
import os
from dataclasses import asdict, is_dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional

from . import utils


def _security_label(sec: Any) -> str:
    s = str(sec or "").strip()
    up = s.upper()
    if not up or up == "OPEN":
        return "TERBUKA"
    if up == "UNKNOWN":
        return "tidak diketahui"
    return s.replace("OPEN", "TERBUKA")



SUMMARY_LABELS = {
    "networks_found": "jaringan_ditemukan",
    "attacks_run": "serangan_dijalankan",
    "handshakes_captured": "handshake_tertangkap",
    "passwords_cracked": "password_ditemukan",
    "wps_attacks": "serangan_wps",
    "wordlist_words": "kata_wordlist",
    "portal_captures": "tangkapan_portal",
}


def _serialize(obj: Any) -> Any:
    """Recursively serialize dataclasses / objects to JSON-safe types."""
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, (list, tuple)):
        return [_serialize(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, datetime):
        return obj.isoformat()
    return obj


class SessionReport:
    """Accumulates results from a HackWiFi session and exports them."""

    def __init__(self, ssid: str = "", bssid: str = "", interface: str = "wlan0"):
        self.started = datetime.now()
        self.ssid = ssid
        self.bssid = bssid
        self.interface = interface
        self.networks: List[Dict] = []
        self.attacks: List[Dict] = []
        self.handshakes: List[Dict] = []
        self.cracks: List[Dict] = []
        self.wps: List[Dict] = []
        self.wordgen: Dict = {}
        self.portal_captures: List[Dict] = []
        self.notes: List[str] = []

    # ------------------------------------------------------------------
    # Recording helpers
    # ------------------------------------------------------------------
    def add_network(self, net):
        if hasattr(net, "__dict__"):
            self.networks.append(_serialize(net))
        elif isinstance(net, dict):
            self.networks.append(net)

    def add_attack(self, name: str, result: dict):
        self.attacks.append({"attack": name, **_serialize(result)})

    def add_handshake(self, result: dict):
        self.handshakes.append(_serialize(result))

    def add_crack(self, result):
        self.cracks.append(_serialize(result))

    def add_wps(self, result):
        self.wps.append(_serialize(result))

    def add_wordgen(self, result):
        """Record auto-generated wordlist info."""
        self.wordgen = _serialize(result) if isinstance(result, dict) else {"info": str(result)}

    def add_portal_capture(self, credential: dict):
        """Record a credential captured by the captive portal."""
        self.portal_captures.append(_serialize(credential))

    def note(self, text: str):
        self.notes.append(f"[{datetime.now().strftime('%H:%M:%S')}] {text}")

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------
    def to_dict(self) -> Dict:
        return {
            "toolkit": "HackWiFi",
            "version": "1.0.0",
            "session": {
                "started": self.started.isoformat(),
                "ssid": self.ssid,
                "bssid": self.bssid,
                "interface": self.interface,
            },
            "networks": self.networks,
            "attacks": self.attacks,
            "handshakes": self.handshakes,
            "cracks": self.cracks,
            "wps": self.wps,
            "wordgen": self.wordgen,
            "portal_captures": self.portal_captures,
            "notes": self.notes,
            "summary": self.summary(),
        }

    def summary(self) -> Dict:
        return {
            "networks_found": len(self.networks),
            "attacks_run": len(self.attacks),
            "handshakes_captured": sum(1 for h in self.handshakes if h.get("handshake_captured")),
            "passwords_cracked": sum(1 for c in self.cracks if c.get("found")),
            "wps_attacks": len(self.wps),
            "wordlist_words": self.wordgen.get("word_count", 0) if self.wordgen else 0,
            "portal_captures": len(self.portal_captures),
        }

    def export_json(self, path: str = "hackwifi_report.json") -> str:
        utils.ensure_dir(os.path.dirname(path) or ".")
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2, default=str)
        utils.log(f"Laporan diekspor ke {path}", "ok", "REPORT")
        return path

    def export_html(self, path: str = "hackwifi_report.html") -> str:
        utils.ensure_dir(os.path.dirname(path) or ".")
        html = self._render_html()
        with open(path, "w") as f:
            f.write(html)
        utils.log(f"Laporan HTML diekspor ke {path}", "ok", "REPORT")
        return path

    def export_text(self, path: str = "hackwifi_report.txt") -> str:
        utils.ensure_dir(os.path.dirname(path) or ".")
        text = self._render_text()
        with open(path, "w") as f:
            f.write(text)
        utils.log(f"Laporan teks diekspor ke {path}", "ok", "REPORT")
        return path

    def _render_text(self) -> str:
        lines = [
            "=" * 60,
            "  HackWiFi Toolkit - Laporan Sesi",
            "=" * 60,
            f"  Dimulai:   {self.started}",
            f"  Target:    {self.ssid} ({self.bssid})",
            f"  Interface: {self.interface}",
            "",
            "-" * 60,
            "  RINGKASAN",
            "-" * 60,
        ]
        for k, v in self.summary().items():
            lines.append(f"  {SUMMARY_LABELS.get(k, k):<24} {v}")
        lines.append("")

        if self.networks:
            lines.append("-" * 60)
            lines.append("  JARINGAN DITEMUKAN")
            lines.append("-" * 60)
            for n in self.networks:
                lines.append(f"  {n.get('ssid','?'):<24} {n.get('bssid','?'):<20} "
                             f"kanal {n.get('channel',0):<4} {n.get('signal',0):>4}dBm  {_security_label(n.get('security','?'))}")
            lines.append("")

        if self.attacks:
            lines.append("-" * 60)
            lines.append("  SERANGAN DIJALANKAN")
            lines.append("-" * 60)
            for a in self.attacks:
                lines.append(f"  {a.get('attack','?'):<16} {a.get('tool','?'):<14} "
                             f"frame={a.get('frames_sent',0)} target={a.get('target','?')}")
            lines.append("")

        if self.handshakes:
            lines.append("-" * 60)
            lines.append("  HANDSHAKE")
            lines.append("-" * 60)
            for h in self.handshakes:
                status = "TERTANGKAP" if h.get("handshake_captured") else "terlewat"
                lines.append(f"  {h.get('target','?'):<20} {h.get('tool','?'):<14} {status}  {h.get('capture_file','')}")
            lines.append("")

        if self.cracks:
            lines.append("-" * 60)
            lines.append("  HASIL CRACK")
            lines.append("-" * 60)
            for c in self.cracks:
                pwd = c.get("password") or "(tidak ditemukan)"
                lines.append(f"  {c.get('ssid','?'):<20} backend={c.get('backend','?'):<14} "
                             f"kata_sandi={pwd}  percobaan={c.get('attempts',0)}")
            lines.append("")

        if self.wordgen:
            lines.append("-" * 60)
            lines.append("  WORDLIST OTOMATIS")
            lines.append("-" * 60)
            lines.append(f"  SSID target:    {self.wordgen.get('ssid','?')}")
            lines.append(f"  Jumlah kata:    {self.wordgen.get('word_count',0):,}")
            lines.append(f"  File output:    {self.wordgen.get('output','?')}")
            if self.wordgen.get("sample"):
                lines.append(f"  Contoh:         {', '.join(self.wordgen['sample'][:8])}")
            lines.append("")

        if self.portal_captures:
            lines.append("-" * 60)
            lines.append("  KREDENSIAL PORTAL TERTANGKAP")
            lines.append("-" * 60)
            for pc in self.portal_captures:
                lines.append(f"  {pc.get('timestamp','?')}  ip={pc.get('ip','?')}  "
                             f"pengguna={pc.get('username', pc.get('name', pc.get('email','?')))}  "
                             f"sandi={pc.get('password','?')}")
            lines.append("")

        if self.notes:
            lines.append("-" * 60)
            lines.append("  CATATAN")
            lines.append("-" * 60)
            for n in self.notes:
                lines.append(f"  {n}")
            lines.append("")

        lines.append("=" * 60)
        lines.append("  Akhir Laporan")
        lines.append("=" * 60)
        return "\n".join(lines)

    def _render_html(self) -> str:
        data = self.to_dict()
        rows_net = "".join(
            f"<tr><td>{n.get('ssid','')}</td><td>{n.get('bssid','')}</td>"
            f"<td>{n.get('channel',0)}</td><td>{n.get('signal',0)} dBm</td>"
            f"<td>{_security_label(n.get('security',''))}</td></tr>"
            for n in data["networks"]
        )
        rows_atk = "".join(
            f"<tr><td>{a.get('attack','')}</td><td>{a.get('tool','')}</td>"
            f"<td>{a.get('frames_sent',0)}</td><td>{a.get('target','')}</td></tr>"
            for a in data["attacks"]
        )
        rows_crk = "".join(
            f"<tr><td>{c.get('ssid','')}</td><td>{c.get('backend','')}</td>"
            f"<td><strong>{c.get('password') or '(tidak ditemukan)'}</strong></td>"
            f"<td>{c.get('attempts',0)}</td></tr>"
            for c in data["cracks"]
        )
        rows_portal = "".join(
            f"<tr><td>{pc.get('timestamp','')}</td><td>{pc.get('ip','')}</td>"
            f"<td>{pc.get('username', pc.get('name', pc.get('email','')))}</td>"
            f"<td><strong>{pc.get('password','')}</strong></td></tr>"
            for pc in data["portal_captures"]
        )
        wg = data.get("wordgen", {})
        summary = data["summary"]
        summary_rows = "".join(f"<tr><td>{SUMMARY_LABELS.get(k, k)}</td><td>{v}</td></tr>" for k, v in summary.items())

        return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Laporan HackWiFi</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0d1117; color: #c9d1d9; margin: 2em; }}
  h1 {{ color: #58a6ff; border-bottom: 2px solid #30363d; padding-bottom: 0.3em; }}
  h2 {{ color: #79c0ff; margin-top: 1.5em; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1em 0; }}
  th, td {{ border: 1px solid #30363d; padding: 6px 12px; text-align: left; }}
  th {{ background: #161b22; color: #58a6ff; }}
  tr:nth-child(even) {{ background: #161b22; }}
  .meta {{ color: #8b949e; font-size: 0.9em; }}
  strong {{ color: #ff7b72; }}
</style>
</head>
<body>
<h1>🔧 HackWiFi Toolkit - Laporan Sesi</h1>
<p class="meta">
  Dimulai: {data['session']['started']}<br>
  Target: {data['session']['ssid']} ({data['session']['bssid']})<br>
  Interface: {data['session']['interface']}
</p>

<h2>📊 Ringkasan</h2>
<table><tr><th>Metrik</th><th>Nilai</th></tr>{summary_rows}</table>

<h2>📡 Jaringan Ditemukan ({len(data['networks'])})</h2>
<table><tr><th>SSID</th><th>BSSID</th><th>Kanal</th><th>Sinyal</th><th>Keamanan</th></tr>{rows_net}</table>

<h2>⚔️ Serangan Dijalankan ({len(data['attacks'])})</h2>
<table><tr><th>Serangan</th><th>Alat</th><th>Frame</th><th>Target</th></tr>{rows_atk}</table>

<h2>🔑 Hasil Crack ({len(data['cracks'])})</h2>
<table><tr><th>SSID</th><th>Backend</th><th>Kata Sandi</th><th>Percobaan</th></tr>{rows_crk}</table>

<h2>📝 Wordlist Otomatis</h2>
<table>
<tr><th>SSID Target</th><th>Jumlah Kata</th><th>File Output</th></tr>
<tr><td>{wg.get('ssid','—')}</td><td>{wg.get('word_count',0):,}</td><td>{wg.get('output','—')}</td></tr>
</table>
{f'<p class="meta">Contoh: {", ".join(wg.get("sample", [])[:8])}</p>' if wg.get('sample') else ''}

<h2>🎣 Kredensial Portal Tertangkap ({len(data['portal_captures'])})</h2>
<table><tr><th>Waktu</th><th>IP</th><th>Nama Pengguna</th><th>Kata Sandi</th></tr>{rows_portal or '<tr><td colspan="4">Belum ada tangkapan portal</td></tr>'}</table>

<h2>📝 Catatan</h2>
<ul>{''.join(f'<li>{n}</li>' for n in data['notes']) or '<li>Tidak ada</li>'}</ul>

<p class="meta">Dibuat oleh HackWiFi Toolkit v1.0</p>
</body>
</html>"""