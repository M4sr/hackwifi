"""
scanner.py - WiFi Network Discovery & Reconnaissance.

Multi-backend scanner: tries scapy (monitor mode) first, then falls back to
NetworkManager (nmcli) and iwlist/iw. Normalizes results into Network objects.
"""

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import List, Optional

from . import utils


@dataclass
class Network:
    """Normalized representation of a scanned WiFi network."""
    ssid: str = "<tersembunyi>"
    bssid: str = "unknown"
    channel: int = 0
    signal: int = 0          # dBm
    security: str = "unknown"
    encryption: str = "unknown"
    vendor: str = ""
    clients: List[str] = field(default_factory=list)
    hidden: bool = False
    wps: bool = False
    source: str = "scan"

    @property
    def strength_label(self) -> str:
        if self.signal >= -50:
            return "Sangat Kuat"
        if self.signal >= -60:
            return "Bagus"
        if self.signal >= -70:
            return "Cukup"
        if self.signal >= -80:
            return "Lemah"
        return "Sangat Lemah"

    @property
    def security_label(self) -> str:
        sec = (self.security or "").strip()
        up = sec.upper()
        if not up or up == "OPEN":
            return "TERBUKA"
        if up == "UNKNOWN":
            return "tidak diketahui"
        return sec.replace("OPEN", "TERBUKA")

    def summary_line(self) -> str:
        return (f"{self.ssid:<24} {self.bssid:<20} kanal {self.channel:<4} "
                f"{self.signal:>4}dBm  {self.security_label}")


def detect_wireless_interfaces() -> List[str]:
    """List wireless interfaces (works for USB dongles with any name, e.g. wlx...)."""
    ifaces = []
    net_dir = "/sys/class/net"
    try:
        for name in sorted(os.listdir(net_dir)):
            if os.path.exists(os.path.join(net_dir, name, "wireless")):
                ifaces.append(name)
    except OSError:
        pass
    if not ifaces and utils.find_tool("iw"):
        try:
            out = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=5).stdout
            for line in out.splitlines():
                line = line.strip()
                if line.startswith("Interface "):
                    ifaces.append(line.split()[1])
        except Exception:
            pass
    return ifaces


def resolve_interface(preferred: Optional[str] = None) -> str:
    """Return preferred if it exists, otherwise auto-detect a wireless interface."""
    try:
        all_ifaces = set(os.listdir("/sys/class/net"))
    except OSError:
        all_ifaces = set()
    if preferred and (not all_ifaces or preferred in all_ifaces):
        return preferred
    detected = detect_wireless_interfaces()
    if detected:
        if preferred and preferred != detected[0]:
            utils.log(f"Interface '{preferred}' tidak ditemukan — pilih otomatis '{detected[0]}'",
                      "warn", "IFACE")
        return detected[0]
    return preferred or "wlan0"


def is_monitor_mode(interface: str) -> bool:
    """Check whether an interface is currently in monitor mode."""
    try:
        out = subprocess.run(["iw", "dev", interface, "info"],
                             capture_output=True, text=True, timeout=5).stdout
        return "type monitor" in out
    except Exception:
        return False


def _detect_backend(interface: Optional[str] = None) -> str:
    """Pick the best available scanning backend."""
    # Scapy sniffing only works on a monitor-mode interface; normal managed
    # interfaces (e.g. a USB dongle still connected to WiFi) need nmcli/iw.
    if interface and is_monitor_mode(interface):
        try:
            import scapy.all  # noqa: F401
            return "scapy"
        except ImportError:
            pass
    if utils.find_tool("nmcli"):
        return "nmcli"
    if utils.find_tool("iwlist"):
        return "iwlist"
    if utils.find_tool("iw"):
        return "iw"
    try:
        import scapy.all  # noqa: F401
        return "scapy"
    except ImportError:
        return "none"


def scan(interface: str = "wlan0", duration: int = 10,
         backend: Optional[str] = None) -> List[Network]:
    """
    Scan for nearby WiFi networks.

    Args:
        interface: wireless interface (wlan0, wlp3s0, etc.)
        duration:  scan duration in seconds (scapy backend)
        backend:   force a backend ('scapy','nmcli','iwlist','iw')

    Returns:
        List of Network objects.
    """
    interface = resolve_interface(interface)
    backend = backend or _detect_backend(interface)
    utils.log(f"Memindai di {interface} dengan backend: {backend}", "info", "SCAN")

    if backend == "scapy":
        nets = _scan_scapy(interface, duration)
    elif backend == "nmcli":
        nets = _scan_nmcli(interface)
    elif backend == "iwlist":
        nets = _scan_iwlist(interface)
    elif backend == "iw":
        nets = _scan_iw(interface)
    else:
        utils.log("Tidak ada backend scanning tersedia. Pasang scapy atau aircrack-ng.", "error", "SCAN")
        nets = []

    if not nets:
        utils.log("Tidak ada jaringan ditemukan (atau backend tidak mengembalikan apa-apa).", "warn", "SCAN")
    else:
        utils.log(f"Ditemukan {len(nets)} jaringan.", "ok", "SCAN")

    return nets


def _scan_scapy(interface: str, duration: int) -> List[Network]:
    """Scan using scapy 802.11 beacon sniffing (requires monitor mode)."""
    try:
        from scapy.all import sniff, Dot11, Dot11Beacon, Dot11Elt, RadioTap
    except ImportError:
        utils.log("scapy belum terpasang; beralih ke nmcli.", "warn", "SCAN")
        return _scan_nmcli(interface)

    seen = {}

    def handle(pkt):
        if not pkt.haslayer(Dot11):
            return
        dot11 = pkt[Dot11]
        bssid = dot11.addr2
        if bssid in seen:
            return
        ssid = "<tersembunyi>"
        if dot11.haslayer(Dot11Elt):
            elt = dot11[Dot11Elt]
            while elt is not None:
                if elt.ID == 0:  # SSID
                    try:
                        ssid = elt.info.decode(errors="ignore") or "<tersembunyi>"
                    except Exception:
                        ssid = "<tersembunyi>"
                elt = elt.payload if hasattr(elt, "payload") else None

        channel = 0
        if pkt.haslayer(RadioTap) and hasattr(pkt[RadioTap], "Channel"):
            try:
                channel = int(pkt[RadioTap].Channel.CenterFreq or 0)
            except Exception:
                channel = 0

        security = "unknown"
        if dot11.haslayer(Dot11Beacon):
            caps = dot11[Dot11Beacon].cap
            security = "WPA2" if "WPA" in str(caps) else "OPEN"

        signal = -1
        if pkt.haslayer(RadioTap):
            try:
                signal = int(getattr(pkt[RadioTap], "dBm_AntSignal", -1) or -1)
            except Exception:
                signal = -1

        seen[bssid] = Network(
            ssid=ssid, bssid=bssid, channel=channel, signal=signal,
            security=security, source="scapy"
        )

    utils.spinner(f"Menyadap beacon di {interface} selama {duration}s", duration)
    try:
        sniff(iface=interface, prn=handle, timeout=duration, store=0)
    except Exception as e:
        utils.log(f"sniff scapy gagal: {e}. Coba mode monitor: sudo iwconfig {interface} mode monitor", "error", "SCAN")
        return _scan_nmcli(interface)

    return list(seen.values())


def _nmcli_fields(line: str) -> List[str]:
    """Split a terse nmcli line on unescaped ':' and unescape values.

    nmcli escapes colons inside values (BSSID -> 5A\\:C5\\:...), so a naive
    split(':') breaks every line and silently drops all networks.
    """
    parts = re.split(r"(?<!\\):", line)
    return [p.replace("\\:", ":").replace("\\\\", "\\") for p in parts]


def _scan_nmcli(interface: str) -> List[Network]:
    """Scan using NetworkManager's nmcli."""
    fields = "SSID,BSSID,CHAN,SIGNAL,SECURITY"
    base = ["nmcli", "-t", "-f", fields, "dev", "wifi", "list"]
    cmds = []
    if interface and os.path.exists(f"/sys/class/net/{interface}"):
        cmds.append(base + ["--rescan", "yes", "ifname", interface])
    cmds.append(base + (["ifname", interface] if interface else []))
    cmds.append(base)

    out = None
    last_err = ""
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=35)
        except Exception as e:
            last_err = str(e)
            continue
        if r.returncode == 0 and r.stdout.strip():
            out = r.stdout
            break
        last_err = (r.stderr or r.stdout or "").strip()
    if out is None:
        utils.log(f"scan nmcli gagal: {last_err or 'tidak ada output'}", "error", "SCAN")
        return []

    nets = {}
    for line in out.strip().splitlines():
        if not line.strip():
            continue
        parts = _nmcli_fields(line)
        if len(parts) < 5:
            continue
        ssid, bssid, chan, sig, sec = parts[0], parts[1], parts[2], parts[3], parts[4]
        if not bssid:
            continue
        try:
            q = int(float(sig or 0))
        except ValueError:
            q = 0
        # nmcli reports signal as 0-100 quality; convert to approximate dBm
        dbm = q if q < 0 else max(-100, min(-30, q // 2 - 100))
        sec = sec.strip() or "OPEN"
        try:
            chan_i = int(chan or 0)
        except ValueError:
            chan_i = 0
        prev = nets.get(bssid)
        if prev is None or dbm > prev.signal:
            nets[bssid] = Network(
                ssid=ssid or "<tersembunyi>", bssid=bssid, channel=chan_i,
                signal=dbm, security=sec, source="nmcli"
            )
    return list(nets.values())


def _scan_iwlist(interface: str) -> List[Network]:
    """Scan using iwlist (wireless-tools)."""
    cmd = ["iwlist", interface, "scanning"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except Exception as e:
        utils.log(f"iwlist gagal: {e}", "error", "SCAN")
        return []

    nets = []
    current = {}
    for line in out.stdout.splitlines():
        line = line.strip()
        if line.startswith("Cell"):
            if current.get("Address"):
                nets.append(_mk_from_iwlist(current))
            current = {}
        elif "Address:" in line:
            current["Address"] = line.split(":", 1)[1].strip()
        elif "ESSID:" in line:
            current["ESSID"] = line.split(":", 1)[1].strip().strip('"')
        elif "Channel:" in line:
            current["Channel"] = line.split(":", 1)[1].strip()
        elif "Signal:" in line:
            m = re.search(r"Signal=(\d+)", line)
            if m:
                current["Signal"] = int(m.group(1))
        elif "Encryption key:" in line:
            current["Enc"] = "on" if "on" in line else "off"
    if current.get("Address"):
        nets.append(_mk_from_iwlist(current))
    return nets


def _mk_from_iwlist(d) -> Network:
    enc = d.get("Enc", "off")
    sec = "WEP" if enc == "on" else "OPEN"
    try:
        chan = int(re.sub(r"\D", "", d.get("Channel", "0")) or 0)
    except ValueError:
        chan = 0
    return Network(
        ssid=d.get("ESSID", "<tersembunyi>"), bssid=d.get("Address", "unknown"),
        channel=chan, signal=d.get("Signal", 0), security=sec, source="iwlist"
    )


def _scan_iw(interface: str) -> List[Network]:
    """Scan using modern iw utility."""
    cmd = ["iw", "dev", interface, "scan"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except Exception as e:
        utils.log(f"iw gagal: {e}", "error", "SCAN")
        return []

    nets = []
    current = {}
    for line in out.stdout.splitlines():
        line = line.strip()
        if line.startswith("BSS "):
            if current.get("bssid"):
                nets.append(_mk_from_iw(current))
            bssid = line.split()[1].split("(")[0] if "(" in line else line.split()[1]
            current = {"bssid": bssid}
        elif line.startswith("SSID:"):
            current["ssid"] = line.split(":", 1)[1].strip() or "<tersembunyi>"
        elif line.startswith("signal:"):
            m = re.search(r"(-?\d+)", line)
            if m:
                current["signal"] = int(m.group(1))
        elif line.startswith("freq:"):
            m = re.search(r"(\d+)", line)
            if m:
                current["freq"] = int(m.group(1))
    if current.get("bssid"):
        nets.append(_mk_from_iw(current))
    return nets


def _freq_to_channel(freq: int) -> int:
    if 2412 <= freq <= 2484:
        return 14 if freq == 2484 else (freq - 2407) // 5
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:  # 6 GHz
        return (freq - 5950) // 5
    return 0


def _mk_from_iw(d: dict) -> Network:
    return Network(
        ssid=d.get("ssid", "<tersembunyi>"), bssid=d.get("bssid", "unknown"),
        channel=_freq_to_channel(d.get("freq", 0)),
        signal=d.get("signal", 0),
        security=d.get("security", "unknown"), source="iw"
    )


def sort_networks(nets: List[Network], by: str = "signal") -> List[Network]:
    """Sort networks by a given key."""
    key_map = {
        "signal": lambda n: n.signal,
        "channel": lambda n: n.channel,
        "ssid": lambda n: n.ssid.lower(),
        "security": lambda n: n.security.lower(),
    }
    keyfn = key_map.get(by, lambda n: n.signal)
    return sorted(nets, key=keyfn, reverse=(by == "signal"))


def pick_target(nets: List[Network], query: str = None) -> Optional[Network]:
    """Pick a target network by SSID/BSSID substring, or return strongest."""
    if not nets:
        return None
    if query:
        q = query.lower()
        for n in nets:
            if q in n.ssid.lower() or q in n.bssid.lower():
                return n
        utils.log(f"Tidak ada jaringan yang cocok dengan '{query}'. Beralih ke yang terkuat.", "warn", "SCAN")
    return max(nets, key=lambda n: n.signal)