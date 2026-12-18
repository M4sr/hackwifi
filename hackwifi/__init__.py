"""
HackWiFi - Advanced & Brutal WiFi Security Toolkit
===================================================
Modular toolkit for WiFi reconnaissance, attack, and password cracking.

Modules:
    scanner   - Network discovery & reconnaissance
    attacks   - Deauth, beacon flood, evil twin, PMKID
    handshake - 4-way handshake capture
    cracker   - Dictionary / brute-force / mutation cracking
    wps       - WPS PIN & Pixie Dust attacks
    report    - Session reporting & export
"""

__version__ = "1.0.0"
__author__ = "m4sr"
__toolkit__ = "HackWiFi"

from . import utils
from . import scanner
from . import attacks
from . import handshake
from . import cracker
from . import wps
from . import report
from . import portal
from . import dashboard
from . import wordgen
from . import menu
from . import ui

__all__ = ["utils", "scanner", "attacks", "handshake", "cracker", "wps",
           "report", "portal", "dashboard", "wordgen", "menu", "ui"]