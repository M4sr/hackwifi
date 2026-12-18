# 🔧 HackWiFi Toolkit

**Toolkit Keamanan WiFi Tingkat Lanjut & Brutal** — suite lengkap untuk reconnaissance, serangan, dan cracking password WiFi. Seluruh menu, pesan, laporan, halaman portal, dan bantuan CLI sudah berbahasa Indonesia (nama command/flag/JSON key tetap sama).

> 📖 **Dokumentasi lengkap & interaktif:** buka **[https://m4sr.github.io/hackwifi/](https://m4sr.github.io/hackwifi/)** — berisi panduan instalasi, navigasi, semua fitur, contoh alur kerja, referensi CLI, dan troubleshooting. Versi offline satu file juga tersedia di [`index.html`](index.html).

```
 ██╗  ██╗ █████╗  ██████╗██╗  ██╗    ██╗    ██╗██╗███████╗██╗
 ██║  ██║██╔══██╗██╔════╝██║ ██╔╝    ██║    ██║██║██╔════╝██║
 ███████║███████║██║     █████╔╝     ██║ █╗ ██║██║█████╗  ██║
 ██╔══██║██╔══██║██║     ██╔═██╗     ██║███╗██║██║██╔══╝  ██║
 ██║  ██║██║  ██║╚██████╗██║  ██╗    ╚███╔███╔╝██║██║     ██║
 ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝     ╚══╝╚══╝ ╚═╝╚═╝     ╚═╝
 ☠  S U I T E   S E R A N G A N   W I F I  ☠   //  v3.0
╔══════════════════════════════════════════════════════════╗
║  »  dev by M4sr  «    //   KUASAI UDARA · KENDALIKAN SINYAL  ║
╚══════════════════════════════════════════════════════════╝
```

---

## ✨ Fitur

| Modul | Deskripsi |
|-------|-----------|
| **ui / menu** | 🆕 Tampilan hacker interaktif: arrow-key nav, layout 2 panel, 5 tema, animasi boot |
| **scanner** | Discovery jaringan WiFi (scapy / nmcli / iwlist / iw) |
| **attacks** | Deauth, beacon flood, evil twin, PMKID, auth DoS |
| **handshake** | Capture WPA 4-way handshake (M1–M4) |
| **cracker** | Dictionary / brute-force / mask / rule-based cracking |
| **wps** | WPS PIN brute-force & Pixie Dust attack |
| **report** | Export laporan JSON / HTML / TXT |
| **portal** | Captive portal phishing (6 theme) buat evil twin |
| **dashboard** | Dashboard live bertema hacker: scan otomatis, jaringan, capture/laporan, feed aktivitas |
| **wordgen** | Auto-generate wordlist dari target SSID/BSSID |

---

## 📦 Instalasi

### 1. Dependensi Python
```bash
cd hackwifi
pip install -r requirements.txt
```

### 2. System tools (opsional tapi direkomendasikan)
```bash
# Debian/Ubuntu
sudo apt install aircrack-ng reaver hashcat hcxdumptool hcxtools mdk4
```

### 3. Aktifkan monitor mode
```bash
sudo airmon-ng start wlan0
# atau
sudo iwconfig wlan0 mode monitor
```

---

## 🚀 Penggunaan

### 🎮 Menu Interaktif (arrow keys + tema hacker — direkomendasikan)

Jalankan tanpa argumen. Navigasi pakai **↑ ↓ / W S**, pilih dengan **Enter**, kembali dengan **Esc**, keluar dengan **q**. Tombol angka juga bisa langsung memilih opsi.

```bash
python3 main.py
```

**Fitur UI:**

- ⚙️ **Adaptif beneran** — ukuran diambil langsung dari ioctl TTY (bukan env `COLUMNS` yang bisa basi): terminal ≥78 kolom pakai layout 2-panel, terminal sempit otomatis **layout 1-panel compact**, terminal pendek otomatis **scroll window** dengan indikator `[1-12/13]` — box gak akan pernah wrap/acak-acakan
- 🖥️ **2-panel layout** — menu di kiri, panel INFO live (operasi terpilih + iface/tema/jam/status) di kanan
- 🎯 **Pilih target manual** — setelah scan, daftar jaringan muncul (panah ↑↓, Enter pilih, Esc batal); target terkuat otomatis terpilih sebagai default
- 📦 **Proses di dalam box UI** — log live scan/crack/handshake/wordgen/auto, tabel hasil, prompt input, sampai pesan selesai dirender di dalam frame yang sama; layar tidak scroll dan tidak berpindah-pindah
- 🗂️ **Pilih file capture & wordlist** — daftar file otomatis muncul (terbaru di atas), tinggal panah/angka + Enter, atau ketik path manual di dalam box
- 🏷️ **Nama file capture = nama WiFi** — hasil tangkapan dinamai `hs_<NamaWiFi>_<waktu>-01.cap` (mis. `hs_KopiWiFi_...`), spasi/simbol dirapikan otomatis; SSID tersembunyi pakai BSSID
- 🧹 **Bersihkan Data** — hapus semua capture (+ sidecar airodump) dan/atau laporan lama dengan konfirmasi di dalam box, ada juga CLI `python3 main.py clean --captures --reports --yes`
- 🎬 **Animasi boot Matrix** + glitch reveal banner ASCII (`dev by M4sr`, tersorot)
- 🎨 **5 tema hacker** — `matrix`, `cyberpunk`, `ghost`, `blood`, `terminal` (ganti live dari menu → Tema, tersimpan ke config)
- ⌨️ **Navigasi arrow-key** via ANSI mentah (tanpa dependency curses) — jalan di terminal apa pun, dengan fallback untuk input piped
- 🧩 **Lebar sadar ANSI/unicode** — kotak selalu rapi di lebar terminal berapa pun

**Opsi Menu Utama:**

| # | Opsi | Deskripsi |
|---|------|-----------|
| 1 | Scan Jaringan | Temukan WiFi di sekitar |
| 2 | Serangan | Deauth / beacon / evil-twin / PMKID / auth-DoS |
| 3 | Tangkap Handshake | Handshake WPA 4-way |
| 4 | Crack Password | Kamus / brute / mask / aturan |
| 5 | Serangan WPS | Brute-force PIN / Pixie Dust |
| 6 | Captive Portal | Halaman login phishing |
| 7 | Dashboard | Monitor jaringan & sesi live (auto scan) |
| 8 | Generator Wordlist | Buat otomatis dari SSID |
| 9 | Mode Auto | Rantai otomatis penuh + laporan |
| 10 | Laporan | Ekspor ulang sesi terakhir |
| 11 | Bersihkan Data | Hapus hasil capture & laporan lama (dengan konfirmasi) |
| 12 | Pengaturan | Atur nilai default |
| 13 | Tema | Ganti tema hacker |
| 14 | Keluar | Tinggalkan toolkit |

Settings & theme persist to `hackwifi_config.json`.

> 🔌 **Dongle WiFi USB (nama interface `wlx...`)?** Tenang — interface dideteksi otomatis.
> Default `wlan0` yang tidak ada akan diganti adapter wireless asli (mis. `wlan1`),
> dan `scan` memakai `nmcli` yang membaca adapter dalam mode managed. Kalau perlu, set manual:
> `python3 main.py scan --iface wlan1` atau lewat menu → Settings.

### Command CLI (untuk scripting/otomasi)

### Scan jaringan
```bash
python3 main.py scan --iface wlan0 --duration 15 --sort signal
```

### Deauth attack
```bash
python3 main.py deauth --ssid "MyWiFi" --iface wlan0 --duration 30 --rate 32
```

### Capture handshake
```bash
# Mode brutal (default): s/d 3 ronde — ronde 1 kanal terkunci, ronde 2+ hopping semua kanal,
# deauth terus-menerus, berhenti awal begitu handshake tertangkap
sudo python3 main.py handshake --ssid "MyWiFi" --iface wlan0 --duration 60 --output captures

# Capture 1 ronde saja (tanpa retry/hopping)
sudo python3 main.py handshake --ssid "MyWiFi" --no-brutal
```

### Crack password
```bash
# Dictionary attack
python3 main.py crack --file captures/hs_xxx.cap --ssid "MyWiFi" --wordlist wordlists/rockyou.txt

# Brute-force
python3 main.py crack --file captures/hs_xxx.cap --mode brute --min-length 8 --max-length 12

# Mask attack
python3 main.py crack --file captures/hs_xxx.cap --mode mask --mask "?l?l?l?l?l?l?l?l"
```

### WPS attack
```bash
# PIN brute-force
python3 main.py wps --ssid "MyWiFi" --iface wlan0

# Pixie Dust (offline, lebih cepat)
python3 main.py wps --ssid "MyWiFi" --pixie
```

### Rantai serangan penuh (scan + deauth + handshake)
```bash
python3 main.py attack --ssid "MyWiFi" --iface wlan0
```

### Otomatis penuh (semua sekaligus + laporan)
```bash
python3 main.py auto --iface wlan0 --wordlist wordlists/rockyou.txt --output captures --report-dir reports
```

### Buat laporan
```bash
python3 main.py report --json --html --text
```

### Captive portal phishing (evil twin)
```bash
# Tampilkan tema yang tersedia
python3 main.py portal --list-themes

# Jalankan portal tema kedai kopi di port 80
python3 main.py portal --ssid "Free_Cafe_WiFi" --theme cafe --port 80

# Tema hotel, jalan selama 1 jam
python3 main.py portal --ssid "Hotel_Guest" --theme hotel --duration 3600
```
Kredensial otomatis tercatat ke `portal_captures/` (JSON + CSV).

### Real-time dashboard
```bash
# Dashboard live (q / Esc / Ctrl+C untuk berhenti, r untuk pindai ulang)
python3 main.py dashboard --iface wlan0

# Snapshot (render sekali, non-blocking)
python3 main.py dashboard --iface wlan0 --snapshot
```

Dashboard tampil **di dalam satu frame bertema hacker UI** (ikut tema aktif), isinya:
jaringan hasil scan otomatis, ringkasan sesi (terbuka/terkunci, capture, laporan,
wordlist), daftar file capture/laporan terbaru, dan feed aktivitas live. Scan
berulang otomatis tiap ±15 detik; tombol `r` memaksa scan ulang. Tidak ada
scroll atau teks yang tumpah ke luar box.

### Buat wordlist otomatis dari target
```bash
# Buat wordlist dari SSID
python3 main.py wordgen --ssid "CoffeeShopWiFi" --extra coffee wifi --show-sample

# Dari SSID + BSSID
python3 main.py wordgen --ssid "MyNetwork" --bssid "AA:BB:CC:DD:EE:FF" --output wordlists/target.txt

# Pakai wordlist hasil generate untuk crack
python3 main.py crack --file captures/hs.cap --wordlist wordlists/target.txt
```

---

## 🏗️ Arsitektur

```
hackwifi/
├── main.py              # CLI orchestrator + interactive menu launcher
├── index.html           # 📖 Dokumentasi lengkap (offline, responsif)
├── hackwifi/
│   ├── __init__.py      # Package init
│   ├── utils.py         # Banner (dev by M4sr), warna, logging, helpers
│   ├── ui.py            # 🆕 Hacker UI (arrow-key nav, 2-panel, 5 themes, boot anim)
│   ├── menu.py          # Interactive menu logic + handlers
│   ├── scanner.py       # Network discovery (multi-backend)
│   ├── attacks.py       # Deauth, beacon flood, evil twin, PMKID, auth DoS
│   ├── handshake.py     # 4-way handshake capture
│   ├── cracker.py       # Password cracking engine
│   ├── wps.py           # WPS PIN & Pixie Dust
│   ├── portal.py        # 🆕 Captive portal phishing (6 themes)
│   ├── dashboard.py     # 🆕 Dashboard live bertema hacker UI (auto scan, tanpa scroll)
│   ├── wordgen.py       # 🆕 Auto wordlist generator
│   └── report.py        # Report generation (JSON/HTML/TXT)
├── wordlists/           # Sample + generated wordlists
├── requirements.txt
└── README.md
```

---

## ⚙️ Backend Cracking

Tool otomatis pilih backend terbaik yang tersedia:

1. **hashcat** (GPU) — tercepat, mode 16800/16801 untuk WPA
2. **aircrack-ng** (CPU) — bagus untuk dictionary attack
3. **pure-Python** — fallback tanpa dependency eksternal

Paksa backend dengan `--backend hashcat|aircrack|python`.

---

## 🎯 Attack Vectors

| Attack | Deskripsi | Tool backend |
|--------|-----------|--------------|
| **Deauth** | Putuskan klien paksa re-authenticate | scapy / aireplay-ng |
| **Beacon Flood** | Spam BSSID palsu untuk clutter spectrum | mdk4 / scapy |
| **Evil Twin** | Rogue AP dengan captive portal | hostapd / scapy |
| **PMKID** | Capture PMKID tanpa klien terhubung | hcxdumptool / airodump-ng |
| **Auth DoS** | Flood auth request, habiskan tabel asosiasi | mdk4 / scapy |
| **WPS PIN** | Brute-force 8-digit PIN | reaver / python |
| **Pixie Dust** | Exploit weak RNG WPS (offline) | hcxdumptool / python |

---

## 📝 Catatan

- Tool ini butuh **kartu WiFi yang support monitor mode** untuk attack aktif.
- Tanpa hardware khusus, mode `scan` dan `crack` (pure-Python) tetap jalan.
- Untuk hasil terbaik, install **aircrack-ng suite** + **hashcat**.
- Gunakan hanya untuk ** auditing jaringan sendiri** atau dengan izin tertulis.

---

## 📄 Lisensi

MIT — bebas dipakai, dimodifikasi, dan didistribusikan.

**Selamat berburu! 🎯🔧**