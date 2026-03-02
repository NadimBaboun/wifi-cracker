# WifiBruteCrack

A WiFi password cracker for Windows with two modes of operation.

## Modes

- **Online** — Brute-force nearby WiFi networks in real time using your wireless adapter (~1 password/sec). Scans for available networks, lets you pick targets, and tries passwords from a wordlist.
- **Offline** — Crack a captured WPA/WPA2 handshake on your CPU using all available cores (hundreds of passwords/sec). Supports `.pcap`/`.cap`, `.hccapx`, and `.22000`/`.hc22000` capture formats.

## Requirements

- Python 3.8+
- **Online mode only:** [pywifi](https://pypi.org/project/pywifi/) and [comtypes](https://pypi.org/project/comtypes/) (Windows)

## Setup

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install pywifi comtypes
```

## Usage

```bash
python main.py
```

You'll be prompted to select a mode:

1. **Online** — Scans for nearby networks, lets you choose one or more targets, then tries each password from `passwords.txt` with case variants.
2. **Offline** — Provide a capture file path, and it will crack the handshake using multiprocessing.

## Project Structure

```
WifiBruteCrack/
├── main.py                  # Entry point
├── passwords.txt            # Wordlist (not tracked in git)
├── src/
│   ├── __init__.py
│   ├── crypto.py            # WPA crypto (PMK, PRF-512, MIC, PMKID)
│   ├── offline.py           # Capture parsers + multiprocessing cracker
│   ├── online.py            # pywifi scanning + live brute-force
│   └── utils.py             # Shared constants + password variants
├── .gitignore
└── README.md
```

## Disclaimer

This tool is for **educational and authorized testing purposes only**. Unauthorized access to computer networks is illegal. Use responsibly and only on networks you own or have explicit permission to test.