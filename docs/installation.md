# Installation

## Requirements

* Python 3.11 or newer (tested with 3.11, 3.12, 3.13 and 3.14)
* Windows 10/11, Windows Server, or a current Linux distribution
* Optional: `nmap` in `PATH` for the discovery module

## From the repository

```bash
git clone https://github.com/jocker2410/Network_Tools.git
cd Network_Tools
python -m venv .venv
```

Activate the environment:

```bash
# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# Linux and macOS
source .venv/bin/activate
```

Install the package:

```bash
pip install -e .
```

Verify the installation:

```bash
nettools version
nettools --help
```

## Development installation

```bash
pip install -e ".[dev]"
```

This adds `pytest`, `pytest-asyncio`, `ruff` and `mypy`.

## Optional extras

| Extra | Adds | Needed for |
|---|---|---|
| `socks` | `httpx[socks]` | SOCKS5 proxies in `nettools proxy` |
| `discovery` | `python-nmap` | Alternative nmap binding in `nettools discovery` |
| `pcap` | `scapy` | Packet analysis |

The discovery module works without `python-nmap`: it calls the `nmap`
executable directly and parses its XML output. `nmap` has to be in `PATH`.

```bash
# Debian and Ubuntu
sudo apt-get install nmap

# macOS
brew install nmap

# Windows
winget install Nmap.Nmap
```

## Environment variables

| Variable | Purpose | Default |
|---|---|---|
| `NETTOOLS_WARN_DAYS` | Warn threshold for certificate expiry in days | 30 |
| `NETTOOLS_CRITICAL_DAYS` | Critical threshold for certificate expiry in days | 7 |
| `NETTOOLS_WARN_LATENCY_MS` | Latency warning threshold in milliseconds | 200 |
| `NETTOOLS_CRITICAL_LATENCY_MS` | Latency critical threshold in milliseconds | 1000 |

```bash
export NETTOOLS_WARN_DAYS=14
```

## Running without installation

Every module can be used directly from a clone:

```bash
PYTHONPATH=src python -m network_tools tls example.com
```

On Windows:

```powershell
$env:PYTHONPATH = "src"
python -m network_tools tls example.com
```

## Running the legacy scripts

The scripts in the original folders work from a clone without installing the
package, they add the `src` directory to the import path themselves:

```bash
python SSL/SSL_Check.py firewall.example.com --port 443
python Get_Web_Connection/get_conn_01.py https://example.com
python Network_Monitor/Online_Status/check_online_status.py 192.0.2.10:22
python Network_Monitor/nmap/ex01.py 192.0.2.0/24
python Use_Proxy/request_site.py https://example.com --proxy http://proxy:3128
python ARP_Scanner/arp_moni.py --state-file neighbors.json
```

## Troubleshooting the installation

**`nettools: command not found`**
The scripts directory of the virtual environment is not in `PATH`. Activate
the environment or call the module directly: `python -m network_tools`.

**`ModuleNotFoundError: No module named 'network_tools'`**
The package is not installed. Use `pip install -e .` or set `PYTHONPATH=src`.

**`nmap` is not recognised**
Install nmap and make sure it is in `PATH`. The discovery module reports a
clear error instead of failing silently.

**Colours are wrong in the terminal**
Use `--no-color`. On old Windows consoles the toolkit falls back to plain text
automatically.
