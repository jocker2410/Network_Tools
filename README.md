# Network_Tools: My simple tools

🙋 Welcome 🙋 to **Network_Tools**🕸! This is the place where magic and technology meet. I love to create small but powerful tools that can be integrated into future bigger projects?

Here you will find a collection of my tools that have helped me to automate certain processes. They are easy to use and will hopefully save you a lot of time!??

```
🛑Please note🛑 
These scripts are intended to monitor your own systems. Please do not use them for illegal purposes. 
```

🔗 In the future, more and more scripts will be published here that can make your everyday life easier 🔗

## Configuration

No script contains a fixed target system any more. Every host, port and URL is read
from an environment variable, so the tools can be pointed at your own infrastructure.
All variables are optional; without them the scripts keep their previous behaviour.

| Variable | Used by | Default | Meaning |
| -------- | ------- | ------- | ------- |
| `PROXY_TARGET_URL` | `Use_Proxy/request_site.py` | `http://example.com` | Site that is requested through the Tor proxy |
| `TOR_PROXY_URL` | `Use_Proxy/request_site.py` | `socks5://127.0.0.1:9050` | SOCKS5 proxy of the local Tor daemon |
| `TOR_IP_CHECK_URL` | `Use_Proxy/request_site.py` | `http://httpbin.org/ip` | Endpoint used to show the current public IP |
| `MONITOR_URLS` | `Get_Web_Connection/get_conn_01.py`, `get_conn_02.py` | `exploit-db.com,example.com/404,yandex.ru,sploitus.com` | Comma separated list of hosts to poll |
| `MONITOR_TARGET_IP` | `Network_Monitor/Online_Status/check_online_status.py` | `127.0.0.2` | Host that is checked for reachability |
| `MONITOR_TARGET_PORT` | `Network_Monitor/Online_Status/check_online_status.py` | `22` | TCP port used for the reachability check |
| `SSL_CHECK_TARGETS` | `SSL/SSL_Check.py` | `eval.testdom.com,sploitus.com,exploit-db.com,vscode.dev,perplexity.ai` | Comma separated list of hosts whose certificate is checked |
| `SSL_CHECK_PORT` | `SSL/SSL_Check.py` | `443` | TLS port used for the certificate check |
| `NMAP_TARGET` | `Network_Monitor/nmap/nmap_scan.py` | `127.0.0.1` | Scan target, a host or a CIDR network |
| `NMAP_ARGUMENTS` | `Network_Monitor/nmap/nmap_scan.py` | `-sn` | Arguments passed to nmap |
| `NMAP_OUTPUT_FILE` | `Network_Monitor/nmap/nmap_scan.py` | `hosts.json` | File the discovered hosts are stored in |
| `NMAP_SCAN_INTERVAL` | `Network_Monitor/nmap/nmap_scan.py` | `0` | Seconds between two scans, `0` scans once |

Example:

```bash
export MONITOR_TARGET_IP=192.168.1.20
export MONITOR_TARGET_PORT=443
python3 Network_Monitor/Online_Status/check_online_status.py
```

## Installation

Every directory ships the requirements of its own scripts:

```bash
cd Network_Monitor/nmap
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
python3 nmap_scan.py
```

Note that `nmap_scan.py` needs the `nmap` binary itself in addition to the
`python-nmap` Python package.
