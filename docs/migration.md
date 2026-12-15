# Migration from the original scripts

Version 0.2.0 replaces the six standalone scripts of the first repository
releases with one installable package and one command line interface. This
document maps every old script to the command that replaces it, so that an
existing automation can be migrated without guessing.

The legacy folders (`SSL/`, `Get_Web_Connection/`, `Network_Monitor/`,
`Use_Proxy/`, `ARP_Scanner/`) were removed with the release of this version.
They contained hard coded third party target systems, an endless loop that
had to be interrupted with a key press, and a dependency on the `keyboard`
package, which does not work on a headless server.

---

## Mapping

| Old script | New command | Notes |
|---|---|---|
| `SSL/SSL_Check.py` | `nettools tls <host> --port <port>` | The list of hosts becomes `--targets-file` (CSV), see `configs/examples/tls_targets.csv`. The analyzer reports subject, issuer, SAN, chain, hostname verification, TLS version, cipher and the expiry against UTC. |
| `Get_Web_Connection/get_conn_01.py` | `nettools http <url>` | The endless loop becomes a single measurement with an explicit timeout. The `keyboard` dependency and the `colorama` output are gone. |
| `Get_Web_Connection/get_conn_02.py` | `nettools http <url> --json report.json` | The second script only added a JSON export and a different HTTP library; both are part of the command now. |
| `Network_Monitor/Online_Status/check_online_status.py` | `nettools tcp <host> --port <port>` | Single connection check with a classified error (timeout, refused, DNS error, unreachable, reset) instead of a boolean "offline". |
| `Network_Monitor/Online_Status/check_online_status.py` (loop mode) | `nettools monitor --config targets.yaml` | Multi host and multi port monitoring, latency statistics, uptime history, state change events and webhook notification. |
| `Network_Monitor/nmap/nmap_scan.py` | `nettools discovery --target <range>` | The inventory is written with `--json` instead of a fixed `hosts.json`, the host list is persisted after every run, and the scan profile is validated. |
| `Use_Proxy/request_site.py` | `nettools proxy <url> --proxy <proxy-url>` | Direct and proxied path are measured separately and compared. The comparison reports the certificate issuer, the negotiated TLS version and the response headers of both paths. |
| `ARP_Scanner/arp_moni.py` | `nettools arp` | The neighbour table is read live, disappeared hosts are detected and the state file is written to a configurable path (`--state-file`). |
| `Network_Monitor/nmap/ex01.py` to `ex04.py` | `nettools discovery` | The experiment scripts were variants of the same scan with different output formats; the module covers all of them. |

---

## What changed for the caller

### Environment variables

The old scripts read their configuration from environment variables. The new
commands take explicit options, and the few variables that still exist are
documented in `nettools <command> --help`.

| Old variable | Replacement |
|---|---|
| `SSL_CHECK_TARGETS`, `SSL_CHECK_PORT` | `nettools tls --targets-file <csv>` and `--port` |
| `MONITOR_URLS` | `nettools http <url>` (one URL per call) or `--targets-file` |
| `MONITOR_TARGET_IP`, `MONITOR_TARGET_PORT` | `nettools tcp <host> --port <port>` |
| `NMAP_TARGET`, `NMAP_ARGUMENTS`, `NMAP_OUTPUT_FILE`, `NMAP_SCAN_INTERVAL` | `nettools discovery --target`, `--profile`, `--state-file` and `--json` |
| `TOR_PROXY_URL`, `PROXY_TARGET_URL` | `nettools proxy <url> --proxy <url>` |

### Dependencies

The `requirements.txt` files of the legacy folders are gone. All dependencies
are managed centrally in `pyproject.toml`:

* `python-nmap` moved into the optional extra `discovery`,
* `httpx[socks]` moved into the optional extra `socks`,
* `keyboard`, `colorama` and `requests` are no longer needed.

### What was deliberately not carried over

| Old behaviour | Reason |
|---|---|
| The endless measurement loop of `get_conn_01.py` and `get_conn_02.py` | A diagnostic tool has to terminate and to return a result that can be attached to a ticket. Use `nettools monitor` for a continuous observation. |
| The `keyboard` hotkey to stop the script | The library requires root rights on Linux and fails on headless systems. The toolkit terminates on its own and reacts to `Ctrl+C`. |
| The public IP lookup against `httpbin.org` | The request to a third party system is no longer part of the toolkit, because every measurement needs an explicitly named target. Use `nettools proxy` with a target of your own. |
| The `session_log.txt` of the online status script | The monitor keeps its history in a configurable state file with a documented format. |
