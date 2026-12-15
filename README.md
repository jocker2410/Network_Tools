# Network Tools

**Professional, vendor agnostic network troubleshooting toolkit for network and
security administrators.**

`nettools` bundles the repetitive part of network troubleshooting into one
consistent command line interface: TLS and certificate analysis, HTTP
diagnostics, TCP service monitoring, DNS resolution, proxy analysis, network
inventory, interface inspection and firewall release verification. Every tool
returns structured results that can be exported as JSON, CSV or a standalone
HTML report.

The toolkit is built around one rule: **it separates what was measured from
what is assumed.** A TCP timeout is a confirmed observation - the firewall
being responsible is only a possible cause. Both are reported separately, so a
report can be used as evidence in a change ticket.

---

## Status

| | |
|---|---|
| Version | 0.2.0 |
| Python | 3.11 - 3.14 |
| License | MIT |
| Tests | 117 unit and integration tests, no network access required |
| CI | ruff, mypy, pytest on Ubuntu and Windows, dependency and secret scanning |

---

## Installation

```bash
# from a clone of the repository
pip install -e .

# with the development tooling
pip install -e ".[dev]"

# optional extras
pip install -e ".[socks]"       # SOCKS5 proxy support
pip install -e ".[discovery]"   # python-nmap bindings
pip install -e ".[pcap]"        # packet analysis with scapy
```

The console script `nettools` is installed with the package. Every module can
also be used as a library.

```bash
nettools --help
```

---

## The tools

| Command | Purpose | Typical use case |
|---|---|---|
| `nettools tls` | TLS certificate and configuration analyzer | Expired certificate on a firewall web interface, missing intermediate CA, wrong hostname |
| `nettools http` | Phase by phase HTTP diagnostics | Slow web interface, redirect loop, WAF or reverse proxy in front of the application |
| `nettools tcp` | Classified TCP connection check | "Is the service up or is it the network?" |
| `nettools monitor` | Service availability monitor | Uptime history, downtime detection, webhook notification |
| `nettools dns` | DNS diagnostic | Split DNS, slow resolver, missing records |
| `nettools proxy` | Enterprise proxy diagnostics | Direct versus proxied comparison, TLS inspection detection, `NO_PROXY` errors |
| `nettools interfaces` | Local interface, route and DNS analysis | Wrong source IP, missing default gateway, duplicate addresses |
| `nettools arp` | Neighbour and ARP monitor | New device in the segment, MAC change |
| `nettools discovery` | Network inventory with nmap | Inventory during a NAC rollout, detecting new or disappeared hosts |
| `nettools firewall` | Firewall release matrix verification | Reproducible check after a rule change or a segmentation project |
| `nettools subnet` | Subnet and IP calculator | Planning a segmentation, wildcard masks, address arithmetic |
| `nettools diagnose` | Complete troubleshooting workflow | First contact with a problem: which layer fails? |

---

## Quick start

### TLS certificate analysis

```bash
$ nettools tls firewall.example.com --port 443

TLS Certificate Analyzer - firewall.example.com:443
Target                     firewall.example.com:443
Protocol                   TLS 1.3
Cipher                     TLS_AES_256_GCM_SHA384
Issuer                     CN=Example Enterprise CA
Hostname verification      PASS
Certificate chain          PASS
Expiration                 2027-01-08
Remaining validity         24 days, 3 hours
SHA-256 fingerprint        8A2F...C4

[OK]   TCP connection: Connection to firewall.example.com:443 established.
[OK]   TLS handshake: Handshake successful (TLSv1.3, TLS_AES_256_GCM_SHA384).
[OK]   Hostname verification: hostname matches SAN entry 'firewall.example.com'
[OK]   Certificate validity: Valid until 2027-01-08 (24 days, 3 hours remaining).
[WARN] Certificate validity: The certificate expires within 30 days.
[ACTION] Schedule the certificate renewal.
```

Multiple systems at once, for example for all web interfaces of a customer:

```bash
nettools tls --targets-file configs/examples/tls_targets.csv --json report.json
```

### HTTP connection diagnosis

```bash
$ nettools http https://app.example.com

HTTP connection diagnosis - https://app.example.com
  OK  DNS resolution   app.example.com -> 192.0.2.10
  OK  TCP connection   connected to app.example.com:443
  OK  TLS handshake    TLSv1.3 / TLS_AES_256_GCM_SHA384
  OK  HTTP request     GET https://app.example.com -> 200
  OK  Time to first byte  84.2 ms
```

### Service availability monitoring

```bash
$ nettools monitor --config configs/examples/monitor_targets.yaml

Target   Port  Status  RTT
FW-01    443   OPEN    2.1 ms
FW-02    443   OPEN    2.4 ms
DNS-01   53    OPEN    0.8 ms
VPN-01   443   TIMEOUT -
SRV-01   22    REFUSED -
SRV-02   3389  OPEN    4.2 ms

6 services checked - 4 reachable - 2 failures
```

The monitor keeps its history in a state file, reports every state change and
can call a webhook when a service becomes unreachable or recovers.

### Firewall release verification

```bash
$ nettools firewall --config configs/examples/firewall_rules.yaml

Firewall change verification - Firewall Change Verification
Service     Expected  Actual    Result
HTTPS/443   ALLOW     OPEN      PASS
MySQL/3306  ALLOW     TIMEOUT   FAIL
SSH/22      DENY      TIMEOUT   UNKNOWN
RDP/3389    DENY      OPEN      FAIL
```

`UNKNOWN` is the important case: a timeout is consistent with a dropped packet,
but it does not prove that the firewall is the cause. It has to be confirmed
with the firewall logs or from a second measurement point.

### Complete troubleshooting workflow

```bash
$ nettools diagnose app.example.com --port 443

Network health check - app.example.com:443
  OK   Local network configuration  3 interface(s), 2 up
  OK   DNS resolution                app.example.com -> 192.0.2.10
  OK   Routing and source IP         the connection would use 192.0.2.51
  OK   Gateway reachability          the gateway 192.0.2.1 answered
  OK   TCP connection                connection to app.example.com:443 established
  OK   TLS validation                handshake successful (TLSv1.3)
  OK   HTTP application check        the application answered with 200
```

---

## Reports

Every command can export its result:

```bash
nettools tls example.com --json report.json --csv report.csv --html report.html
```

* **JSON** - full structured result, suitable for further processing
* **CSV** - one row per check, suitable for spreadsheets and monitoring systems
* **HTML** - self contained report without external assets, suitable as change
  documentation

---

## Project structure

```
Network_Tools/
├── src/network_tools/
│   ├── cli.py                 unified command line interface
│   ├── core/                  exceptions, models, validation, config, output
│   ├── modules/               tls, http, tcp, dns, proxy, interfaces, arp,
│   │                          discovery, firewall, subnet
│   ├── diagnostics/           health_check workflow
│   └── reporting/             JSON, CSV and HTML export
├── tests/                     unit and integration tests
├── configs/examples/          firewall matrix, monitor targets, TLS target list
├── docs/                      architecture, installation, troubleshooting guides
├── SSL/SSL_Check.py           compatibility wrapper for the TLS analyzer
├── Get_Web_Connection/        compatibility wrappers for the HTTP diagnostics
├── Network_Monitor/           compatibility wrappers for the monitor and discovery
├── Use_Proxy/                 compatibility wrapper for the proxy diagnostics
└── ARP_Scanner/               compatibility wrapper for the neighbour monitor
```

The scripts in the original folders are kept as thin wrappers so that existing
automations keep working. They all carry the same file header and delegate to
the package, which means the logic exists exactly once.

---

## Quality engineering

```bash
ruff check .              # linting
ruff format --check .     # formatting
mypy src/network_tools    # static type checking
pytest -q                 # test suite
```

The test suite never contacts the internet. The integration tests start local
HTTP and TLS services - including a TLS server with a self signed certificate -
so that the behaviour can be verified reproducibly and offline.

The CI pipeline runs the same checks on Ubuntu and Windows and additionally
verifies that the dependencies resolve, that the package can be built and that
the resulting wheel installs. A failing dependency resolution fails the build
instead of being skipped.

---

## Documentation

* [Installation](docs/installation.md)
* [Architecture](docs/architecture.md)
* [Troubleshooting guides](docs/troubleshooting/)
* [Contributing](CONTRIBUTING.md)
* [Security policy](SECURITY.md)
* [Roadmap](ROADMAP.md)

---

## Legal notice

These tools are meant for networks and systems that you are authorised to
test. They never scan a default range and never query a third party system
without an explicitly named target. Use them only within your own
infrastructure or with the written permission of the system owner.

## License

MIT - see [LICENSE](LICENSE).
