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
| Tests | 898 unit and integration tests, no network access required |
| Coverage | 98 percent of statements and branches, enforced by the CI gate |
| CI | ruff, ruff format, mypy, pytest with coverage on Ubuntu and Windows, dependency and secret scanning |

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
| `nettools version` | Version and environment information | Reproducible bug reports, "works for me" questions |

---

## Quick start

> **Note on the examples below:** every output in this section is a *synthetic
> example*. The addresses, host names, fingerprints and timings were chosen for
> illustration and do not describe a real system. The tool never queries a
> third party system without an explicitly named target.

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

The phase timings are measured over a **single connection**, so that the
reported DNS, TCP, TLS, server and download times add up to the total without
counting a second resolution. With `--proxy` the tool measures the direct path
and the proxied path separately and compares them:

```bash
nettools http https://app.example.com --proxy http://proxy.example.com:3128
```

The comparison reports whether the status code or the server differs, whether
the proxy was used at all and how much latency the proxy path adds.

The response body is **not** part of the output by default, because a body
preview can contain personal data or session content. A preview has to be
requested explicitly:

```bash
nettools http https://app.example.com --body-preview 500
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

The matrix expresses that confirmation. A rule with `confirmed: true` states
that the block was verified - then a refused or filtered port is a `PASS`:

```yaml
# configs/examples/firewall_rules.yaml
rules:
  - name: SSH from the office
    host: 192.0.2.10
    port: 22
    protocol: tcp
    expected: deny
    confirmed: false   # the block has not been verified yet
```

Without that flag an expected deny with a closed port stays `UNKNOWN`, because
a service that is simply switched off looks exactly like a blocked port.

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

The workflow can be steered without touching the port number. `--no-tls` and
`--no-http` switch the application layers off, and the gateway check only
performs the additional management port probes when they are requested:

```bash
nettools diagnose app.example.com --port 443 --no-http --gateway-probes
```

The gateway check itself uses an ICMP echo request, because that is the only
measurement that proves that the first hop is reachable. A closed management
port on the gateway proves nothing, which is why the port probes are optional.

---

## Security and data protection

A diagnostic tool works with material that must not leave the environment.
The toolkit therefore handles credentials in exactly one place, the redaction
component in `network_tools.core.redaction`:

* `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` headers
  are masked, including the `Bearer`, `Basic` and `Digest` schemes.
* API tokens, session identifiers and password fields are masked in free
  text, in log messages and in exception messages.
* Proxy credentials in a URL are replaced by a placeholder, and secret query
  parameters (`token`, `api_key`, `password`, `signature`, ...) lose their
  value.
* The redaction runs before the terminal output, before the log file and
  before every export. A credential therefore never reaches a report.

The response body of an HTTP request is not part of the output unless
`--body-preview` asks for it explicitly.

The repository itself is protected as well: `.gitignore` excludes credentials,
certificates, cookies, packet captures, inventories and runtime state, and the
CI pipeline scans every commit for secrets.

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
│   ├── core/                  exceptions, models, validation, config, output,
│   │                          logging, redaction
│   ├── modules/               tls, http, tcp, dns, proxy, interfaces, arp,
│   │                          discovery, firewall, subnet
│   ├── diagnostics/           health_check workflow
│   └── reporting/             JSON, CSV and HTML export
├── tests/                     unit and integration tests
├── configs/examples/          firewall matrix, monitor targets, TLS target list
├── docs/                      architecture, installation, migration, troubleshooting
├── .github/                   workflows, issue and pull request templates
├── pyproject.toml             dependencies, packaging and tool configuration
└── .gitattributes             line ending and file type rules
```

The original script folders were removed with this version. Every script is
replaced by a command of the unified interface, and the mapping from the old
script to the new command is documented in
[docs/migration.md](docs/migration.md).

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Every check passed |
| `1` | At least one check reported a warning or an error |
| `2` | The input was invalid (missing target, malformed URL, invalid matrix) |
| `130` | The run was interrupted with `Ctrl+C` |

The exit code is the contract for an automation: `0` means the measurement
passed, `1` means it did not, and `2` means the request itself was wrong. A
result that is inconclusive does not change the exit code, because an
inconclusive measurement is not a failure.

---

## Platform and permissions

| Requirement | Windows | Linux | macOS |
|---|---|---|---|
| Python 3.11 - 3.14 | yes | yes | yes |
| Administrator rights | not required for the TCP, HTTP, TLS, DNS and subnet tools | not required | not required |
| `nmap` binary for `nettools discovery` | optional | required for the scan | required for the scan |
| Raw sockets for a true ICMP echo | not required, the system `ping` is used | the system `ping` is used | the system `ping` is used |
| Reading the neighbour table (`nettools arp`) | works without elevated rights | works without elevated rights | works without elevated rights |

The toolkit never asks for elevated rights. The ICMP echo request is sent with
the `ping` command of the operating system, which does not need a raw socket
and therefore does not need administrator rights. The nmap scan needs the
`nmap` binary; a SYN scan needs elevated rights, a host discovery scan does
not.

---

## Optional dependencies

| Extra | Installs | Needed for |
|---|---|---|
| `socks` | `httpx[socks]` | `nettools proxy` against a SOCKS5 proxy |
| `discovery` | `python-nmap` | `nettools discovery` |
| `pcap` | `scapy` | packet analysis in a future release |
| `dev` | pytest, pytest-cov, ruff, mypy, build, twine | development and CI |

---

## Known limitations

* The `dns` trace is a simplified delegation walk, not a full DNS trace. It
  uses the public root servers and is therefore not available in a network
  that blocks them.
* The `arp` module reads the neighbour table of the operating system. It
  shows what the host has learned, it does not send ARP packets itself.
* The UDP probes of the firewall tester cannot distinguish a filtered port
  from a silent service. A UDP rule is therefore always reported as
  `UNKNOWN` unless the service answers.
* `nettools discovery` depends on the `nmap` binary. Without it the command
  reports that the scanner is unavailable instead of failing silently.
* The gateway check proves that the first hop answers an ICMP echo request.
  It cannot tell a filtered ICMP from a silent device.

---

## Quality engineering

```bash
ruff check .              # linting
ruff format --check .     # formatting
mypy src/network_tools    # static type checking
pytest -q                 # test suite
pytest --cov=network_tools --cov-branch --cov-report=term-missing   # with coverage
```

The suite holds 898 tests and reaches 98 percent of statements and branches.
The CI fails the build when the coverage falls below the target of 80 percent.

The test suite never contacts the internet. The integration tests start local
HTTP and TLS services - including a TLS server with a self signed certificate -
so that the behaviour can be verified reproducibly and offline. Tests that
would need a reachable external system are marked with `live` and are not part
of the default suite:

```bash
pytest -m live            # optional, needs an authorised target
```

The CI pipeline runs the same checks on Ubuntu and Windows with Python 3.11
to 3.14 and additionally verifies that the dependencies resolve, that the
dependencies are free of known vulnerabilities, that no secret is in the
repository, that the package can be built, that the resulting wheel installs
and that the command line interface starts. A failing dependency resolution
fails the build instead of being skipped.

---

## Documentation

* [Installation](docs/installation.md)
* [Architecture](docs/architecture.md)
* [Migration from the original scripts](docs/migration.md)
* [Troubleshooting guides](docs/troubleshooting/)
* [Contributing](CONTRIBUTING.md)
* [Security policy](SECURITY.md)
* [Roadmap](ROADMAP.md)
* [Release readiness audit v0.2.0](docs/audits/release-readiness-v0.2.0.md)

---

## Legal notice

These tools are meant for networks and systems that you are authorised to
test. They never scan a default range and never query a third party system
without an explicitly named target. Use them only within your own
infrastructure or with the written permission of the system owner.

## License

MIT - see [LICENSE](LICENSE).
