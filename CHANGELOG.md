# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-15

The repository was restructured from a collection of standalone scripts into a
professional, installable troubleshooting toolkit.

### Added

- **Unified command line interface** (`nettools`) with a subcommand per tool:
  `tls`, `http`, `tcp`, `monitor`, `dns`, `proxy`, `interfaces`, `arp`,
  `discovery`, `firewall`, `subnet`, `diagnose`.
- **TLS certificate analyzer**: subject, issuer, SAN, chain validation,
  hostname verification, negotiated TLS version and cipher, SHA-256 and SPKI
  fingerprints, expiry thresholds, IPv4 and IPv6, custom CA bundles, CSV
  import, TLS version probing.
- **TCP service availability monitor**: multi host and multi port, concurrent
  measurement, classified errors (refused, timeout, DNS error, unreachable,
  reset), latency statistics, uptime history, state change events, webhook
  notification, baseline comparison.
- **HTTP diagnostic tool**: measures DNS resolution, TCP connection, TLS
  handshake, time to first byte and the response separately, redirect chain
  analysis, custom headers, proxy support, explicit timeouts.
- **Firewall connectivity tester**: release matrix from YAML or JSON, TCP and
  UDP checks, PASS / FAIL / UNKNOWN classification, HTML acceptance report.
- **Network health check**: layered workflow that stops at the first failing
  layer and separates the confirmed observation from the possible cause.
- **DNS diagnostics**, **proxy diagnostics**, **interface analyzer**,
  **neighbour monitor**, **network inventory** and **subnet calculator**.
- **Reporting layer** with JSON, CSV and a self contained HTML export.
- **Test suite** with unit tests and integration tests against local HTTP and
  TLS services; the suite never requires network access.
- **Continuous integration** with ruff, mypy and pytest on Ubuntu and Windows,
  dependency integrity check, build check and secret scanning.
- **Documentation**: architecture, installation and four troubleshooting
  guides.

### Changed

- All legacy scripts now delegate to the package instead of implementing their
  own logic, and all of them carry the file header.
- `SSL/SSL_Check.py` retrieves expired and otherwise invalid certificates
  instead of failing, and reports the expiry against UTC instead of the local
  system time.
- `Get_Web_Connection/get_conn_01.py` and `get_conn_02.py` were merged into a
  single HTTP diagnostic tool. Neither script queries a third party system
  without an explicit URL any more, and neither one needs the `keyboard`
  package.
- `Network_Monitor/nmap/ex01.py` to `ex04.py` now always persist the current
  inventory, so that disappeared and returning hosts are detected.
- `Use_Proxy/request_site.py` became an enterprise proxy diagnostic tool.
- `ARP_Scanner/arp_moni.py` detects disappeared hosts, keeps first and last
  seen timestamps and reports a corrupted state file instead of silently
  starting with an empty table.

### Security

- No hard coded target lists any more; every measurement requires an
  explicitly named target.
- Every network operation uses an explicit, configurable timeout.
- Sockets are closed on every path, including the error path.
- Proxy credentials are masked in every message and in every export.
- The nmap integration validates the scan profile and never builds a shell
  command from user input.

## [0.1.0] - 2024-03-24

- Initial repository with six standalone scripts: SSL check, online status,
  two web connection checks, an nmap scanner and a proxy request script.
