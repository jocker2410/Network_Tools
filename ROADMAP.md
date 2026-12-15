# Roadmap

The roadmap follows the layers of the OSI model, so that the coverage of the
toolkit is visible at a glance.

The phases describe the thematic order of the work. The version numbers follow
semantic versioning and are not bound to a phase: a release can contain
deliverables of several phases.

## Phase 1 - Foundation (0.1.0, released)

* Project structure, unified CLI entry point, logging, configuration, error
  handling, tests and CI.
* The bugs of the original scripts are fixed.

## Phase 2 - Core network diagnostics (0.2.0, released)

* [x] TLS certificate analyzer
* [x] HTTP diagnostics
* [x] TCP service availability monitor
* [x] DNS diagnostics
* [x] Interface analyzer
* [x] Subnet calculator
* [x] Unified JSON, CSV and HTML reporting

## Phase 3 - Enterprise troubleshooting (in progress)

* [x] Firewall connectivity tester
* [x] Proxy diagnostics
* [x] Network discovery and inventory
* [ ] Routing and traceroute analyzer
* [ ] MTU and path MTU analyzer
* [ ] Network snapshot and diff

The routing and MTU analysers close the gap in the network layer. They answer
the question that the firewall matrix raises most often: is the path blocked,
or does the path simply not exist?

## Phase 4 - Diagnostic automation (in progress)

* [x] Network health check
* [ ] PCAP analyzer (TCP retransmissions, RST, zero window, DNS errors)
* [ ] Report templates per scenario (acceptance report, incident report)
* [ ] REST API wrapper for the existing modules
* [ ] Ansible collection around the modules

The REST API is planned as a thin wrapper. The diagnostic logic stays in the
modules so that the CLI, the API and the automation agents use exactly the
same code.

## Phase 5 - Advanced network security

* [ ] NAC and 802.1X analyzer (EAPOL captures, RADIUS logs, EAP-TLS)
* [ ] VPN diagnostics (logs, split tunnelling, tunnel interfaces)
* [ ] DHCP diagnostics
* [ ] SNMP diagnostics
* [ ] LLDP and VLAN analyzer
* [ ] Syslog analyzer

## Phase 6 - Professional release

* [ ] Reproducible test laboratory
* [ ] Case studies for the documentation
* [ ] Installation packages for Windows, Linux and macOS
* [ ] Versioned GitHub releases
* [ ] Optional web interface
* [ ] Stable plugin interface

## Principles

* A tool is only added when it solves a problem that cannot be solved with an
  existing tool.
* Ten well developed, tested and documented tools are worth more than fifty
  simple scripts.
* Every tool has to produce a result that can be attached to a change ticket.
* An empty module for a future feature is not created in advance.
* A measurement is never published without the confidence level that belongs
  to it. An inconclusive result stays inconclusive until it is confirmed.
