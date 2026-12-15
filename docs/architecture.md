# Architecture

This document explains how the toolkit is structured and why.

## Design principles

1. **One implementation, many entry points.**
   The logic lives in `src/network_tools/`. The command line interface, the
   reporting layer and the library API use the same modules, so a fix reaches
   every entry point at once. The script folders of the first releases were
   removed with version 0.2.0; [migration.md](migration.md) maps every old
   script to its new command.

2. **The business logic is separated from the interface.**
   Every module returns data structures. The CLI renders them, the reporting
   layer serialises them. The same module can therefore be used from a
   command line, from a REST API, from Ansible or from an automation agent
   without touching the diagnostic code.

3. **Measurements and interpretations are separate.**
   `CheckResult` carries a `status`, a `severity` and a `confidence`. The
   measurement ("the connection timed out") is always confirmed, the
   interpretation ("a firewall rule blocks the port") is at most likely.
   This is what makes the reports usable as evidence.

4. **Explicit targets only.**
   There is no default scan range and no implicit request to a third party
   system. Every measurement needs an explicitly named target, otherwise the
   tool refuses to run.

5. **No hidden global state.**
   Modules never print to stdout and never write files unless they are asked
   to. They return results and let the caller decide what to do with them.

## Layers

```
                     ┌──────────────────────────────┐
                     │          cli.py              │
                     │  argument parsing, rendering │
                     └───────────────┬──────────────┘
                                     │
              ┌──────────────────────┼──────────────────────┐
              │                      │                      │
   ┌──────────▼──────────┐ ┌─────────▼─────────┐ ┌──────────▼──────────┐
   │     diagnostics/    │ │      modules/     │ │      reporting/     │
   │    health_check     │ │  tls http tcp dns │ │  json csv html      │
   │  (orchestration)    │ │  proxy arp nmap…  │ │  (serialisation)    │
   └──────────┬──────────┘ └─────────┬─────────┘ └──────────▲──────────┘
              └──────────────────────┼──────────────────────┘
                                     │
                        ┌────────────▼─────────────┐
                        │           core/          │
                        │ exceptions models config  │
                        │ validation output logging │
                        └──────────────────────────┘
```

### `core/`

| Module | Responsibility |
|---|---|
| `exceptions.py` | Exception hierarchy with meaningful exit codes |
| `models.py` | `CheckResult`, `ToolResult`, `TargetSpec`, status and severity enums |
| `validation.py` | Host, port, URL and timeout validation, CSV target import |
| `config.py` | Thresholds, firewall matrices and monitor configurations |
| `output.py` | Terminal rendering with rich, with a plain text fallback |
| `logging.py` | Central logging configuration |
| `utils.py` | UTC clock, duration formatting, percentiles |

### `modules/`

Every module follows the same contract:

```python
def analyse_something(...) -> tuple[ModuleReport, ToolResult]:
    """Run the diagnosis and return the report and the common result."""
```

The report carries the module specific detail, the result carries the checks
that the CLI renders and the reporting layer exports.

| Module | Layer | Purpose |
|---|---|---|
| `tls.py` | Presentation | Certificate, chain, hostname, TLS version and cipher |
| `http.py` | Application | DNS, TCP, TLS, request and response in one run |
| `tcp.py` | Transport | Classified connection check and availability monitor |
| `dns.py` | Application | Records, CNAME chain, TTL, resolver comparison |
| `proxy.py` | Application | Direct versus proxied, TLS inspection, `NO_PROXY` |
| `interfaces.py` | Network | Interfaces, routes, DNS configuration, counters |
| `arp.py` | Data Link | Neighbour table, new devices, MAC changes |
| `discovery.py` | Data Link | Inventory with nmap, new and disappeared hosts |
| `firewall.py` | Network | Release matrix verification with PASS/FAIL/UNKNOWN |
| `subnet.py` | Network | Subnet arithmetic and subnetting |

### `diagnostics/`

`health_check.py` orchestrates the modules into a layered workflow. It runs
the local configuration, DNS, routing, gateway, TCP, TLS and HTTP steps in
order and stops at the first failing layer - because the layers above it
cannot work if the layer below fails.

### `reporting/`

`json_export.py`, `csv_export.py` and `html_export.py` turn a `ToolResult`
into a file. The HTML report is self contained, so it can be archived as
evidence without any external asset.

## Error handling and exit codes

| Exit code | Meaning |
|---|---|
| 0 | No finding, everything is as expected |
| 1 | At least one check reported a warning or an error |
| 2 | Usage or configuration error (invalid target, broken configuration) |
| 3 | The tool refuses to measure an unauthorised target |
| 4 | An optional dependency or external binary is missing |
| 5 | The target could not be reached at all |
| 6 | An operation exceeded its timeout budget |

## Extension guide

To add a new tool:

1. Create `src/network_tools/modules/<name>.py`.
2. Define a `<Name>Report` dataclass with a `to_dict()` method.
3. Implement `analyse_<name>(...) -> tuple[<Name>Report, ToolResult]`.
4. Add one `CheckResult` per finding and fill `result.summary`.
5. Register the command in `src/network_tools/cli.py`.
6. Add unit tests under `tests/unit/` and, if sockets are involved, an
   integration test under `tests/integration/`.
