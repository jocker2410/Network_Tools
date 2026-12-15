#   File:       cli.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""Unified command line interface of the toolkit.

All tools are reachable through one entry point::

    nettools tls firewall.example.com --port 443
    nettools http https://example.com
    nettools monitor --config targets.yaml
    nettools firewall --config rules.yaml
    nettools diagnose app.example.com --port 443
"""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import typer

from network_tools import __version__
from network_tools.core.exceptions import NetworkToolError
from network_tools.core.logging import setup_logging
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.output import Renderer

__all__ = ["app", "main"]

app = typer.Typer(
    name="nettools",
    help=(
        "Network Tools - professional, vendor agnostic network troubleshooting toolkit "
        "for network and security administrators."
    ),
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)


@dataclass(slots=True)
class GlobalOptions:
    """Options that apply to every subcommand."""

    verbose: bool = False
    quiet: bool = False
    no_color: bool = False
    log_file: str | None = None


def _renderer(ctx: typer.Context) -> Renderer:
    """Return a renderer configured with the global options."""
    options: GlobalOptions = ctx.obj
    return Renderer(color=not options.no_color, quiet=options.quiet)


def _emit(
    result: ToolResult | list[ToolResult],
    renderer: Renderer,
    json_path: str | None = None,
    csv_path: str | None = None,
    html_path: str | None = None,
) -> None:
    """Write the requested export formats and return the process exit code."""
    from network_tools.reporting import write_csv, write_html, write_json

    written: list[str] = []
    if json_path:
        written.append(str(write_json(result, json_path)))
    if csv_path:
        written.append(str(write_csv(result, csv_path)))
    if html_path:
        written.append(str(write_html(result, html_path, title="Network Tools Report")))
    for path in written:
        renderer.note(f"Report written to {path}")

    items = [result] if isinstance(result, ToolResult) else result
    failed = any(not item.ok for item in items)
    raise typer.Exit(code=1 if failed else 0)


def _print_result(result: ToolResult, renderer: Renderer) -> None:
    """Render a result with the shared check formatting."""
    for check in result.checks:
        renderer.check(check)


def _print_table(
    renderer: Renderer,
    columns: list[str],
    rows: list[list[Any]],
    title: str | None = None,
) -> None:
    """Render a table with optional row colouring."""
    styles: list[str | None] = []
    for row in rows:
        status = str(row[2]).lower() if len(row) > 2 else ""
        if status in ("open", "pass", "ok", "reachable"):
            styles.append("green")
        elif status in ("refused", "fail", "error", "timeout", "dns error"):
            styles.append("red")
        elif status in ("unknown", "warning", "warn", "filtered"):
            styles.append("yellow")
        else:
            styles.append(None)
    renderer.table(columns, rows, title=title, row_styles=styles)


# ----------------------------------------------------------------------
# global options
# ----------------------------------------------------------------------
@app.callback()
def callback(
    ctx: typer.Context,
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only print warnings and errors."),
    no_color: bool = typer.Option(False, "--no-color", help="Disable coloured output."),
    log_file: str = typer.Option(
        None,
        "--log-file",
        help="Write a detailed log file to this path.",
    ),
) -> None:
    """Network Tools - diagnose network and security problems from the command line."""
    setup_logging(verbose=verbose, quiet=quiet, log_file=log_file)
    ctx.obj = GlobalOptions(verbose=verbose, quiet=quiet, no_color=no_color, log_file=log_file)


# ----------------------------------------------------------------------
# tls
# ----------------------------------------------------------------------
@app.command()
def tls(
    ctx: typer.Context,
    host: str = typer.Argument(..., help="Hostname or IP address to analyse."),
    port: int = typer.Option(443, "--port", "-p", help="TCP port of the TLS service."),
    timeout: float = typer.Option(10.0, "--timeout", "-t", help="Timeout in seconds."),
    sni: str = typer.Option(None, "--sni", help="Override the SNI host name."),
    ca_file: str = typer.Option(
        None, "--ca-file", help="Custom CA bundle used to validate the certificate chain."
    ),
    warn_days: int = typer.Option(
        30, "--warn-days", help="Warn when the certificate expires soon."
    ),
    critical_days: int = typer.Option(
        7, "--critical-days", help="Report the expiry as critical from this point on."
    ),
    targets_file: str = typer.Option(
        None, "--targets-file", help="CSV file with multiple targets (host,port,name)."
    ),
    probe_versions: bool = typer.Option(
        True, "--probe-versions/--no-probe-versions", help="Test which TLS versions are accepted."
    ),
    probe_ciphers: bool = typer.Option(
        False, "--probe-ciphers", help="Test which cipher suites are accepted (slow)."
    ),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Analyse the TLS certificate and configuration of a target."""
    from network_tools.core.validation import parse_targets_csv
    from network_tools.modules.tls import analyze_tls

    renderer = _renderer(ctx)
    targets: list[tuple[str, int, str | None]]
    if targets_file:
        targets = [
            (target.host, target.port or port, target.sni or sni)
            for target in parse_targets_csv(targets_file)
        ]
    else:
        targets = [(host, port, sni)]

    results: list[ToolResult] = []
    for target_host, target_port, target_sni in targets:
        report, result = analyze_tls(
            target_host,
            port=target_port,
            timeout=timeout,
            sni=target_sni,
            ca_file=ca_file,
            warn_days=warn_days,
            critical_days=critical_days,
            probe_versions=probe_versions and len(targets) == 1,
            probe_ciphers=probe_ciphers,
        )
        renderer.banner(f"TLS Certificate Analyzer - {report.target}")
        fields = [
            ("Target", report.target),
            ("Protocol", report.protocol or "-"),
            ("Cipher", report.cipher or "-"),
            ("Issuer", report.issuer or "-"),
            ("Subject", report.subject or "-"),
            ("Hostname verification", _hostname_label(report)),
            ("Certificate chain", _chain_label(report)),
            ("Expiration", report.not_after.strftime("%Y-%m-%d") if report.not_after else "-"),
            ("Remaining validity", _remaining_label(report)),
            ("SHA-256 fingerprint", report.fingerprint_sha256 or "-"),
        ]
        if report.san:
            fields.append(("Subject alternative names", ", ".join(report.san[:8])))
        if report.supported_versions:
            fields.append(("Accepted TLS versions", ", ".join(report.supported_versions)))
        if report.unsupported_versions:
            fields.append(("Rejected TLS versions", ", ".join(report.unsupported_versions)))
        renderer.fields(fields)
        _print_result(result, renderer)
        renderer.summary(result)
        results.append(result)

    _emit(results, renderer, json_out, csv_out, html_out)


def _hostname_label(report: Any) -> str:
    """Return the hostname verification label for the report."""
    if report.hostname_match is None:
        return "not checked"
    return "PASS" if report.hostname_match else "FAIL"


def _chain_label(report: Any) -> str:
    """Return the chain validation label for the report."""
    if report.chain_ok is None:
        return "not checked"
    return "PASS" if report.chain_ok else "FAIL"


def _remaining_label(report: Any) -> str:
    """Return the remaining validity label for the report."""
    if report.remaining_days is None:
        return "-"
    from network_tools.core.utils import humanize_ttl

    remaining = report.remaining_days * 86400
    if remaining < 0:
        return f"expired {humanize_ttl(-remaining)} ago"
    return humanize_ttl(remaining)


# ----------------------------------------------------------------------
# http
# ----------------------------------------------------------------------
@app.command()
def http(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="URL to diagnose."),
    method: str = typer.Option("GET", "--method", "-X", help="HTTP method."),
    timeout: float = typer.Option(10.0, "--timeout", "-t", help="Timeout in seconds."),
    header: list[str] = typer.Option(
        None, "--header", "-H", help="Custom header, repeatable: -H 'Name: value'."
    ),
    proxy: str = typer.Option(None, "--proxy", help="Proxy URL for the request."),
    compare_direct: bool = typer.Option(
        True,
        "--compare-direct/--no-compare-direct",
        help="Also measure the direct path when a proxy is configured.",
    ),
    no_redirect: bool = typer.Option(False, "--no-redirect", help="Do not follow redirects."),
    insecure: bool = typer.Option(False, "--insecure", help="Do not verify the TLS certificate."),
    data: str = typer.Option(None, "--data", "-d", help="Request body for POST/PUT requests."),
    body_preview: int = typer.Option(
        0,
        "--body-preview",
        help="Show the first N characters of the response body. Disabled by default, "
        "a response body regularly contains confidential data.",
    ),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Walk through every phase of a web connection and measure it."""
    from network_tools.modules.http import HttpOptions, analyze_http

    renderer = _renderer(ctx)
    report, result = analyze_http(
        HttpOptions(
            url=url,
            method=method,
            timeout=timeout,
            headers=list(header or []),
            proxy=proxy,
            compare_direct=compare_direct,
            follow_redirects=not no_redirect,
            verify_tls=not insecure,
            body=data,
            body_preview=body_preview,
        )
    )
    renderer.banner(f"HTTP connection diagnosis - {report.url}")
    for measurement in (report.direct, report.proxied):
        if measurement is None:
            continue
        if measurement.mode != "direct":
            renderer.info(f"Request path: {measurement.mode}")
        for phase in measurement.phases:
            renderer.phase(phase.name, phase.status, phase.detail)
        if measurement.redirect_chain:
            renderer.info("Redirect chain:")
            for hop in measurement.redirect_chain:
                renderer.note(f"  {hop['status']} {hop['from']} -> {hop['to']}")
    if report.direct is not None and report.proxied is not None:
        renderer.fields([(key, str(value)) for key, value in report.comparison.items()])
    _print_result(result, renderer)
    renderer.summary(result)
    _emit(result, renderer, json_out, csv_out, html_out)


# ----------------------------------------------------------------------
# tcp
# ----------------------------------------------------------------------
@app.command()
def tcp(
    ctx: typer.Context,
    host: str = typer.Argument(..., help="Hostname or IP address."),
    port: int = typer.Option(..., "--port", "-p", help="TCP port."),
    timeout: float = typer.Option(5.0, "--timeout", "-t", help="Timeout in seconds."),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Check a single TCP service and classify the result."""
    from network_tools.modules.tcp import build_tcp_result, check_tcp

    renderer = _renderer(ctx)
    outcome = check_tcp(host, port, timeout=timeout)
    renderer.banner(f"TCP connection check - {outcome.endpoint}")
    renderer.fields(
        [
            ("Target", outcome.endpoint),
            ("Status", outcome.status.label),
            ("Latency", f"{outcome.latency_ms:.2f} ms" if outcome.latency_ms else "-"),
            ("Resolved address", outcome.resolved_ip or "-"),
            ("Error", outcome.error or "-"),
        ]
    )
    result = build_tcp_result(outcome)
    _print_result(result, renderer)
    renderer.summary(result)
    _emit(result, renderer, json_out, csv_out, html_out)


# ----------------------------------------------------------------------
# monitor
# ----------------------------------------------------------------------
@app.command()
def monitor(
    ctx: typer.Context,
    config: str = typer.Option(None, "--config", "-c", help="YAML/JSON target configuration."),
    host: list[str] = typer.Option(None, "--host", "-H", help="Target as host:port, repeatable."),
    interval: float = typer.Option(60.0, "--interval", "-i", help="Seconds between cycles."),
    timeout: float = typer.Option(5.0, "--timeout", "-t", help="Timeout per connection attempt."),
    once: bool = typer.Option(False, "--once", help="Run a single measurement cycle."),
    iterations: int = typer.Option(
        0, "--iterations", help="Stop after this many cycles (0 = run until interrupted)."
    ),
    state_file: str = typer.Option(
        "monitor_state.json", "--state-file", help="File used to persist the uptime history."
    ),
    webhook: str | None = typer.Option(
        None, "--webhook", help="Webhook called on every state change."
    ),
    baseline: str = typer.Option(
        None, "--baseline", help="Baseline JSON file to compare the current state against."
    ),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Monitor the availability of several services over time."""
    from network_tools.core.config import load_monitor_config
    from network_tools.modules.tcp import ServiceMonitor

    renderer = _renderer(ctx)
    targets: list[tuple[str, int, str | None]] = []
    if config:
        monitor_config = load_monitor_config(config)
        targets = [(target.host, target.port, target.name) for target in monitor_config.targets]
        interval = monitor_config.interval if interval == 60.0 else interval
        timeout = monitor_config.timeout if timeout == 5.0 else timeout
        webhook = webhook or monitor_config.webhook
    for entry in host or []:
        if ":" not in entry:
            renderer.error(f"'{entry}' is not a valid target, use host:port.")
            raise typer.Exit(code=2)
        target_host, _, target_port = entry.rpartition(":")
        targets.append((target_host, int(target_port), None))

    if not targets:
        renderer.error("No targets specified. Use --config or --host host:port.")
        raise typer.Exit(code=2)

    service_monitor = ServiceMonitor(
        targets=targets,
        interval=interval,
        timeout=timeout,
        state_file=state_file,
        webhook=webhook,
    )
    states = service_monitor.check_once()
    result = service_monitor.build_result(states)

    if not once and iterations != 1:
        import time

        cycle = 0
        try:
            while iterations <= 0 or cycle < iterations:
                cycle += 1
                states = service_monitor.check_once()
                result = service_monitor.build_result(states)
                _render_monitor(renderer, states)
                if iterations <= 0 or cycle < iterations:
                    time.sleep(interval)
        except KeyboardInterrupt:
            renderer.info("Monitor stopped.")

    _render_monitor(renderer, service_monitor.states.values())
    if baseline:
        _compare_baseline(renderer, service_monitor, baseline)
    _emit(result, renderer, json_out, csv_out, html_out)


def _render_monitor(renderer: Renderer, states: Any) -> None:
    """Render the monitor table."""
    rows = []
    for state in states:
        latency = f"{state.latency_avg:.1f} ms" if state.latency_avg else "-"
        rows.append([state.endpoint, state.port, state.status.replace("_", " ").upper(), latency])
    renderer.table(["Target", "Port", "Status", "RTT"], rows)
    reachable = sum(1 for state in states if state.status == "open")
    failures = len(states) - reachable
    renderer.note(f"{len(states)} services checked - {reachable} reachable - {failures} failures")


def _compare_baseline(renderer: Renderer, monitor: Any, baseline_path: str) -> None:
    """Compare the current state against a stored baseline."""
    import json

    path = Path(baseline_path)
    if not path.is_file():
        renderer.error(f"Baseline file '{path}' does not exist.")
        return
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        renderer.error(f"Baseline file '{path}' could not be read: {exc}")
        return
    entries = document.get("targets", document) if isinstance(document, dict) else {}
    differences: list[str] = []
    for (host, port), state in monitor.states.items():
        key = f"{host}:{port}"
        expected = entries.get(key) if isinstance(entries, dict) else None
        if expected is None:
            differences.append(f"{key}: not present in the baseline")
        elif isinstance(expected, dict) and expected.get("status") != state.status:
            differences.append(
                f"{key}: baseline {expected.get('status')} -> current {state.status}"
            )
        elif isinstance(expected, str) and expected != state.status:
            differences.append(f"{key}: baseline {expected} -> current {state.status}")
    if differences:
        renderer.warn("Differences against the baseline:")
        for difference in differences:
            renderer.note(f"  {difference}")
    else:
        renderer.success("No differences against the baseline.")


# ----------------------------------------------------------------------
# firewall
# ----------------------------------------------------------------------
@app.command()
def firewall(
    ctx: typer.Context,
    config: str = typer.Option(..., "--config", "-c", help="YAML/JSON release matrix."),
    timeout: float = typer.Option(5.0, "--timeout", "-t", help="Timeout per connection attempt."),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Verify a firewall release matrix against the real network."""
    from network_tools.core.config import load_firewall_matrix
    from network_tools.modules.firewall import run_firewall_matrix

    renderer = _renderer(ctx)
    matrix = load_firewall_matrix(config)
    report, result = run_firewall_matrix(matrix, timeout=timeout)

    renderer.banner(f"Firewall change verification - {report.project}")
    rows = [
        [
            outcome.name,
            outcome.expected.upper(),
            outcome.actual.upper(),
            outcome.result.label,
        ]
        for outcome in report.outcomes
    ]
    _print_table(renderer, ["Service", "Expected", "Actual", "Result"], rows)
    renderer.note(
        f"{len(report.outcomes)} checks - {len(report.passed)} passed - "
        f"{len(report.failed)} failed - {len(report.unknown)} inconclusive"
    )
    for outcome in report.outcomes:
        if outcome.result.label != "PASS" and outcome.recommendation:
            renderer.note(f"  {outcome.name}: {outcome.recommendation}")
    _emit(result, renderer, json_out, csv_out, html_out)


# ----------------------------------------------------------------------
# diagnose
# ----------------------------------------------------------------------
@app.command()
def diagnose(
    ctx: typer.Context,
    host: str = typer.Argument(..., help="Hostname or IP address to diagnose."),
    port: int = typer.Option(443, "--port", "-p", help="TCP port of the service."),
    timeout: float = typer.Option(10.0, "--timeout", "-t", help="Timeout per measurement."),
    url: str = typer.Option(None, "--url", help="URL for the application check."),
    no_stop: bool = typer.Option(
        False, "--no-stop", help="Continue the workflow after a failing layer."
    ),
    tls: bool | None = typer.Option(
        None,
        "--tls/--no-tls",
        help="Run or skip the TLS validation. By default the layer is selected "
        "automatically, independent of the port number.",
    ),
    http: bool | None = typer.Option(
        None,
        "--http/--no-http",
        help="Run or skip the HTTP application check. By default it is selected automatically.",
    ),
    gateway_probes: bool = typer.Option(
        False,
        "--gateway-probes",
        help="Additionally probe the management ports of the default gateway. "
        "The probes cost several seconds and are not conclusive.",
    ),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Run the complete troubleshooting workflow against a target."""
    from network_tools.diagnostics.health_check import run_health_check

    renderer = _renderer(ctx)
    report, result = run_health_check(
        host,
        port=port,
        timeout=timeout,
        url=url,
        stop_on_error=not no_stop,
        check_tls=tls,
        check_http=http,
        gateway_probes=gateway_probes,
    )
    renderer.banner(f"Network health check - {report.target}")
    for step in report.steps:
        renderer.phase(step.name, step.status, step.detail)
        if step.error:
            renderer.note(f"      {step.error}")
        if step.cause:
            renderer.note(f"      Possible cause: {step.cause}")
    if report.failed_step:
        renderer.error(f"First failing layer: {report.failed_step.name}")
    else:
        renderer.success("All inspected layers answered as expected.")
    _emit(result, renderer, json_out, csv_out, html_out)


# ----------------------------------------------------------------------
# dns / subnet / interfaces / arp / discovery / proxy
# ----------------------------------------------------------------------
@app.command()
def dns(
    ctx: typer.Context,
    hostname: str = typer.Argument(..., help="Hostname to resolve."),
    record: list[str] = typer.Option(
        None, "--record", "-t", help="Record type to query, repeatable (A, AAAA, MX, ...)."
    ),
    server: list[str] = typer.Option(
        None, "--server", "-s", help="DNS server to query, repeatable."
    ),
    timeout: float = typer.Option(5.0, "--timeout", help="Timeout per query in seconds."),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Resolve a name and analyse the DNS answer."""
    from network_tools.modules.dns import analyze_dns

    renderer = _renderer(ctx)
    report, result = analyze_dns(
        hostname,
        record_types=list(record) if record else None,
        servers=list(server) if server else None,
        timeout=timeout,
    )
    renderer.banner(f"DNS diagnostics - {report.hostname}")
    renderer.fields(
        [
            ("Hostname", report.hostname),
            ("Resolved addresses", ", ".join(report.resolved_addresses) or "-"),
            ("CNAME chain", " -> ".join(report.cname_chain) or "-"),
            ("TTL", str(report.ttl) if report.ttl is not None else "-"),
            ("Servers", ", ".join(report.servers) or "system resolver"),
        ]
    )
    _print_result(result, renderer)
    renderer.summary(result)
    _emit(result, renderer, json_out, csv_out, html_out)


@app.command()
def subnet(
    ctx: typer.Context,
    cidr: str = typer.Argument(..., help="Network in CIDR notation, e.g. 192.0.2.0/24."),
    split: int = typer.Option(None, "--split", help="Split the network into N subnets."),
    host: str = typer.Option(None, "--host", help="Host address to analyse inside the network."),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Calculate network parameters and split subnets."""
    from network_tools.modules.subnet import analyze_subnet

    renderer = _renderer(ctx)
    report, result = analyze_subnet(cidr, split_into=split, host=host)
    renderer.banner(f"Subnet calculator - {report.cidr}")
    renderer.fields(
        [
            ("Network", report.network),
            ("Broadcast", report.broadcast),
            ("Netmask", report.netmask),
            ("Wildcard mask", report.wildcard_mask),
            ("Prefix length", str(report.prefix_length)),
            ("Usable hosts", str(report.usable_hosts)),
            ("First host", report.first_host),
            ("Last host", report.last_host),
        ]
    )
    if report.subnets:
        rows = [
            [
                entry["cidr"],
                entry["network"],
                entry["broadcast"],
                entry["usable_hosts"],
            ]
            for entry in report.subnets
        ]
        renderer.table(["Subnet", "Network", "Broadcast", "Hosts"], rows)
    _print_result(result, renderer)
    _emit(result, renderer, json_out, csv_out, html_out)


@app.command()
def interfaces(
    ctx: typer.Context,
    counters: bool = typer.Option(True, "--counters/--no-counters", help="Collect counters."),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Show the local interfaces, routes and DNS configuration."""
    from network_tools.modules.interfaces import analyze_interfaces

    renderer = _renderer(ctx)
    report, result = analyze_interfaces(include_counters=counters)
    renderer.banner(f"Network interface analyzer - {report.hostname}")
    rows = []
    for interface in report.interfaces:
        addresses = ", ".join(
            str(entry.get("address")) for entry in interface.addresses if entry.get("address")
        )
        rows.append(
            [
                interface.name,
                interface.mac or "-",
                addresses or "-",
                interface.mtu or "-",
                interface.speed_mbps or "-",
                "up" if interface.is_up else "down",
            ]
        )
    renderer.table(
        ["Interface", "MAC", "Addresses", "MTU", "Mbit/s", "State"],
        rows,
    )
    renderer.fields(
        [
            ("Default gateway", report.default_gateway or "-"),
            ("DNS servers", ", ".join(report.dns_servers) or "-"),
            ("Routes", str(len(report.routes))),
        ]
    )
    _print_result(result, renderer)
    renderer.summary(result)
    _emit(result, renderer, json_out, csv_out, html_out)


@app.command()
def arp(
    ctx: typer.Context,
    state_file: str = typer.Option(
        None, "--state-file", help="JSON file used to persist first/last seen information."
    ),
    no_persist: bool = typer.Option(False, "--no-persist", help="Do not write the state file."),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Show the neighbour table and detect new or changed devices."""
    from network_tools.modules.arp import analyze_neighbors

    renderer = _renderer(ctx)
    report, result = analyze_neighbors(
        state_file=state_file,
        persist=not no_persist,
    )
    renderer.banner("ARP / neighbour monitor")
    rows = [
        [entry.ip, entry.mac, entry.interface, entry.state or "-", entry.hostname or "-"]
        for entry in report.entries
    ]
    renderer.table(["IP address", "MAC", "Interface", "State", "Hostname"], rows)
    _print_result(result, renderer)
    renderer.summary(result)
    _emit(result, renderer, json_out, csv_out, html_out)


@app.command()
def discovery(
    ctx: typer.Context,
    target: list[str] = typer.Option(
        None, "--target", "-t", help="Network range to scan, repeatable. Explicitly required."
    ),
    profile: str = typer.Option("fast", "--profile", help="fast, normal, detailed or services."),
    state_file: str = typer.Option(
        None, "--state-file", help="JSON file used to persist the inventory."
    ),
    services: bool = typer.Option(False, "--services", help="Detect services and versions."),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Build a network inventory and detect new or disappeared hosts."""
    from network_tools.modules.discovery import analyze_discovery

    renderer = _renderer(ctx)
    if not target:
        renderer.error(
            "No target specified. Pass one or more authorised ranges, "
            "for example: nettools discovery --target 192.0.2.0/24"
        )
        raise typer.Exit(code=2)
    report, result = analyze_discovery(
        list(target),
        profile=profile,
        state_file=state_file,
        detect_services=services,
    )
    renderer.banner(f"Network discovery - {', '.join(report.targets)}")
    rows = [
        [
            host.ip,
            host.mac or "-",
            host.hostname or "-",
            host.vendor or "-",
            str(len(host.services)),
        ]
        for host in report.hosts
    ]
    renderer.table(["IP address", "MAC", "Hostname", "Vendor", "Services"], rows)
    for message in report.errors:
        renderer.error(message)
    _print_result(result, renderer)
    renderer.summary(result)
    _emit(result, renderer, json_out, csv_out, html_out)


@app.command()
def proxy(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="Target URL."),
    proxy_url: str = typer.Option(None, "--proxy", help="Proxy URL, e.g. http://proxy:3128."),
    no_direct: bool = typer.Option(False, "--no-direct", help="Skip the direct connection test."),
    timeout: float = typer.Option(10.0, "--timeout", "-t", help="Timeout in seconds."),
    method: str = typer.Option("GET", "--method", "-X", help="HTTP method."),
    header: list[str] = typer.Option(None, "--header", "-H", help="Custom header, repeatable."),
    insecure: bool = typer.Option(False, "--insecure", help="Do not verify TLS certificates."),
    json_out: str = typer.Option(None, "--json", help="Write the result as JSON to this file."),
    csv_out: str = typer.Option(None, "--csv", help="Write the result as CSV to this file."),
    html_out: str = typer.Option(None, "--html", help="Write the result as HTML to this file."),
) -> None:
    """Diagnose an enterprise proxy and compare direct against proxied requests."""
    from network_tools.modules.proxy import analyze_proxy

    renderer = _renderer(ctx)
    report, result = analyze_proxy(
        url,
        proxy=proxy_url,
        compare_direct=not no_direct,
        timeout=timeout,
        method=method,
        headers=list(header or []),
        verify_tls=not insecure,
    )
    renderer.banner(f"Proxy diagnostics - {report.url}")
    for observation in (report.direct, report.proxied):
        if observation is None:
            continue
        renderer.info(f"{observation.mode}:")
        renderer.fields(
            [
                ("Status", str(observation.status_code or "-")),
                ("Elapsed", f"{observation.elapsed_ms:.1f} ms" if observation.elapsed_ms else "-"),
                ("Server", observation.server or "-"),
                ("TLS", observation.tls_version or "-"),
                ("Issuer", observation.issuer or "-"),
                ("Error", observation.error or "-"),
            ]
        )
    if report.comparison:
        renderer.fields([(key, str(value)) for key, value in report.comparison.items()])
    _print_result(result, renderer)
    renderer.summary(result)
    _emit(result, renderer, json_out, csv_out, html_out)


# ----------------------------------------------------------------------
# version
# ----------------------------------------------------------------------
@app.command()
def version(
    ctx: typer.Context,
    json_out: str = typer.Option(None, "--json", help="Write the version information as JSON."),
    csv_out: str = typer.Option(None, "--csv", help="Write the version information as CSV."),
    html_out: str = typer.Option(None, "--html", help="Write the version information as HTML."),
) -> None:
    """Show the version and the environment of the toolkit."""
    information = {
        "version": __version__,
        "package": "network-tools",
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "executable": sys.executable,
    }

    result = ToolResult(tool="version", target="nettools")
    result.data = dict(information)
    result.summary = dict(information)
    result.add(
        CheckResult(
            name="Version",
            status=Status.OK,
            severity=Severity.OK,
            message=(
                f"nettools {__version__} on Python {information['python_version']} "
                f"({information['platform']})."
            ),
            confidence=Confidence.CONFIRMED,
            details=dict(information),
        )
    )

    typer.echo(f"nettools {__version__}")
    typer.echo(f"Python {information['python_version']} on {information['platform']}")
    _emit(result, _renderer(ctx), json_out, csv_out, html_out)


def main() -> None:
    """Entry point of the console script."""
    try:
        app()
    except NetworkToolError as exc:
        typer.secho(f"[ERROR] {exc}", fg=typer.colors.RED, err=True)
        raise SystemExit(exc.exit_code) from exc
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        typer.secho("\nAborted.", fg=typer.colors.YELLOW, err=True)
        raise SystemExit(130) from None


if __name__ == "__main__":  # pragma: no cover
    main()
