#   File:       tcp.py
#   Created by: jocker2410
#   Created:    2026/12/15 09:25:17 by jocker2410
#   Updated:    2026/12/15 09:25:17 by jocker2410

"""TCP connectivity check and service availability monitor.

The module answers two different questions:

* ``check_tcp`` performs a single, classified connection attempt.
* :class:`ServiceMonitor` watches a set of services over time, tracks uptime
  and downtime, records every state change and can notify a webhook.

A refused connection, a timeout and a DNS failure are different faults with
different causes, therefore they are reported separately instead of being
collapsed into a single "offline" state.
"""

from __future__ import annotations

import asyncio
import errno
import json
import socket
import statistics
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from network_tools.core.logging import get_logger
from network_tools.core.models import CheckResult, Confidence, Severity, Status, ToolResult
from network_tools.core.utils import utc_now

__all__ = [
    "ConnectionStatus",
    "MonitorTargetState",
    "ServiceMonitor",
    "TcpCheckResult",
    "check_tcp",
    "check_tcp_many",
]

LOGGER = get_logger(__name__)


class ConnectionStatus(StrEnum):
    """Outcome of a TCP connection attempt."""

    OPEN = "open"
    REFUSED = "refused"
    TIMEOUT = "timeout"
    DNS_ERROR = "dns_error"
    UNREACHABLE = "unreachable"
    RESET = "reset"
    ERROR = "error"

    @property
    def label(self) -> str:
        """Return the upper case label used in the terminal output."""
        return {
            ConnectionStatus.OPEN: "OPEN",
            ConnectionStatus.REFUSED: "REFUSED",
            ConnectionStatus.TIMEOUT: "TIMEOUT",
            ConnectionStatus.DNS_ERROR: "DNS ERROR",
            ConnectionStatus.UNREACHABLE: "UNREACHABLE",
            ConnectionStatus.RESET: "RESET",
            ConnectionStatus.ERROR: "ERROR",
        }[self]

    @property
    def reachable(self) -> bool:
        """Return ``True`` when the connection was established."""
        return self is ConnectionStatus.OPEN


@dataclass(slots=True)
class TcpCheckResult:
    """Result of a single TCP connection attempt."""

    host: str
    port: int
    status: ConnectionStatus = ConnectionStatus.ERROR
    latency_ms: float | None = None
    resolved_ip: str | None = None
    error: str | None = None
    error_type: str | None = None
    timestamp: datetime = field(default_factory=utc_now)

    @property
    def endpoint(self) -> str:
        """Return ``host:port``."""
        return f"{self.host}:{self.port}"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "host": self.host,
            "port": self.port,
            "status": self.status.value,
            "latency_ms": None if self.latency_ms is None else round(self.latency_ms, 3),
            "resolved_ip": self.resolved_ip,
            "error": self.error,
            "error_type": self.error_type,
            "timestamp": self.timestamp.isoformat(),
        }


def _classify_os_error(exc: OSError) -> tuple[ConnectionStatus, str, str]:
    """Map an :class:`OSError` to a status, an error type and a message."""
    if isinstance(exc, socket.gaierror):
        return (
            ConnectionStatus.DNS_ERROR,
            "dns_error",
            f"Name resolution failed: {exc.strerror or exc}",
        )
    if isinstance(exc, ConnectionRefusedError):
        return (
            ConnectionStatus.REFUSED,
            "connection_refused",
            "The host answered but actively refused the connection "
            "(no service or blocked by policy).",
        )
    if isinstance(exc, ConnectionResetError):
        return (
            ConnectionStatus.RESET,
            "connection_reset",
            "The connection was reset by the peer during the handshake.",
        )
    if exc.errno == errno.EHOSTUNREACH:
        return (
            ConnectionStatus.UNREACHABLE,
            "host_unreachable",
            "No route to the host (EHOSTUNREACH).",
        )
    if exc.errno == errno.ENETUNREACH:
        return (
            ConnectionStatus.UNREACHABLE,
            "network_unreachable",
            "The network is unreachable (ENETUNREACH).",
        )
    if exc.errno == errno.ETIMEDOUT:
        return (
            ConnectionStatus.TIMEOUT,
            "timeout",
            "The connection attempt timed out.",
        )
    if exc.errno == errno.EACCES:
        return (
            ConnectionStatus.ERROR,
            "access_denied",
            "A local firewall or security product blocked the attempt (EACCES).",
        )
    return (
        ConnectionStatus.ERROR,
        "socket_error",
        f"Connection failed: {exc.strerror or exc}",
    )


def check_tcp(host: str, port: int, timeout: float = 5.0) -> TcpCheckResult:
    """Perform a single TCP connection attempt and classify the outcome.

    The socket is always closed, including on the error path.
    """
    result = TcpCheckResult(host=host, port=port)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        result.status = ConnectionStatus.DNS_ERROR
        result.error_type = "dns_error"
        result.error = f"Name resolution failed: {exc.strerror or exc}"
        return result

    result.resolved_ip = str(infos[0][4][0]) if infos else None
    started = utc_now()
    connection = socket.socket(infos[0][0], socket.SOCK_STREAM)
    try:
        connection.settimeout(timeout)
        connection.connect((host, port))
        result.status = ConnectionStatus.OPEN
        result.latency_ms = (utc_now() - started).total_seconds() * 1000
    except TimeoutError:
        result.status = ConnectionStatus.TIMEOUT
        result.error_type = "timeout"
        result.error = f"No answer within {timeout:g}s."
    except OSError as exc:
        status, error_type, message = _classify_os_error(exc)
        result.status = status
        result.error_type = error_type
        result.error = message
    finally:
        try:
            connection.close()
        except OSError:  # pragma: no cover - defensive
            pass
    return result


async def _check_tcp_async(host: str, port: int, timeout: float) -> TcpCheckResult:
    """Asynchronous counterpart of :func:`check_tcp`."""
    result = TcpCheckResult(host=host, port=port)
    started = utc_now()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
    except TimeoutError:
        result.status = ConnectionStatus.TIMEOUT
        result.error_type = "timeout"
        result.error = f"No answer within {timeout:g}s."
        return result
    except socket.gaierror as exc:
        result.status = ConnectionStatus.DNS_ERROR
        result.error_type = "dns_error"
        result.error = f"Name resolution failed: {exc.strerror or exc}"
        return result
    except OSError as exc:
        status, error_type, message = _classify_os_error(exc)
        result.status = status
        result.error_type = error_type
        result.error = message
        return result

    result.status = ConnectionStatus.OPEN
    result.latency_ms = (utc_now() - started).total_seconds() * 1000
    try:
        result.resolved_ip = writer.get_extra_info("sockname")[0]
    except (OSError, IndexError, TypeError):  # pragma: no cover - defensive
        pass
    writer.close()
    try:
        await writer.wait_closed()
    except (OSError, ConnectionError):  # pragma: no cover - defensive
        pass
    return result


def check_tcp_many(
    targets: list[tuple[str, int]],
    timeout: float = 5.0,
    concurrency: int = 50,
) -> list[TcpCheckResult]:
    """Check several targets concurrently and return the results."""
    if not targets:
        return []

    async def _run() -> list[TcpCheckResult]:
        semaphore = asyncio.Semaphore(max(1, concurrency))

        async def _guarded(host: str, port: int) -> TcpCheckResult:
            async with semaphore:
                return await _check_tcp_async(host, port, timeout)

        return list(await asyncio.gather(*(_guarded(host, port) for host, port in targets)))

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_run())
    # Already inside a running loop: run in a dedicated thread.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, _run()).result()


@dataclass(slots=True)
class MonitorTargetState:
    """Persistent state of one monitored service."""

    name: str
    host: str
    port: int
    status: str = "unknown"
    previous_status: str | None = None
    last_change: datetime = field(default_factory=utc_now)
    last_seen: datetime | None = None
    downtime_since: datetime | None = None
    total_checks: int = 0
    successful_checks: int = 0
    latencies: list[float] = field(default_factory=list)
    last_error: str | None = None

    @property
    def endpoint(self) -> str:
        """Return ``name`` if set, otherwise ``host:port``."""
        return self.name or f"{self.host}:{self.port}"

    @property
    def uptime_percent(self) -> float:
        """Return the availability in percent."""
        if not self.total_checks:
            return 0.0
        return round(self.successful_checks / self.total_checks * 100, 3)

    @property
    def latency_avg(self) -> float | None:
        """Return the average latency in milliseconds."""
        if not self.latencies:
            return None
        return round(statistics.fmean(self.latencies), 3)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON serialisable representation."""
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "status": self.status,
            "previous_status": self.previous_status,
            "last_change": self.last_change.isoformat(),
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "downtime_since": self.downtime_since.isoformat() if self.downtime_since else None,
            "total_checks": self.total_checks,
            "successful_checks": self.successful_checks,
            "uptime_percent": self.uptime_percent,
            "latency_avg_ms": self.latency_avg,
            "last_error": self.last_error,
        }


class ServiceMonitor:
    """Monitor the availability of a set of TCP services."""

    def __init__(
        self,
        targets: list[tuple[str, int, str | None]],
        interval: float = 60.0,
        timeout: float = 5.0,
        state_file: str | Path | None = None,
        webhook: str | None = None,
    ) -> None:
        """Create a monitor for the given targets.

        Parameters
        ----------
        targets:
            Tuples of host, port and an optional display name.
        interval:
            Seconds between two measurement cycles.
        timeout:
            Timeout for a single connection attempt.
        state_file:
            File used to persist the uptime history.
        webhook:
            URL that is called on every state change.
        """
        self.targets = targets
        self.interval = interval
        self.timeout = timeout
        self.state_file = Path(state_file) if state_file else None
        self.webhook = webhook
        self.states: dict[tuple[str, int], MonitorTargetState] = {}
        self.events: list[dict[str, Any]] = []
        self._load_state()

    # ------------------------------------------------------------------
    def _load_state(self) -> None:
        """Load a previously persisted state, if one exists."""
        if not self.state_file or not self.state_file.is_file():
            return
        try:
            document = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            LOGGER.warning("State file %s could not be read: %s", self.state_file, exc)
            return
        entries = document.get("targets", {}) if isinstance(document, dict) else {}
        if not isinstance(entries, dict):
            return
        for key, payload in entries.items():
            try:
                host, _, port = key.rpartition(":")
                state = MonitorTargetState(
                    name=str(payload.get("name") or host),
                    host=host,
                    port=int(port),
                    status=str(payload.get("status", ConnectionStatus.ERROR.value)),
                    previous_status=payload.get("previous_status"),
                    total_checks=int(payload.get("total_checks", 0)),
                    successful_checks=int(payload.get("successful_checks", 0)),
                    last_error=payload.get("last_error"),
                )
                if payload.get("last_change"):
                    state.last_change = datetime.fromisoformat(payload["last_change"])
                if payload.get("last_seen"):
                    state.last_seen = datetime.fromisoformat(payload["last_seen"])
                if payload.get("downtime_since"):
                    state.downtime_since = datetime.fromisoformat(payload["downtime_since"])
                self.states[(state.host, state.port)] = state
            except (KeyError, TypeError, ValueError):
                LOGGER.warning("Skipping malformed state entry '%s'", key)

    def _save_state(self) -> None:
        """Persist the current state atomically."""
        if not self.state_file:
            return
        payload = {
            "updated_at": utc_now().isoformat(),
            "targets": {
                f"{state.host}:{state.port}": state.to_dict() for state in self.states.values()
            },
        }
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_file.with_suffix(self.state_file.suffix + ".tmp")
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        temporary.replace(self.state_file)

    # ------------------------------------------------------------------
    def check_once(self) -> list[MonitorTargetState]:
        """Run one measurement cycle over all targets."""
        results = check_tcp_many(
            [(host, port) for host, port, _ in self.targets],
            timeout=self.timeout,
        )
        states: list[MonitorTargetState] = []
        for (host, port, name), result in zip(self.targets, results, strict=True):
            state = self.states.get((host, port))
            known = state is not None
            if state is None:
                state = MonitorTargetState(name=name or f"{host}:{port}", host=host, port=port)
                self.states[(host, port)] = state
            previous = state.status if known else None
            state.total_checks += 1
            state.previous_status = previous
            state.status = result.status.value
            state.last_error = result.error
            if result.status is ConnectionStatus.OPEN:
                state.successful_checks += 1
                state.last_seen = utc_now()
                state.downtime_since = None
                if result.latency_ms is not None:
                    state.latencies.append(round(result.latency_ms, 3))
                    state.latencies = state.latencies[-500:]
            else:
                if state.downtime_since is None:
                    state.downtime_since = utc_now()
            if previous != state.status:
                state.last_change = utc_now()
                event = {
                    "timestamp": state.last_change.isoformat(),
                    "target": state.endpoint,
                    "from": previous,
                    "to": state.status,
                    "message": result.error or "Service is reachable.",
                }
                self.events.append(event)
                LOGGER.info(
                    "%s: %s",
                    state.endpoint,
                    f"{previous} -> {state.status}" if previous else "initial",
                )
                self._notify(event)
            states.append(state)
        self._save_state()
        return states

    def _notify(self, event: dict[str, Any]) -> None:
        """Send a state change to the configured webhook."""
        if not self.webhook:
            return
        try:
            import httpx

            httpx.post(self.webhook, json=event, timeout=10.0)
        except Exception as exc:
            LOGGER.warning("Webhook notification failed: %s", exc)

    # ------------------------------------------------------------------
    def build_result(self, states: list[MonitorTargetState]) -> ToolResult:
        """Convert the current states into the common result envelope."""
        result = ToolResult(tool="monitor", target=f"{len(states)} services")
        reachable = sum(1 for state in states if state.status == ConnectionStatus.OPEN.value)
        failures = len(states) - reachable
        for state in states:
            ok = state.status == ConnectionStatus.OPEN.value
            status = Status.OK if ok else Status.ERROR
            severity = Severity.OK if ok else Severity.ERROR
            message = (
                f"{state.endpoint} is reachable"
                if ok
                else f"{state.endpoint} is not reachable ({state.status.replace('_', ' ').upper()})"
            )
            details = {
                "status": state.status,
                "uptime_percent": state.uptime_percent,
                "total_checks": state.total_checks,
                "last_error": state.last_error,
                "latency_avg_ms": state.latency_avg,
            }
            recommendation = None
            confidence = Confidence.CONFIRMED
            if not ok:
                recommendation = _recommendation(state.status)
                confidence = Confidence.LIKELY
            result.add(
                CheckResult(
                    name=state.endpoint,
                    status=status,
                    severity=severity,
                    message=message,
                    details=details,
                    recommendation=recommendation,
                    confidence=confidence,
                )
            )
        result.data = {
            "services": [state.to_dict() for state in states],
            "events": self.events,
            "reachable": reachable,
            "failures": failures,
        }
        result.summary = {
            "checked": len(states),
            "reachable": reachable,
            "failures": failures,
            "uptime_percent": round(reachable / len(states) * 100, 2) if states else 0.0,
        }
        return result


def _recommendation(status: str) -> str:
    """Return a fault specific recommendation for a failed service."""
    return {
        ConnectionStatus.REFUSED.value: (
            "The host answers but the port is closed. Check the service state and the "
            "local firewall policy on the target."
        ),
        ConnectionStatus.TIMEOUT.value: (
            "The connection timed out. A firewall filter is the most likely cause, but "
            "the service may also be overloaded. Verify with a second measurement point."
        ),
        ConnectionStatus.DNS_ERROR.value: (
            "The name could not be resolved. Check the DNS configuration and whether "
            "split DNS applies to this network segment."
        ),
        ConnectionStatus.UNREACHABLE.value: (
            "No route to the host. Check the routing table, the default gateway and the "
            "segmentation between the networks."
        ),
        ConnectionStatus.RESET.value: (
            "The connection was reset. Check for an IPS or a TLS inspection device that "
            "resets the session."
        ),
    }.get(status, "Verify the service state and the firewall policy on the path.")


def build_tcp_result(outcome: TcpCheckResult) -> ToolResult:
    """Convert a single connection attempt into the common result envelope."""
    result = ToolResult(tool="tcp", target=outcome.endpoint)
    reachable = outcome.status is ConnectionStatus.OPEN
    result.add(
        CheckResult(
            name=outcome.endpoint,
            status=Status.OK if reachable else Status.ERROR,
            severity=Severity.OK if reachable else Severity.ERROR,
            message=(
                "The service is reachable."
                if reachable
                else f"The service is not reachable ({outcome.status.label})."
            ),
            confidence=Confidence.CONFIRMED if reachable else Confidence.LIKELY,
            details={
                "status": outcome.status.value,
                "latency_ms": None if outcome.latency_ms is None else round(outcome.latency_ms, 3),
                "resolved_ip": outcome.resolved_ip,
                "error": outcome.error,
                "error_type": outcome.error_type,
            },
            recommendation=None if reachable else _recommendation(outcome.status.value),
        )
    )
    result.data = outcome.to_dict()
    result.summary = {
        "reachable": reachable,
        "status": outcome.status.value,
        "latency_ms": None if outcome.latency_ms is None else round(outcome.latency_ms, 3),
    }
    return result
