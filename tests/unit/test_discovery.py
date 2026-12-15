#   File:       test_discovery.py
#   Created by: jocker2410
#   Created:    2026/12/15 18:20:00 by jocker2410
#   Updated:    2026/12/15 18:20:00 by jocker2410

"""Tests for the network discovery and inventory module.

The module executes ``nmap`` as a child process and reads its XML output. Every
test in this file replaces that child process with a deterministic fake, so the
suite never starts a scan and never touches the network.

The fake answers with real nmap XML, because the parser of the module reads the
document with :mod:`xml.etree.ElementTree` and therefore needs the exact
element structure that nmap produces.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from network_tools.core.exceptions import ValidationError
from network_tools.core.models import Status
from network_tools.modules import discovery
from network_tools.modules.discovery import (
    DEFAULT_SCAN_TIMEOUT,
    PROFILE_ARGUMENTS,
    HostRecord,
    InventoryReport,
    analyze_discovery,
    build_result,
    find_nmap,
)

#: The path of the fake nmap executable.
FAKE_NMAP = "C:/fake/nmap.exe"

#: The address range that the tests scan.
FAKE_NETWORK = "198.51.100.0/24"


class FakeNmap:
    """A fake ``nmap`` executable that never starts a process.

    The fake records every command line and answers with a prepared XML
    document, a prepared error or a prepared exit code.
    """

    def __init__(self) -> None:
        """Create a fake that answers with an empty but valid document."""
        self.stdout: str = _nmap_xml([])
        self.stderr: str = ""
        self.returncode: int = 0
        self.exception: BaseException | None = None
        self.calls: list[dict[str, Any]] = []

    def run(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Record the command line and return the prepared result."""
        self.calls.append({"command": list(command), "kwargs": dict(kwargs)})
        if self.exception is not None:
            raise self.exception
        return subprocess.CompletedProcess(
            args=list(command),
            returncode=self.returncode,
            stdout=self.stdout,
            stderr=self.stderr,
        )

    @property
    def arguments(self) -> list[str]:
        """Return the nmap arguments of the last call, without the target."""
        command: list[str] = self.calls[-1]["command"]
        return command[1 : command.index("-oX")]

    @property
    def targets(self) -> list[str]:
        """Return the scan targets of the last call."""
        command: list[str] = self.calls[-1]["command"]
        return command[command.index("-oX") + 2 :]


def _host_xml(
    ip: str,
    *,
    state: str = "up",
    mac: str | None = None,
    vendor: str | None = None,
    hostname: str | None = None,
    services: str = "",
) -> str:
    """Return the XML fragment of a single nmap host."""
    addresses = [f'<address addr="{ip}" addrtype="ipv4"/>']
    if mac:
        vendor_attribute = f' vendor="{vendor}"' if vendor else ""
        addresses.append(f'<address addr="{mac}" addrtype="mac"{vendor_attribute}/>')
    hostnames = ""
    if hostname:
        hostnames = f'<hostnames><hostname name="{hostname}"/></hostnames>'
    return (
        "<host>"
        f'<status state="{state}" reason="echo-reply"/>'
        + "".join(addresses)
        + hostnames
        + services
        + "</host>"
    )


def _nmap_xml(hosts: list[str], *, up: int = 0, down: int = 0, total: int = 0) -> str:
    """Return a complete nmap XML document for the given host fragments."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<nmaprun scanner="nmap" version="7.94" args="nmap -oX -">' + "".join(hosts) + "<runstats>"
        f'<finished time="1700000000" elapsed="1.2"/>'
        f'<hosts up="{up}" down="{down}" total="{total}"/>'
        "</runstats>"
        "</nmaprun>"
    )


@pytest.fixture(autouse=True)
def fake_nmap(monkeypatch: pytest.MonkeyPatch) -> FakeNmap:
    """Replace the nmap child process and the executable lookup.

    The fixture is autouse on purpose: nmap is installed on some developer
    machines, so every test has to make sure that no real scan is ever started.
    """
    fake = FakeNmap()
    monkeypatch.setattr(discovery.subprocess, "run", fake.run)
    monkeypatch.setattr(discovery, "find_nmap", lambda: FAKE_NMAP)
    return fake


# ----------------------------------------------------------------------
# the executable lookup
# ----------------------------------------------------------------------
def test_find_nmap_returns_none_when_nmap_is_missing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A machine without nmap must not report an executable."""
    monkeypatch.setattr(discovery.shutil, "which", lambda name: None)
    for variable in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        monkeypatch.setenv(variable, str(tmp_path))
    assert find_nmap() is None


def test_find_nmap_uses_the_path_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    """An nmap on the PATH wins over the well known installation paths."""
    monkeypatch.setattr(discovery.shutil, "which", lambda name: "C:/tools/nmap.exe")
    assert find_nmap() == "C:/tools/nmap.exe"


def test_find_nmap_falls_back_to_the_well_known_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """The default Windows installation directory is checked as well."""
    monkeypatch.setattr(discovery.shutil, "which", lambda name: None)
    installation = tmp_path / "Nmap"
    installation.mkdir()
    executable = installation / "nmap.exe"
    executable.write_bytes(b"")
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert find_nmap() == str(executable)


# ----------------------------------------------------------------------
# the scan profiles
# ----------------------------------------------------------------------
@pytest.mark.parametrize(
    ("profile", "expected"),
    [
        ("fast", ["-sn", "-T4"]),
        ("normal", ["-sT", "--top-ports", "100", "-T4"]),
        ("detailed", ["-sT", "--top-ports", "1000", "-T4"]),
        ("services", ["-sT", "--top-ports", "1000", "-sV", "-T4"]),
    ],
)
def test_the_profile_determines_the_nmap_arguments(
    fake_nmap: FakeNmap,
    profile: str,
    expected: list[str],
) -> None:
    """Every profile uses exactly its own fixed argument list."""
    analyze_discovery([FAKE_NETWORK], profile=profile)
    assert fake_nmap.arguments == expected
    assert PROFILE_ARGUMENTS[profile] == expected


def test_the_service_detection_adds_the_version_flag(fake_nmap: FakeNmap) -> None:
    """The service flag is added to a profile that does not know it."""
    analyze_discovery([FAKE_NETWORK], profile="fast", detect_services=True)
    assert fake_nmap.arguments == ["-sn", "-T4", "-sV"]


def test_the_service_detection_does_not_duplicate_the_version_flag(
    fake_nmap: FakeNmap,
) -> None:
    """A profile that already detects services must not carry it twice."""
    analyze_discovery([FAKE_NETWORK], profile="services", detect_services=True)
    assert fake_nmap.arguments.count("-sV") == 1


def test_the_scan_is_started_with_an_argument_list(fake_nmap: FakeNmap) -> None:
    """Nmap is never started with a shell command string."""
    analyze_discovery([FAKE_NETWORK])
    call = fake_nmap.calls[-1]
    assert call["kwargs"]["shell"] is False
    assert call["kwargs"]["timeout"] == DEFAULT_SCAN_TIMEOUT
    assert call["command"][:2] == [FAKE_NMAP, "-sn"]
    assert "-oX" in call["command"]
    assert fake_nmap.targets == [FAKE_NETWORK]


# ----------------------------------------------------------------------
# the target validation
# ----------------------------------------------------------------------
def test_an_empty_target_list_is_rejected() -> None:
    """The module never scans a default range."""
    with pytest.raises(ValidationError):
        analyze_discovery([])


def test_an_unknown_profile_is_rejected() -> None:
    """Only the documented profiles are accepted."""
    with pytest.raises(ValidationError):
        analyze_discovery([FAKE_NETWORK], profile="aggressive")


def test_a_target_with_forbidden_characters_is_rejected() -> None:
    """A target can never smuggle a second command into the argument list."""
    with pytest.raises(ValidationError):
        analyze_discovery(["198.51.100.1; rm -rf /"])


def test_a_target_that_looks_like_an_option_is_rejected() -> None:
    """A target may not start with a dash."""
    with pytest.raises(ValidationError):
        analyze_discovery(["-oX"])


def test_a_non_string_target_is_rejected() -> None:
    """Every target has to be a string."""
    with pytest.raises(ValidationError):
        analyze_discovery([192168])  # type: ignore[list-item]


def test_an_invalid_cidr_network_is_rejected() -> None:
    """A network that ipaddress cannot parse is refused."""
    with pytest.raises(ValidationError):
        analyze_discovery(["198.51.100.0/33"])


def test_a_mixed_address_range_is_rejected() -> None:
    """An IPv4 and an IPv6 address do not form a range."""
    with pytest.raises(ValidationError):
        analyze_discovery(["198.51.100.1-2001:db8::1"])


def test_a_cidr_target_is_normalised() -> None:
    """A network with host bits set is normalised to the network address."""
    report, _ = analyze_discovery(["198.51.100.5/24"])
    assert report.targets == ["198.51.100.0/24"]


def test_a_valid_range_is_kept() -> None:
    """An address range stays exactly as it was named."""
    report, _ = analyze_discovery(["198.51.100.1-198.51.100.5"])
    assert report.targets == ["198.51.100.1-198.51.100.5"]


# ----------------------------------------------------------------------
# the inventory report
# ----------------------------------------------------------------------
def test_the_report_contains_the_hosts_of_the_scan(fake_nmap: FakeNmap) -> None:
    """Every row of the inventory carries the data of the scan."""
    fake_nmap.stdout = _nmap_xml(
        [
            _host_xml(
                "198.51.100.5",
                mac="AA:BB:CC:DD:EE:01",
                vendor="Acme Networks",
                hostname="laptop.lan",
                services=(
                    "<ports>"
                    '<port protocol="tcp" portid="22">'
                    '<state state="open" reason="syn-ack"/>'
                    '<service name="ssh" version="2.0" product="OpenSSH"/>'
                    "</port>"
                    '<port protocol="tcp" portid="23">'
                    '<state state="closed" reason="reset"/>'
                    '<service name="telnet"/>'
                    "</port>"
                    "</ports>"
                ),
            )
        ],
        up=1,
        total=1,
    )
    report, result = analyze_discovery([FAKE_NETWORK])
    assert len(report.hosts) == 1
    host = report.hosts[0]
    assert host.ip == "198.51.100.5"
    assert host.mac == "AA:BB:CC:DD:EE:01"
    assert host.vendor == "Acme Networks"
    assert host.hostname == "laptop.lan"
    assert host.status == "up"
    assert [service["port"] for service in host.services] == [22]
    assert host.services[0]["name"] == "ssh"
    assert host.services[0]["version"] == "2.0"
    assert host.services[0]["product"] == "OpenSSH"
    assert result.summary["host_count"] == 1


def test_the_report_ignores_hosts_that_did_not_answer(fake_nmap: FakeNmap) -> None:
    """A host in the down state is counted but not part of the inventory."""
    fake_nmap.stdout = _nmap_xml(
        [_host_xml("198.51.100.9", state="down")],
        down=1,
        total=1,
    )
    report, _ = analyze_discovery([FAKE_NETWORK])
    assert report.hosts == []


def test_the_statistics_are_taken_from_the_run_statistics(fake_nmap: FakeNmap) -> None:
    """The run statistics of nmap end up in the scan check."""
    fake_nmap.stdout = _nmap_xml(
        [_host_xml("198.51.100.5"), _host_xml("198.51.100.6", state="down")],
        up=7,
        down=3,
        total=10,
    )
    _report, result = analyze_discovery([FAKE_NETWORK])
    scan = next(check for check in result.checks if check.name == "Scan")
    assert scan.details["statistics"] == {"up": 7, "down": 3, "total": 10}
    assert scan.details["profile"] == "fast"
    assert scan.details["scope"] == "private"


def test_the_report_is_serialisable(fake_nmap: FakeNmap) -> None:
    """The report can be written to JSON without a custom encoder."""
    fake_nmap.stdout = _nmap_xml([_host_xml("198.51.100.5", mac="AA:BB:CC:DD:EE:02")])
    report, _ = analyze_discovery([FAKE_NETWORK])
    document = json.loads(json.dumps(report.to_dict()))
    assert document["hosts"][0]["ip"] == "198.51.100.5"
    assert document["targets"] == [FAKE_NETWORK]


# ----------------------------------------------------------------------
# the persisted state
# ----------------------------------------------------------------------
def test_the_state_file_is_written(fake_nmap: FakeNmap, tmp_path: Path) -> None:
    """A successful scan always stores the current inventory."""
    fake_nmap.stdout = _nmap_xml([_host_xml("198.51.100.5")], up=1, total=1)
    state_file = tmp_path / "state" / "inventory.json"
    analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    assert state_file.is_file()
    document = json.loads(state_file.read_text(encoding="utf-8"))
    assert document["version"] == discovery.STATE_VERSION
    assert "198.51.100.5" in document["hosts"]
    assert document["hosts"]["198.51.100.5"]["first_seen"]


def test_the_state_is_not_written_when_the_persistence_is_disabled(
    fake_nmap: FakeNmap,
    tmp_path: Path,
) -> None:
    """The persist flag controls whether the inventory is stored."""
    state_file = tmp_path / "inventory.json"
    analyze_discovery([FAKE_NETWORK], state_file=str(state_file), persist=False)
    assert not state_file.exists()


def test_a_new_and_a_disappeared_host_are_detected(
    fake_nmap: FakeNmap,
    tmp_path: Path,
) -> None:
    """A host that vanished is reported and a host that appeared as well."""
    state_file = tmp_path / "inventory.json"
    fake_nmap.stdout = _nmap_xml(
        [_host_xml("198.51.100.5"), _host_xml("198.51.100.6")],
        up=2,
        total=2,
    )
    first_report, _first_result = analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    assert first_report.new_hosts == ["198.51.100.5", "198.51.100.6"]
    assert first_report.disappeared_hosts == []

    fake_nmap.stdout = _nmap_xml(
        [_host_xml("198.51.100.5"), _host_xml("198.51.100.7")],
        up=2,
        total=2,
    )
    second_report, second_result = analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    assert second_report.new_hosts == ["198.51.100.7"]
    assert second_report.disappeared_hosts == ["198.51.100.6"]
    new_hosts = next(check for check in second_result.checks if check.name == "New hosts")
    assert "198.51.100.7" in new_hosts.message
    disappeared = next(check for check in second_result.checks if check.name == "Disappeared hosts")
    assert "198.51.100.6" in disappeared.message
    assert second_result.summary["new_count"] == 1
    assert second_result.summary["gone_count"] == 1


def test_a_changed_host_is_detected(fake_nmap: FakeNmap, tmp_path: Path) -> None:
    """A host that changed its MAC address is reported as changed."""
    state_file = tmp_path / "inventory.json"
    fake_nmap.stdout = _nmap_xml(
        [_host_xml("198.51.100.5", mac="AA:BB:CC:DD:EE:01")],
        up=1,
        total=1,
    )
    analyze_discovery([FAKE_NETWORK], state_file=str(state_file))

    fake_nmap.stdout = _nmap_xml(
        [_host_xml("198.51.100.5", mac="AA:BB:CC:DD:EE:99")],
        up=1,
        total=1,
    )
    report, result = analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    assert len(report.changed_hosts) == 1
    assert report.changed_hosts[0]["ip"] == "198.51.100.5"
    assert report.changed_hosts[0]["changes"]["mac"] == {
        "old": "AA:BB:CC:DD:EE:01",
        "new": "AA:BB:CC:DD:EE:99",
    }
    changed = next(check for check in result.checks if check.name == "Changed hosts")
    assert changed.message == "1 known host(s) changed."


def test_a_host_outside_of_the_scope_is_not_reported_as_disappeared(
    fake_nmap: FakeNmap,
    tmp_path: Path,
) -> None:
    """A host of another network does not disappear from this inventory."""
    state_file = tmp_path / "inventory.json"
    fake_nmap.stdout = _nmap_xml([_host_xml("192.0.2.5")], up=1, total=1)
    analyze_discovery([FAKE_NETWORK], state_file=str(state_file))

    fake_nmap.stdout = _nmap_xml([_host_xml("198.51.100.5")], up=1, total=1)
    report, _ = analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    assert report.disappeared_hosts == []


def test_a_broken_state_file_is_reported_and_rebuilt(
    fake_nmap: FakeNmap,
    tmp_path: Path,
) -> None:
    """A state file that cannot be read is replaced by the current scan."""
    state_file = tmp_path / "inventory.json"
    state_file.write_text("{not json", encoding="utf-8")
    report, result = analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    assert any("could not be read" in error for error in report.errors)
    state = next(check for check in result.checks if check.name == "Inventory state")
    assert state.status == Status.WARNING
    assert state.recommendation


def test_a_state_file_without_an_inventory_is_reported(
    fake_nmap: FakeNmap,
    tmp_path: Path,
) -> None:
    """A state file with the wrong structure is not accepted."""
    state_file = tmp_path / "inventory.json"
    state_file.write_text('{"version": 1}', encoding="utf-8")
    report, result = analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    assert any("valid inventory" in error for error in report.errors)
    state = next(check for check in result.checks if check.name == "Inventory state")
    assert state.status == Status.WARNING


def test_a_state_file_that_cannot_be_written_is_reported(
    fake_nmap: FakeNmap,
    tmp_path: Path,
) -> None:
    """An unwritable inventory file is reported as an error."""
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    report, result = analyze_discovery([FAKE_NETWORK], state_file=str(blocked))
    assert any("could not be written" in error for error in report.errors)
    assert not result.ok


def test_the_first_seen_time_is_kept_for_a_known_host(
    fake_nmap: FakeNmap,
    tmp_path: Path,
) -> None:
    """A host that is known already keeps the timestamp of its first sighting."""
    state_file = tmp_path / "inventory.json"
    fake_nmap.stdout = _nmap_xml([_host_xml("198.51.100.5")], up=1, total=1)
    analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    stored = json.loads(state_file.read_text(encoding="utf-8"))
    first_seen = stored["hosts"]["198.51.100.5"]["first_seen"]

    analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    stored = json.loads(state_file.read_text(encoding="utf-8"))
    assert stored["hosts"]["198.51.100.5"]["first_seen"] == first_seen


# ----------------------------------------------------------------------
# the error paths
# ----------------------------------------------------------------------
def test_a_missing_nmap_executable_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without nmap the scan fails with a readable error."""
    monkeypatch.setattr(discovery, "find_nmap", lambda: None)
    report, result = analyze_discovery([FAKE_NETWORK])
    assert any("nmap executable was not found" in error for error in report.errors)
    scan = next(check for check in result.checks if check.name == "Scan")
    assert scan.status == Status.ERROR
    assert scan.severity.value == "error"
    assert "nmap" in (scan.recommendation or "").lower()
    assert not result.ok


def test_a_non_zero_exit_code_is_reported(fake_nmap: FakeNmap) -> None:
    """A failing nmap run is reported with its exit code."""
    fake_nmap.returncode = 2
    fake_nmap.stderr = "nmap: invalid option\nnmap: try --help"
    report, result = analyze_discovery([FAKE_NETWORK])
    assert any("exited with code 2" in error for error in report.errors)
    assert not result.ok


def test_an_empty_output_is_reported(fake_nmap: FakeNmap) -> None:
    """Nmap without any XML output is an error."""
    fake_nmap.stdout = "   \n"
    fake_nmap.stderr = "nothing to report"
    report, _ = analyze_discovery([FAKE_NETWORK])
    assert any("did not return any XML output" in error for error in report.errors)


def test_broken_xml_is_reported(fake_nmap: FakeNmap) -> None:
    """An XML document that cannot be parsed is reported."""
    fake_nmap.stdout = "<nmaprun><host></nmaprun>"
    report, _ = analyze_discovery([FAKE_NETWORK])
    assert any("could not be parsed" in error for error in report.errors)


def test_a_timeout_is_reported(fake_nmap: FakeNmap) -> None:
    """A scan that exceeds the timeout is aborted and reported."""
    fake_nmap.exception = subprocess.TimeoutExpired(cmd="nmap", timeout=5)
    report, _ = analyze_discovery([FAKE_NETWORK], timeout=5)
    assert any("exceeded the timeout of 5s" in error for error in report.errors)


def test_a_missing_executable_is_reported(fake_nmap: FakeNmap) -> None:
    """An operating system error while starting nmap is reported."""
    fake_nmap.exception = OSError("No such file or directory")
    report, _ = analyze_discovery([FAKE_NETWORK])
    assert any("could not be started" in error for error in report.errors)


def test_a_failed_scan_does_not_touch_the_state_file(
    fake_nmap: FakeNmap,
    tmp_path: Path,
) -> None:
    """A failing scan never overwrites the stored inventory."""
    state_file = tmp_path / "inventory.json"
    fake_nmap.stdout = _nmap_xml([_host_xml("198.51.100.5")], up=1, total=1)
    analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    stored = state_file.read_text(encoding="utf-8")

    fake_nmap.returncode = 1
    analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    assert state_file.read_text(encoding="utf-8") == stored


# ----------------------------------------------------------------------
# the result envelope
# ----------------------------------------------------------------------
def test_the_result_of_a_successful_scan_is_ok(fake_nmap: FakeNmap) -> None:
    """A clean scan produces no failed check."""
    fake_nmap.stdout = _nmap_xml([_host_xml("198.51.100.5")], up=1, total=1)
    _report, result = analyze_discovery([FAKE_NETWORK])
    assert result.ok
    assert result.summary["host_count"] == 1
    assert result.summary["error_count"] == 0


def test_the_result_warns_when_no_host_answered(fake_nmap: FakeNmap) -> None:
    """An empty inventory is a warning and not a clean result."""
    fake_nmap.stdout = _nmap_xml([], up=0, down=0, total=0)
    _report, result = analyze_discovery([FAKE_NETWORK])
    hosts = next(check for check in result.checks if check.name == "Hosts discovered")
    assert hosts.status == Status.WARNING
    assert not result.ok


def test_the_result_reports_the_state_file(fake_nmap: FakeNmap, tmp_path: Path) -> None:
    """The location of the inventory is part of the result."""
    state_file = tmp_path / "inventory.json"
    _report, result = analyze_discovery([FAKE_NETWORK], state_file=str(state_file))
    state = next(check for check in result.checks if check.name == "Inventory state")
    assert state.status == Status.OK
    assert state.details["state_file"] == str(state_file)
    assert result.summary["state_file"] == str(state_file)


def test_build_result_without_a_state_file_has_no_state_check() -> None:
    """A run without an inventory does not report an inventory state."""
    report = InventoryReport(targets=["198.51.100.0/24"])
    result = build_result(report, scan_ok=True, profile="fast", statistics={"up": 0})
    assert not [check for check in result.checks if check.name == "Inventory state"]
    assert result.summary["state_file"] is None


def test_build_result_marks_a_failed_scan_as_an_error() -> None:
    """A failed scan produces an error check with a recommendation."""
    report = InventoryReport(targets=["198.51.100.0/24"], errors=["the scan failed"])
    result = build_result(report, scan_ok=False, profile="fast")
    scan = next(check for check in result.checks if check.name == "Scan")
    assert scan.status == Status.ERROR
    assert scan.message == "the scan failed"
    assert scan.details["errors"] == ["the scan failed"]
    assert scan.recommendation


def test_build_result_reports_the_host_data() -> None:
    """The host list of the report ends up in the check details."""
    report = InventoryReport(
        targets=["198.51.100.0/24"],
        hosts=[HostRecord(ip="198.51.100.5", status="up")],
    )
    result = build_result(report, scan_ok=True, profile="detailed")
    hosts = next(check for check in result.checks if check.name == "Hosts discovered")
    assert hosts.details["hosts"] == ["198.51.100.5"]
    assert hosts.details["host_count"] == 1


# ----------------------------------------------------------------------
# the internal helpers
# ----------------------------------------------------------------------
def test_the_scope_label_describes_the_address_space() -> None:
    """The scope of the scan is described for the report."""
    assert discovery._scope_label(["198.51.100.0/24"]) == "private"
    assert discovery._scope_label(["8.8.8.8"]) == "public"
    assert discovery._scope_label(["198.51.100.0/24", "8.8.8.8"]) == "mixed"
    assert discovery._scope_label(["example.com"]) == "unknown"


def test_the_scope_networks_are_derived_from_the_targets() -> None:
    """Only targets that are networks contribute to the scope."""
    networks = discovery._scope_networks(["198.51.100.0/24", "example.com"])
    assert networks == [ipaddress.ip_network("198.51.100.0/24")]


def test_a_host_is_in_scope_only_inside_the_scanned_network() -> None:
    """A host of another network does not belong to the inventory."""
    networks = discovery._scope_networks(["198.51.100.0/24"])
    assert discovery._host_in_scope("198.51.100.5", networks) is True
    assert discovery._host_in_scope("192.0.2.5", networks) is False


def test_without_a_network_every_host_is_in_scope() -> None:
    """A single host target does not restrict the scope."""
    assert discovery._host_in_scope("192.0.2.5", []) is True


def test_a_host_with_an_unparsable_address_is_in_scope() -> None:
    """A host that is not an address is kept, the caller decides what to do."""
    assert discovery._host_in_scope("not-an-address", []) is True


def test_the_last_lines_summarise_a_diagnostic_output() -> None:
    """Only the last lines of a diagnostic are kept."""
    assert discovery._last_lines("one\ntwo\nthree") == "one | two | three"
    assert discovery._last_lines("") == "no diagnostic output"


def test_the_service_signature_compares_name_and_version() -> None:
    """Two service lists with the same name and version are the same."""
    first = [{"protocol": "tcp", "port": 22, "name": "ssh", "version": "2.0"}]
    second = [{"protocol": "tcp", "port": 22, "name": "ssh", "version": "2.0"}]
    third = [{"protocol": "tcp", "port": 22, "name": "ssh", "version": "1.0"}]
    assert discovery._service_signature(first) == discovery._service_signature(second)
    assert discovery._service_signature(first) != discovery._service_signature(third)


def test_the_state_loader_accepts_a_missing_file(tmp_path: Path) -> None:
    """A missing state file is the first run and not an error."""
    hosts, corrupted, message = discovery._load_state(tmp_path / "missing.json")
    assert hosts == {}
    assert corrupted is False
    assert message == ""


def test_the_state_loader_ignores_broken_entries(tmp_path: Path) -> None:
    """An entry that is not an object is skipped."""
    state_file = tmp_path / "inventory.json"
    state_file.write_text('{"hosts": {"1.1.1.1": {"mac": "x"}, "2.2.2.2": 5}}', encoding="utf-8")
    hosts, corrupted, _message = discovery._load_state(state_file)
    assert corrupted is False
    assert hosts == {"1.1.1.1": {"mac": "x"}}


def test_the_state_is_written_atomically(tmp_path: Path) -> None:
    """The state is written to a temporary file and then renamed."""
    state_file = tmp_path / "inventory.json"
    discovery._save_state(state_file, {"198.51.100.5": {"ip": "198.51.100.5"}})
    assert state_file.is_file()
    assert not (tmp_path / "inventory.json.tmp").exists()


# ----------------------------------------------------------------------
# the remaining edge cases of the parser
# ----------------------------------------------------------------------
def test_an_empty_target_is_rejected() -> None:
    """A target that consists of nothing is refused."""
    with pytest.raises(ValidationError):
        discovery._validate_target("   ")


def test_a_hostname_with_a_dash_is_accepted() -> None:
    """A name with a dash is a name and not an address range."""
    assert discovery._validate_target("host-a.example.com") == "host-a.example.com"


def test_a_plain_hostname_is_accepted() -> None:
    """A host name is validated and normalised."""
    assert discovery._validate_target("host.example.com") == "host.example.com"


def test_a_host_with_an_unparsable_address_is_in_scope_of_a_network() -> None:
    """A host that is not an address is kept, the caller decides what to do."""
    networks = discovery._scope_networks(["198.51.100.0/24"])
    assert discovery._host_in_scope("not-an-address", networks) is True


def test_the_scope_label_of_a_mixed_address_space() -> None:
    """A private network together with an unknown target stays private."""
    assert discovery._scope_label(["198.51.100.0/24", "example.com"]) == "private"


def test_an_address_type_that_is_neither_ip_nor_mac_is_ignored() -> None:
    """An address of an unknown type does not confuse the parser."""
    xml = (
        "<nmaprun>"
        "<host>"
        '<status state="up"/>'
        '<address addr="198.51.100.5" addrtype="ipv4"/>'
        '<address addr="AA:BB:CC:DD:EE:01" addrtype="mac" vendor="Acme"/>'
        '<address addr="00:00:00:00:00:00" addrtype="ether"/>'
        "</host>"
        "</nmaprun>"
    )
    records, _statistics = discovery._parse_nmap_xml(xml)
    assert records[0].ip == "198.51.100.5"
    assert records[0].mac == "AA:BB:CC:DD:EE:01"


def test_the_first_host_name_with_a_name_is_used() -> None:
    """A host without a name falls back to the next one."""
    xml = (
        "<nmaprun>"
        "<host>"
        '<status state="up"/>'
        '<address addr="198.51.100.5" addrtype="ipv4"/>'
        '<hostnames><hostname/><hostname name="host.lan"/></hostnames>'
        "</host>"
        "</nmaprun>"
    )
    records, _statistics = discovery._parse_nmap_xml(xml)
    assert records[0].hostname == "host.lan"


def test_a_host_without_any_host_name_has_no_host_name() -> None:
    """A host whose only name is empty carries no host name."""
    xml = (
        "<nmaprun>"
        "<host>"
        '<status state="up"/>'
        '<address addr="198.51.100.5" addrtype="ipv4"/>'
        "<hostnames><hostname/></hostnames>"
        "</host>"
        "</nmaprun>"
    )
    records, _statistics = discovery._parse_nmap_xml(xml)
    assert records[0].hostname is None


def test_a_host_in_an_unknown_state_is_not_counted() -> None:
    """A host that is neither up nor down is ignored."""
    xml = (
        "<nmaprun>"
        "<host>"
        '<status state="unknown"/>'
        '<address addr="198.51.100.5" addrtype="ipv4"/>'
        "</host>"
        "</nmaprun>"
    )
    records, statistics = discovery._parse_nmap_xml(xml)
    assert records == []
    assert statistics["total"] == 0


def test_the_statistics_are_counted_without_run_statistics() -> None:
    """Without a run statistics element the counters are added up."""
    xml = (
        "<nmaprun>"
        "<host>"
        '<status state="up"/>'
        '<address addr="198.51.100.5" addrtype="ipv4"/>'
        "</host>"
        "<host>"
        '<status state="down"/>'
        "</host>"
        "</nmaprun>"
    )
    _records, statistics = discovery._parse_nmap_xml(xml)
    assert statistics == {"up": 1, "down": 1, "total": 2}


def test_run_statistics_without_a_host_counter_are_ignored() -> None:
    """A run statistics element without counters keeps the counted values."""
    xml = (
        "<nmaprun>"
        "<host>"
        '<status state="up"/>'
        '<address addr="198.51.100.5" addrtype="ipv4"/>'
        "</host>"
        '<runstats><finished time="1700000000" elapsed="1.2"/></runstats>'
        "</nmaprun>"
    )
    _records, statistics = discovery._parse_nmap_xml(xml)
    assert statistics["up"] == 1
    assert statistics["total"] == 0


def test_a_changed_service_list_is_reported() -> None:
    """A host whose services changed is reported as changed."""
    previous = {
        "198.51.100.5": {
            "ip": "198.51.100.5",
            "services": [{"protocol": "tcp", "port": 22, "name": "ssh", "version": "2.0"}],
        }
    }
    current = {
        "198.51.100.5": {
            "ip": "198.51.100.5",
            "services": [{"protocol": "tcp", "port": 22, "name": "ssh", "version": "1.0"}],
        }
    }
    _new, _gone, changed = discovery._compare_inventory(previous, current, [])
    assert changed[0]["changes"]["services"]["new"][0]["version"] == "1.0"
