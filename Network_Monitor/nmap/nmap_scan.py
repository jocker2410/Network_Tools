# -*- coding: utf-8 -*-
#   File:       nmap_scan.py
#   Created by: jocker2410
#
#  This tool discovers the active hosts of a network and writes them to a file.
#  The scan target, the nmap arguments and the output file are configurable via
#  environment variables, see README.md.

import json
import os
import time

import nmap

# --- Configuration -------------------------------------------------------
# Target range that is scanned. Use a single host (127.0.0.1) or a CIDR
# network (192.168.1.0/24). The default only touches the local machine.
NMAP_TARGET = os.environ.get("NMAP_TARGET", "127.0.0.1")
# Arguments that are passed to nmap. The default is a host discovery scan.
NMAP_ARGUMENTS = os.environ.get("NMAP_ARGUMENTS", "-sn")
# File the discovered hosts are stored in.
NMAP_OUTPUT_FILE = os.environ.get("NMAP_OUTPUT_FILE", "hosts.json")
# Seconds between two scans. Zero means that a single scan is performed.
NMAP_SCAN_INTERVAL = int(os.environ.get("NMAP_SCAN_INTERVAL", "0"))


def scan_network(scanner):
    """Scan the configured target and return the list of active hosts."""
    scanner.scan(NMAP_TARGET, arguments=NMAP_ARGUMENTS)
    return list(scanner.all_hosts())


def save_to_file(hosts):
    with open(NMAP_OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(json.dumps(hosts))


def load_from_file():
    try:
        with open(NMAP_OUTPUT_FILE, "r", encoding="utf-8") as f:
            return json.loads(f.read())
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def compare_hosts(old_hosts, new_hosts):
    """Return the hosts that were not part of the previous scan."""
    return [host for host in new_hosts if host not in old_hosts]


def run_once(scanner):
    """Perform a single scan and report the hosts that are new."""
    old_hosts = load_from_file()
    new_hosts = scan_network(scanner)
    new_entries = compare_hosts(old_hosts, new_hosts)

    if new_entries:
        print(f"New hosts found: {', '.join(new_entries)}")
    else:
        print(f"No new hosts found on {NMAP_TARGET}")

    save_to_file(new_hosts)
    return new_hosts


def main():
    scanner = nmap.PortScanner()
    if NMAP_SCAN_INTERVAL <= 0:
        run_once(scanner)
        return

    # Keep scanning and report every host that shows up in the meantime.
    known_hosts = load_from_file()
    while True:
        new_hosts = scan_network(scanner)
        new_entries = compare_hosts(known_hosts, new_hosts)
        if new_entries:
            print(f"New hosts found: {', '.join(new_entries)}")
            known_hosts = new_hosts
            save_to_file(known_hosts)
        time.sleep(NMAP_SCAN_INTERVAL)


if __name__ == "__main__":
    main()
