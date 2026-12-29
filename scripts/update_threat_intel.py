#!/usr/bin/python3
"""Load the repository's combined list into nftables with bounded userspace memory."""

import argparse
import fcntl
import ipaddress
import os
import re
import socket
import subprocess
import tempfile
from array import array
from dataclasses import dataclass
from pathlib import Path

BASE = "https://raw.githubusercontent.com/MiCat-S/ip-blocklist"
CACHE = Path("/etc/threat-intel.list")
ALLOW = Path("/etc/threat-intel-allow.txt")
NFT = "/usr/sbin/nft"
TABLE = "inet threat_intel"
BATCH = 8000
HOST_CAPACITY = 1_500_000


@dataclass
class Snapshot:
    updated: str
    hosts: array
    ranges: list[str]
    ipv6: list[str]
    v4_count: int


def read_snapshot(path):
    # The producer sorts non-overlapping CIDRs. Store singleton addresses as
    # packed 32-bit integers, including both addresses of each /31.
    hosts = array("I")
    ranges = []
    ipv6 = []
    v4_count = 0
    with path.open(encoding="ascii") as f:
        if f.readline().strip() != "# MiCat-S/ip-blocklist IPv4 + IPv6 (collapsed)":
            raise ValueError("unexpected list format")
        updated = f.readline().strip().removeprefix("# Updated: ")
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", updated):
            raise ValueError("missing or invalid update time")
        counts = re.fullmatch(r"# Entries: (\d+) \(v4=(\d+), v6=(\d+)\)", f.readline().strip())
        if not counts:
            raise ValueError("missing entry counts")
        last = -1
        for line in f:
            cidr = line.strip()
            if ":" in cidr:
                ipv6.append(str(ipaddress.IPv6Network(cidr)))
                continue
            addr, prefix = cidr.split("/")
            first = int.from_bytes(socket.inet_pton(socket.AF_INET, addr), "big")
            if first <= last:
                raise ValueError(f"overlapping or unsorted entry: {cidr}")
            if prefix == "32":
                hosts.append(first)
                last = first
            elif prefix == "31" and first % 2 == 0:
                hosts.extend((first, first + 1))
                last = first + 1
            else:
                network = ipaddress.IPv4Network(cidr)
                ranges.append(str(network))
                last = int(network.broadcast_address)
            v4_count += 1
    if (v4_count + len(ipv6), v4_count, len(ipv6)) != tuple(map(int, counts.groups())) or v4_count < 10000:
        raise ValueError("incomplete or undersized blocklist")
    return Snapshot(updated, hosts, ranges, ipv6, v4_count)


def difference(left, right):
    """Set difference of two sorted arrays, without a Python set per address."""
    other = iter(right)
    current = next(other, None)
    for address in left:
        while current is not None and current < address:
            current = next(other, None)
        if current != address:
            yield address


def nft(script):
    result = subprocess.run([NFT, "-f", "-"], input=script + "\n", text=True, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(result.stderr[:600])


def host_command(op, name, values):
    ips = (socket.inet_ntoa(i.to_bytes(4, "big")) for i in values)
    return f"{op} element {TABLE} {name} {{ " + ", ".join(ips) + " }"


def replace_intervals(name, family, entries):
    commands = [
        f"add set {TABLE} {name} {{ type {family}; flags interval; }}",
        f"flush set {TABLE} {name}",
    ]
    if entries:
        commands.append(f"add element {TABLE} {name} {{ " + ", ".join(entries) + " }")
    return commands


def metadata(objects):
    # Older nft versions fetch every element even for "nft -t list table".
    # Listing all chains or terse sets only asks for their definitions.
    output = subprocess.check_output([NFT, "-t", "list", objects, "inet"], text=True)
    return output.partition(f"table {TABLE} {{")[2].partition("\n}")[0]


def apply(snapshot, old, allow):
    nft(f"add table {TABLE}")
    chains = metadata("chains")
    active = re.search(r'comment "threat_intel (hosts4_[ab]) ([^"]+)"', chains)
    previous = active[1] if active else None
    commands = []
    use_delta = old is not None and active and old.updated == active[2]
    if use_delta and old == snapshot:
        # Keep packet counters when the upstream list has not changed.
        nft("\n".join(replace_intervals("allow_ipv4", "ipv4_addr", allow)))
        return "unchanged"
    if use_delta:
        adds = array("I", difference(snapshot.hosts, old.hosts))
        deletes = array("I", difference(old.hosts, snapshot.hosts))
        use_delta = len(adds) + len(deletes) <= BATCH and len(snapshot.hosts) <= HOST_CAPACITY
    if use_delta:
        name = previous
        if deletes:
            commands.append(host_command("delete", name, deletes))
        if adds:
            commands.append(host_command("add", name, adds))
        mode = f"delta +{len(adds)} -{len(deletes)}"
    else:
        # Build an unreferenced hash set first. Even an interrupted load leaves
        # the previous chain active. Remove any unfinished set from a prior run.
        name = "hosts4_b" if previous == "hosts4_a" else "hosts4_a"
        if f"set {name} {{" in metadata("sets"):
            nft(f"delete set {TABLE} {name}")
        capacity = max(HOST_CAPACITY, len(snapshot.hosts))
        nft(f"create set {TABLE} {name} {{ type ipv4_addr; size {capacity}; }}")
        mode = "rebuild"

    try:
        if not use_delta:
            for offset in range(0, len(snapshot.hosts), BATCH):
                nft(host_command("add", name, snapshot.hosts[offset:offset + BATCH]))
        commands.extend(replace_intervals("allow_ipv4", "ipv4_addr", allow))
        if not use_delta or old.ranges != snapshot.ranges:
            commands.extend(replace_intervals("blocked_ipv4", "ipv4_addr", snapshot.ranges))
        if not use_delta or old.ipv6 != snapshot.ipv6:
            commands.extend(replace_intervals("blocked_ipv6", "ipv6_addr", snapshot.ipv6))
        chain = f"{TABLE} prerouting"
        if "chain prerouting {" in chains:
            # Re-adding an existing chain leaves the old comment unchanged.
            commands.extend([f"flush chain {chain}", f"delete chain {chain}"])
        # Conntrack runs at -200. A listed address may also serve updates or
        # other outbound requests, so exempt replies only, never new traffic.
        commands.extend([
            f"add chain {chain} {{ type filter hook prerouting priority -199; "
            f'policy accept; comment "threat_intel {name} {snapshot.updated}"; }}',
            f"add rule {chain} ct direction reply return",
            f"add rule {chain} ip saddr @allow_ipv4 return",
            f"add rule {chain} ip saddr @{name} counter drop",
            f"add rule {chain} ip saddr @blocked_ipv4 counter drop",
            f"add rule {chain} ip6 saddr @blocked_ipv6 counter drop",
        ])
        if previous and not use_delta:
            commands.append(f"delete set {TABLE} {previous}")
        # All changes to live rules, including incremental edits, commit together.
        nft("\n".join(commands))
    except Exception:
        if not use_delta:
            nft(f"delete set {TABLE} {name}")
        raise
    return mode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--restore", action="store_true", help="load the last local copy without network access")
    parser.add_argument("--revision", default="main", help="GitHub revision to load")
    args = parser.parse_args()
    os.umask(0o077)
    with open("/run/threat-intel.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        allow = []
        for line in ALLOW.read_text().splitlines():
            entry = line.partition("#")[0].strip()
            if entry:
                allow.append(str(ipaddress.IPv4Network(entry)))
        if not allow:
            raise ValueError("empty local allowlist")
        if args.restore:
            snapshot = read_snapshot(CACHE)
            mode = apply(snapshot, None, allow)
        else:
            with tempfile.TemporaryDirectory(dir=CACHE.parent) as tmp:
                source = Path(tmp) / "blocklist.txt"
                subprocess.run([
                    "curl", "-fsSL", "--compressed", "--connect-timeout", "15", "--max-time", "180",
                    "--retry", "2", f"{BASE}/{args.revision}/dist/blocklist-all.txt", "-o", str(source)
                ], check=True)
                snapshot = read_snapshot(source)
                old = read_snapshot(CACHE) if CACHE.exists() else None
                if old and snapshot.updated < old.updated:
                    raise ValueError(f"stale feed {snapshot.updated}, keeping {old.updated}")
                mode = apply(snapshot, old, allow)
                source.replace(CACHE)
        print(f"OK: {snapshot.updated} {mode} v4={snapshot.v4_count} v6={len(snapshot.ipv6)} "
              f"hosts={len(snapshot.hosts)} ranges={len(snapshot.ranges)} allow={len(allow)}")


if __name__ == "__main__":
    main()
