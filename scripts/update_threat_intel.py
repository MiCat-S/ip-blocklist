#!/usr/bin/python3
"""Apply the combined blocklist with ipset and dedicated iptables chains."""

import argparse
import fcntl
import ipaddress
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
from array import array
from dataclasses import dataclass
from pathlib import Path

BASE = "https://raw.githubusercontent.com/MiCat-S/ip-blocklist"
CACHE = Path("/etc/threat-intel.list")
ALLOW = Path("/etc/threat-intel-allow.txt")
PORTS = Path("/etc/threat-intel-ports.txt")
ASN_FILE = Path("/etc/threat-intel-asn.json")
CHAIN = "TI_BLOCKLIST"
OWNED_SET = re.compile(r"ti_(?:allow4|addr4|net[46]|asn[46])_[ab]")
TOOLS = {4: "iptables", 6: "ip6tables"}
BATCH = 8000
HOST_CAPACITY = 1_500_000


@dataclass
class Origin:
    number: int
    prefixes: dict[int, list[str]]


def read_origin(path):
    """Read a locally selected dual-stack network in IPverse's aggregated format."""
    doc = json.loads(path.read_text())
    number = doc["asn"]
    if type(number) is not int or not 0 < number < 2**32:
        raise ValueError("invalid origin ASN")
    prefixes = {}
    for family in TOOLS:
        values = doc["prefixes"][f"ipv{family}"]
        if not isinstance(values, list) or not values:
            raise ValueError(f"missing IPv{family} routes for AS{number}")
        nets = set()
        for value in values:
            net = ipaddress.ip_network(value)
            if net.version != family or not net.is_global or net.is_multicast or net.prefixlen == 0:
                raise ValueError(f"invalid IPv{family} route for AS{number}: {value}")
            nets.add(str(net))
        prefixes[family] = sorted(nets)
    return Origin(number, prefixes)


def fetch_origin(number, path):
    # Use the same raw GitHub endpoint (including a configured mirror) as the main feed.
    github = BASE.rsplit("/", 2)[0]
    url = f"{github}/ipverse/as-ip-blocks/master/as/{number}/aggregated.json"
    subprocess.run(["curl", "-fsSL", "--connect-timeout", "10", "--max-time", "35",
                    url, "-o", str(path)], check=True)
    origin = read_origin(path)
    if origin.number != number:
        raise ValueError(f"expected AS{number}, got AS{origin.number}")
    return origin


@dataclass
class Snapshot:
    updated: str
    hosts: array
    ranges: list[str]
    ipv6: list[str]
    v4_count: int
    origin: Origin | None = None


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


def local_config():
    allow = []
    for line in ALLOW.read_text().splitlines():
        entry = line.partition("#")[0].strip()
        if entry:
            allow.append(str(ipaddress.IPv4Network(entry)))
    if not allow:
        raise ValueError("empty local allowlist")
    ports = {4: set(), 6: set()}
    if PORTS.exists():
        for line in PORTS.read_text().splitlines():
            fields = line.partition("#")[0].split()
            if not fields:
                continue
            if fields[0] not in ("4", "6") or len(fields) < 2:
                raise ValueError(f"expected address family and service ports: {line}")
            for token in fields[1:]:
                port = int(token)
                if not 1 <= port <= 65535:
                    raise ValueError(f"invalid service port: {port}")
                ports[int(fields[0])].add(port)
    return sorted(set(allow)), {k: sorted(v) for k, v in ports.items()}


def run(*args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"{' '.join(args)}: {result.stderr[:500]}")
    return result.stdout


def entries(name):
    header = run("ipset", "list", name, "-terse")
    return int(re.search(r"^Number of entries: (\d+)", header, re.M)[1])


def load_set(name, values, kind, family, buckets, capacity):
    run("ipset", "create", name, kind, "family", family,
        "hashsize", str(buckets), "maxelem", str(max(capacity, len(values))))
    for i in range(0, len(values), BATCH):
        batch = values[i:i + BATCH]
        if kind == "hash:ip":
            batch = (socket.inet_ntoa(addr.to_bytes(4, "big")) for addr in batch)
        run("ipset", "restore", data="".join(f"add {name} {addr}\n" for addr in batch))
    if entries(name) != len(values):
        raise RuntimeError(f"incomplete ipset {name}")


def rules(family, slot, updated, ports, origin=None):
    # mangle PREROUTING follows conntrack but precedes DNAT. Exempt only
    # the published local destination ports, never the client's other traffic.
    prefix = f"-A {CHAIN} "
    lines = [prefix + f"-m conntrack --ctdir REPLY -m comment --comment ti-{updated} -j RETURN"]
    for i in range(0, len(ports), 15):
        group = ",".join(map(str, ports[i:i + 15]))
        for proto in ("tcp", "udp"):
            lines.append(prefix + f"-p {proto} -m addrtype --dst-type LOCAL "
                         f"-m multiport --dports {group} -j RETURN")
    if family == 4:
        lines.append(prefix + f"-m set --match-set ti_allow4_{slot} src -j RETURN")
    if origin:
        lines.append(prefix + f"-m set --match-set ti_asn{family}_{slot} src "
                     f"-m comment --comment AS{origin.number} -j DROP")
    if family == 4:
        lines.append(prefix + f"-m set --match-set ti_addr4_{slot} src -j DROP")
    lines.append(prefix + f"-m set --match-set ti_net{family}_{slot} src -j DROP")
    return lines


@dataclass
class Chain:
    slot: str
    lines: list[str]
    linked: bool


def current_chain(family):
    lines = run(TOOLS[family], "-w", "10", "-t", "mangle", "-S").splitlines()
    if f"-N {CHAIN}" not in lines:
        return Chain("", [], False)
    owned = [line for line in lines if line.startswith(f"-A {CHAIN} ")]
    match = re.search(rf"--match-set ti_net{family}_([ab]) src", "\n".join(owned))
    if not match:
        raise RuntimeError(f"refusing to replace foreign chain {CHAIN}")
    return Chain(match[1], owned, f"-A PREROUTING -j {CHAIN}" in lines)


def switch(family, before, after):
    if not before.slot and not after.slot:
        return
    lines = ["*mangle"]
    if not before.slot:
        lines.append(f":{CHAIN} - [0:0]")
    if before.linked and not after.linked:
        lines.append(f"-D PREROUTING -j {CHAIN}")
    if before.slot:
        lines.append(f"-F {CHAIN}")
    if after.slot:
        lines.extend(after.lines)
        if not before.linked and after.linked:
            lines.append(f"-I PREROUTING 1 -j {CHAIN}")
    else:
        lines.append(f"-X {CHAIN}")
    lines.append("COMMIT")
    run(TOOLS[family] + "-restore", "--wait", "10", "--noflush", data="\n".join(lines) + "\n")


def datasets(snapshot, allow):
    data = {
        4: {"allow4": (allow, "hash:net", "inet", 64, 4096),
            "addr4": (snapshot.hosts, "hash:ip", "inet", 1048576, HOST_CAPACITY),
            "net4": (snapshot.ranges, "hash:net", "inet", 16384, 65536)},
        6: {"net6": (snapshot.ipv6, "hash:net", "inet6", 8192, 65536)},
    }
    if snapshot.origin:
        for family, nets in snapshot.origin.prefixes.items():
            data[family][f"asn{family}"] = (nets, "hash:net", "inet" if family == 4 else "inet6",
                                           256, 4096)
    return data


def matches(chain, family, snapshot, sets, ports, names):
    if not chain.linked:
        return False
    desired = rules(family, chain.slot, snapshot.updated, ports, snapshot.origin)
    if list(map(shlex.split, chain.lines)) != list(map(shlex.split, desired)):
        return False
    for key, (values, *_) in sets.items():
        name = f"ti_{key}_{chain.slot}"
        if name not in names or entries(name) != len(values):
            return False
        if key == "allow4" or key.startswith("asn"):
            saved = run("ipset", "save", name).splitlines()
            if sorted(str(ipaddress.ip_network(x.split()[2])) for x in saved if x.startswith("add ")) != values:
                return False
    return True


def apply(snapshot, allow, ports):
    # Build the next generation without touching the active sets. One restore
    # per family switches all of its lookups together, even across /31 changes.
    old = {f: current_chain(f) for f in TOOLS}
    names = set(run("ipset", "list", "-name").splitlines())
    pending = {}
    staged = []
    activated = []
    data = datasets(snapshot, allow)
    try:
        for family, sets in data.items():
            current = old[family]
            if matches(current, family, snapshot, sets, ports[family], names):
                continue
            slot = "b" if current.slot == "a" else "a"
            for key, spec in sets.items():
                name = f"ti_{key}_{slot}"
                if name in names:
                    run("ipset", "destroy", name)
                staged.append(name)
                load_set(name, *spec)
            lines = rules(family, slot, snapshot.updated, ports[family], snapshot.origin)
            pending[family] = Chain(slot, lines, True)
        for family, new in pending.items():
            switch(family, old[family], new)
            activated.append(family)
    except Exception:
        for family in reversed(activated):
            switch(family, pending[family], old[family])
        present = set(run("ipset", "list", "-name").splitlines())
        for name in staged:
            if name in present:
                run("ipset", "destroy", name)
        raise
    # The old generation may have a different set of lookups when an ASN is added or removed.
    for family in activated:
        for name in names:
            if name.endswith(f"{family}_{old[family].slot}") and OWNED_SET.fullmatch(name):
                run("ipset", "destroy", name)
    return "replaced" if activated else "unchanged"


def remove():
    for family in TOOLS:
        switch(family, current_chain(family), Chain("", [], False))
    for name in run("ipset", "list", "-name").splitlines():
        if OWNED_SET.fullmatch(name):
            run("ipset", "destroy", name)


def fetch_public(revision, destination):
    previous = ""
    if CACHE.exists():
        with CACHE.open(encoding="ascii") as cached:
            cached.readline()
            previous = cached.readline().strip().removeprefix("# Updated: ")
        # The producer publishes stats and the dual-stack list in one commit.
        # A slow mirror should not delay an ASN refresh for an unchanged list.
        if revision == "main" and BASE.startswith("https://gh-proxy.com/"):
            try:
                stats = json.loads(subprocess.check_output([
                    "curl", "-fsSL", "--connect-timeout", "10", "--max-time", "30",
                    f"{BASE}/main/dist/stats.json"
                ]))
                if stats["updated_at"] == previous:
                    snapshot = read_snapshot(CACHE)
                    counts = stats["ipv4_intervals"], stats["ipv6_intervals"]
                    if counts == (snapshot.v4_count, len(snapshot.ipv6)):
                        print(f"Mirror release {previous} matches validated public cache")
                        return snapshot
            except (subprocess.CalledProcessError, KeyError, TypeError, ValueError) as exc:
                print(f"Mirror version check failed, downloading full list: {exc}", file=sys.stderr)

    subprocess.run([
        "curl", "-fsSL", "--compressed", "--connect-timeout", "15", "--max-time", "180",
        "--retry", "2", f"{BASE}/{revision}/dist/blocklist-all.txt", "-o", str(destination)
    ], check=True)
    snapshot = read_snapshot(destination)
    if snapshot.updated < previous:
        raise ValueError(f"stale feed {snapshot.updated}, keeping {previous}")
    return snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--restore", action="store_true", help="load the last local copy without network access")
    mode.add_argument("--remove", action="store_true", help="detach the blocklist and remove its sets")
    parser.add_argument("--revision", default="main", help="GitHub revision to load")
    args = parser.parse_args()
    os.umask(0o077)
    with open("/run/threat-intel.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.remove:
            remove()
            return
        allow, ports = local_config()
        origin = read_origin(ASN_FILE) if ASN_FILE.exists() else None
        if args.restore:
            snapshot = read_snapshot(CACHE)
            snapshot.origin = origin
            action = apply(snapshot, allow, ports)
        else:
            with tempfile.TemporaryDirectory(dir=CACHE.parent) as tmp:
                source = Path(tmp) / "blocklist.txt"
                snapshot = fetch_public(args.revision, source)
                origin_error = None
                if origin:
                    next_origin = Path(tmp) / "asn.json"
                    try:
                        snapshot.origin = fetch_origin(origin.number, next_origin)
                    except (subprocess.CalledProcessError, KeyError, TypeError, ValueError) as exc:
                        # An independent route source failure must not stop the public feed.
                        snapshot.origin = origin
                        origin_error = exc
                action = apply(snapshot, allow, ports)
                if source.exists():
                    source.replace(CACHE)
                if origin_error:
                    raise RuntimeError(f"public feed applied, kept cached AS{origin.number}: {origin_error}") from origin_error
                if origin and snapshot.origin != origin:
                    next_origin.replace(ASN_FILE)
        policy = f" AS{origin.number}" if origin else ""
        print(f"OK: {snapshot.updated} {action} v4={snapshot.v4_count} v6={len(snapshot.ipv6)} "
              f"hosts={len(snapshot.hosts)} ranges={len(snapshot.ranges)} allow={len(allow)} "
              f"ports4={len(ports[4])} ports6={len(ports[6])}{policy}")


if __name__ == "__main__":
    main()
