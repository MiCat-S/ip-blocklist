#!/usr/bin/env python3
"""Aggregate public IP threat-intelligence feeds with the Python standard library."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "sources.json"
DIST_DIR = ROOT / "dist"


def fetch_url(url: str, timeout: int = 60, retries: int = 2) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "MiCat-S-ip-blocklist/1.0 (+https://github.com/MiCat-S/ip-blocklist)"},
    )
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8-sig")
        except OSError:
            if attempt == retries:
                raise


def addresses(text: str, file_format: str):
    if file_format == "port_scan_csv":
        rows = csv.DictReader(io.StringIO(text), skipinitialspace=True)
        if rows.fieldnames != ["ipv4", "activity", "date"]:
            raise ValueError("unexpected James Brine CSV header")
        for row in rows:
            if "port scan" in (tag.strip() for tag in row["activity"].split(";")):
                yield row["ipv4"]
    elif file_format == "text":
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].split(";", 1)[0].strip()
            if line:
                yield line.split()[0]
    else:
        raise ValueError(f"unknown feed format {file_format}")


def read_source(src, cfg, protected):
    v4, v6 = set(), set()
    skipped = 0
    for url in src["urls"] if "urls" in src else [src["url"]]:
        data = fetch_url(url)
        accepted = 0
        for token in addresses(data, src.get("format", "text")):
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError:
                skipped += 1
                continue
            if not net.is_global or net.is_multicast:
                skipped += 1
                continue
            if net.version == 4:
                if net.prefixlen < cfg["max_ipv4_prefix"] or any(net.overlaps(p) for p in protected):
                    skipped += 1
                    continue
                # Numeric endpoints avoid keeping a million network objects in memory.
                v4.add((int(net.network_address), int(net.broadcast_address)))
            else:
                if net.prefixlen < cfg["max_ipv6_prefix"]:
                    skipped += 1
                    continue
                v6.add(net)
            accepted += 1
        # The final Romain parts can be empty or contain only newlines.
        if not accepted and data.strip() and any(
            line.strip() and not line.lstrip().startswith(("#", ";")) for line in data.splitlines()
        ):
            raise ValueError("no usable entries in a non-empty feed part")
    if not (v4 or v6):
        raise ValueError("no usable entries in source")
    return v4, v6, skipped


def collapse_v4(intervals):
    """Merge only overlapping or consecutive addresses, then encode exact CIDRs."""
    ordered = iter(sorted(intervals))
    first = next(ordered, None)
    if first is None:
        return
    start, end = first
    for lo, hi in ordered:
        if lo <= end + 1:
            end = max(end, hi)
        else:
            yield from range_cidrs(start, end)
            start, end = lo, hi
    yield from range_cidrs(start, end)


def range_cidrs(start, end):
    addr = ipaddress.IPv4Address(start)
    if start == end:
        yield f"{addr}/32"
    else:
        for net in ipaddress.summarize_address_range(addr, ipaddress.IPv4Address(end)):
            yield str(net)


def main() -> int:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    protected = [ipaddress.ip_network(x) for x in cfg["protected_ipv4"]]
    sources = cfg["sources"]
    extra = os.environ.get("EXTRA_FEED_URL", "").strip()
    if extra:
        sources.append({"name": "extra_feed", "url": extra})

    all_v4, all_v6 = set(), set()
    source_stats = []
    ok_count = 0
    for src in sources:
        name = src["name"]
        stats = {k: src[k] for k in ("name", "url", "urls") if k in src}
        private = name == "extra_feed"
        if private:
            stats["url"] = "(secret)"
        source_stats.append(stats)
        try:
            v4, v6, skipped = read_source(src, cfg, protected)
        except Exception as exc:
            error = type(exc).__name__ if private else str(exc)
            stats.update(status="error", error=error)
            print(f"[FAIL] {name:30s} {error}", file=sys.stderr)
            continue
        all_v4.update(v4)
        all_v6.update(v6)
        ok_count += 1
        stats.update(status="ok", ipv4_count=len(v4), ipv6_count=len(v6), skipped=skipped)
        print(f"[OK]   {name:30s} v4={len(v4):7d} v6={len(v6):5d} skipped={skipped}")

    manual_v4, manual_v6 = 0, 0
    for token in cfg.get("manual_cidrs", []):
        net = ipaddress.ip_network(token, strict=True)
        if not net.is_global or net.is_multicast or net.prefixlen == 0:
            raise ValueError(f"invalid manual CIDR {token}")
        if net.version == 4:
            if any(net.overlaps(p) for p in protected):
                raise ValueError(f"manual CIDR overlaps protected IPv4: {token}")
            all_v4.add((int(net.network_address), int(net.broadcast_address)))
            manual_v4 += 1
        else:
            all_v6.add(net)
            manual_v6 += 1
    if manual_v4 or manual_v6:
        print(f"[OK]   {'manual_cidrs':30s} v4={manual_v4:7d} v6={manual_v6:5d}")

    if ok_count < cfg["min_healthy_sources"]:
        print(f"ERROR: only {ok_count} sources succeeded; aborting.", file=sys.stderr)
        return 1

    v4_lines = list(collapse_v4(all_v4))
    v6_lines = [str(n) for n in ipaddress.collapse_addresses(all_v6)]
    if len(v4_lines) < cfg["min_total_ipv4"]:
        print(f"ERROR: only {len(v4_lines)} IPv4 entries; aborting.", file=sys.stderr)
        return 1

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    for version, lines in ((4, v4_lines), (6, v6_lines)):
        prefix = cfg[f"max_ipv{version}_prefix"]
        header = (
            f"# MiCat-S/ip-blocklist IPv{version} (collapsed)\n"
            f"# Updated: {now}\n"
            f"# Entries: {len(lines)} (guardrail: >=/{prefix}, global only)\n"
        )
        (DIST_DIR / f"blocklist-ipv{version}.txt").write_text(
            header + "\n".join(lines) + "\n", encoding="utf-8"
        )
    header = (
        "# MiCat-S/ip-blocklist IPv4 + IPv6 (collapsed)\n"
        f"# Updated: {now}\n"
        f"# Entries: {len(v4_lines) + len(v6_lines)} (v4={len(v4_lines)}, v6={len(v6_lines)})\n"
    )
    with (DIST_DIR / "blocklist-all.txt").open("w", encoding="utf-8") as out:
        out.write(header)
        for lines in (v4_lines, v6_lines):
            if lines:
                out.write("\n".join(lines) + "\n")

    stats = {
        "updated_at": now,
        "healthy_sources": ok_count,
        "total_sources": len(sources),
        "ipv4_intervals": len(v4_lines),
        "ipv6_intervals": len(v6_lines),
        "broadest_ipv4_prefix": min(int(n.split("/")[1]) for n in v4_lines),
        "broadest_ipv6_prefix": min((int(n.split("/")[1]) for n in v6_lines), default=None),
        "sources": source_stats,
    }
    (DIST_DIR / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"DONE: IPv4={len(v4_lines)} IPv6={len(v6_lines)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
