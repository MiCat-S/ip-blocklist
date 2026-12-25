#!/usr/bin/env python3
"""Aggregate public IP threat-intelligence feeds safely using stdlib only."""

from __future__ import annotations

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


def fetch_url(url: str, timeout: int = 25, retries: int = 2) -> str:
    last_err: Exception | None = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "MiCat-S-ip-blocklist/1.0 (+https://github.com/MiCat-S/ip-blocklist)"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            if attempt < retries:
                continue
    raise RuntimeError(f"failed after {retries + 1} attempts: {last_err}")


def parse_feed(
    text: str,
    min_v4_prefix: int,
    min_v6_prefix: int,
    protected_v4: list[ipaddress.IPv4Network],
) -> tuple[set[ipaddress.IPv4Network], set[ipaddress.IPv6Network], int]:
    v4: set[ipaddress.IPv4Network] = set()
    v6: set[ipaddress.IPv6Network] = set()
    skipped = 0

    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        tok = line.split()[0]
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            continue

        if net.version == 4:
            if net.prefixlen < min_v4_prefix or not net.is_global:
                skipped += 1
                continue
            if any(net.overlaps(p) for p in protected_v4):
                skipped += 1
                continue
            v4.add(net)
        else:
            if net.prefixlen < min_v6_prefix or not net.is_global:
                skipped += 1
                continue
            v6.add(net)

    return v4, v6, skipped


def main() -> int:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    min_v4_prefix = int(cfg["max_ipv4_prefix"])
    min_v6_prefix = int(cfg["max_ipv6_prefix"])
    min_healthy = int(cfg.get("min_healthy_sources", 4))
    min_total_v4 = int(cfg.get("min_total_ipv4", 10000))
    protected_v4 = [ipaddress.ip_network(x, strict=False) for x in cfg.get("protected_ipv4", [])]

    all_v4: set[ipaddress.IPv4Network] = set()
    all_v6: set[ipaddress.IPv6Network] = set()
    source_stats: list[dict] = []
    ok_count = 0

    for src in cfg["sources"]:
        name = src["name"]
        url = src["url"]
        try:
            text = fetch_url(url)
            v4, v6, skipped = parse_feed(text, min_v4_prefix, min_v6_prefix, protected_v4)
            all_v4.update(v4)
            all_v6.update(v6)
            ok_count += 1
            source_stats.append({
                "name": name,
                "url": url,
                "status": "ok",
                "ipv4_count": len(v4),
                "ipv6_count": len(v6),
                "skipped": skipped,
            })
            print(f"[OK]   {name:30s} v4={len(v4):6d} v6={len(v6):5d} skipped={skipped}")
        except Exception as exc:  # noqa: BLE001
            source_stats.append({
                "name": name,
                "url": url,
                "status": "error",
                "error": str(exc),
            })
            print(f"[FAIL] {name:30s} {exc}", file=sys.stderr)

    # Optional extra private feed via environment variable (e.g. GitHub Actions secret EXTRA_FEED_URL)
    extra_url = os.environ.get("EXTRA_FEED_URL", "").strip()
    if extra_url:
        try:
            text = fetch_url(extra_url)
            v4, v6, skipped = parse_feed(text, min_v4_prefix, min_v6_prefix, protected_v4)
            all_v4.update(v4)
            all_v6.update(v6)
            source_stats.append({
                "name": "extra_feed",
                "url": "(secret)",
                "status": "ok",
                "ipv4_count": len(v4),
                "ipv6_count": len(v6),
                "skipped": skipped,
            })
            print(f"[OK]   {'extra_feed':30s} v4={len(v4):6d} v6={len(v6):5d} skipped={skipped}")
        except Exception as exc:  # noqa: BLE001
            source_stats.append({
                "name": "extra_feed",
                "url": "(secret)",
                "status": "error",
                "error": str(exc),
            })
            print(f"[FAIL] {'extra_feed':30s} {exc}", file=sys.stderr)

    if ok_count < min_healthy:
        print(f"ERROR: only {ok_count} sources succeeded (< {min_healthy}); aborting.", file=sys.stderr)
        return 1

    collapsed_v4 = list(ipaddress.collapse_addresses(all_v4))
    collapsed_v6 = list(ipaddress.collapse_addresses(all_v6))

    if len(collapsed_v4) < min_total_v4:
        print(f"ERROR: only {len(collapsed_v4)} IPv4 entries (< {min_total_v4}); aborting.", file=sys.stderr)
        return 1

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header_v4 = (
        f"# MiCat-S/ip-blocklist IPv4 (collapsed)\n"
        f"# Updated: {now}\n"
        f"# Entries: {len(collapsed_v4)} (guardrail: >=/{min_v4_prefix}, global only)\n"
    )
    header_v6 = (
        f"# MiCat-S/ip-blocklist IPv6 (collapsed)\n"
        f"# Updated: {now}\n"
        f"# Entries: {len(collapsed_v6)} (guardrail: >=/{min_v6_prefix}, global only)\n"
    )
    header_all = (
        f"# MiCat-S/ip-blocklist IPv4 + IPv6 (collapsed)\n"
        f"# Updated: {now}\n"
        f"# Entries: {len(collapsed_v4) + len(collapsed_v6)} (v4={len(collapsed_v4)}, v6={len(collapsed_v6)})\n"
    )

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    v4_lines = [str(n) for n in collapsed_v4]
    v6_lines = [str(n) for n in collapsed_v6]

    (DIST_DIR / "blocklist-ipv4.txt").write_text(header_v4 + "\n".join(v4_lines) + "\n", encoding="utf-8")
    (DIST_DIR / "blocklist-ipv6.txt").write_text(header_v6 + "\n".join(v6_lines) + "\n", encoding="utf-8")
    (DIST_DIR / "blocklist-all.txt").write_text(
        header_all + "\n".join(v4_lines + v6_lines) + "\n", encoding="utf-8"
    )

    stats = {
        "updated_at": now,
        "healthy_sources": ok_count,
        "total_sources": len(cfg["sources"]),
        "ipv4_intervals": len(collapsed_v4),
        "ipv6_intervals": len(collapsed_v6),
        "broadest_ipv4_prefix": min(n.prefixlen for n in collapsed_v4),
        "broadest_ipv6_prefix": min(n.prefixlen for n in collapsed_v6) if collapsed_v6 else None,
        "sources": source_stats,
    }
    (DIST_DIR / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"DONE: IPv4={len(collapsed_v4)} (broadest=/{stats['broadest_ipv4_prefix']}), IPv6={len(collapsed_v6)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
