import ipaddress
import tempfile
import unittest
from array import array
from pathlib import Path
from unittest.mock import patch

from scripts import aggregate, update_threat_intel as loader


class AggregationTests(unittest.TestCase):
    def test_select_csv_events_with_multiple_labels(self):
        raw = ("ipv4, activity, date\r\n"
               "10.0.0.1, ssh honeypot, 2026-12-29\r\n"
               "2.2.2.2, https honeypot; port scan; web attack, 2026-12-29\r\n"
               "3.3.3.3, port scan, 2026-12-29\r\n")
        self.assertEqual(list(aggregate.addresses(raw, "port_scan_csv")), ["2.2.2.2", "3.3.3.3"])
        with self.assertRaises(ValueError):
            list(aggregate.addresses("error page", "port_scan_csv"))

    def test_multipart_duplicates_filters_and_empty_tail(self):
        src = {"urls": ["aa", "ab", "ac"]}
        cfg = {"max_ipv4_prefix": 24, "max_ipv6_prefix": 48}
        parts = ["1.2.3.4 # host\n10.0.0.1\n8.8.8.0/24\n", "1.2.3.4\n1.2.3.5\n2.0.0.0/16\n2606:4700::1\n", "\n"]
        with patch.object(aggregate, "fetch_url", side_effect=parts):
            v4, v6, skipped = aggregate.read_source(src, cfg, [ipaddress.ip_network("8.8.8.8/32")])
        self.assertEqual(list(aggregate.collapse_v4(v4)), ["1.2.3.4/31"])
        self.assertEqual(v6, {ipaddress.ip_network("2606:4700::1/128")})
        self.assertEqual(skipped, 3)

    def test_collapse_is_exact_across_overlaps_and_holes(self):
        nets = [ipaddress.ip_network(x) for x in ["1.2.3.0/30", "1.2.3.1/32", "1.2.3.4/32",
                                                 "1.2.3.6/31", "1.2.3.8/29", "2.3.4.5/32"]]
        pairs = [(int(n.network_address), int(n.broadcast_address)) for n in nets]
        self.assertEqual(list(aggregate.collapse_v4(pairs)), list(map(str, ipaddress.collapse_addresses(nets))))


class LoaderTests(unittest.TestCase):
    def test_packed_hosts_preserve_network_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "list.txt"
            start = int(ipaddress.IPv4Address("2.0.0.0"))
            payload = ("# MiCat-S/ip-blocklist IPv4 + IPv6 (collapsed)\n"
                       "# Updated: 2026-12-29T15:00:00Z\n"
                       "# Entries: 10003 (v4=10002, v6=1)\n"
                       "1.2.3.0/30\n1.2.3.4/31\n")
            payload += "".join(f"{ipaddress.IPv4Address(start + i * 2)}/32\n" for i in range(10000))
            source.write_text(payload + "2606:4700::1/128\n")
            ss = loader.read_snapshot(source)
            self.assertEqual(len(ss.hosts), 10002)
            self.assertEqual(ss.hosts[:2].tolist(), [int(ipaddress.IPv4Address("1.2.3.4")), int(ipaddress.IPv4Address("1.2.3.5"))])
            self.assertEqual(ss.ranges, ["1.2.3.0/30"])
            self.assertEqual(ss.ipv6, ["2606:4700::1/128"])
            source.write_text(payload)
            with self.assertRaises(ValueError):
                loader.read_snapshot(source)

    def test_deltas_at_both_ends_and_between_runs(self):
        before = array("I", [1, 2, 4, 6, 7, 8])
        after = array("I", [2, 3, 4, 7, 9])
        self.assertEqual(list(loader.difference(after, before)), [3, 9])
        self.assertEqual(list(loader.difference(before, after)), [1, 6, 8])
        self.assertEqual(list(loader.difference(after, after)), [])

    def test_live_delta_and_reply_rule_commit_together(self):
        old = loader.Snapshot("2026-12-29T15:00:00Z", array("I", [1, 3]), [], [], 2)
        new = loader.Snapshot("2026-12-29T15:30:00Z", array("I", [2, 3]), [], [], 2)
        chains = ('table inet other {\n\tchain prerouting {\n\t}\n}\n'
                  'table inet threat_intel {\n\tchain prerouting {\n'
                  f'\t\tcomment "threat_intel hosts4_b {old.updated}"\n\t}}\n}}\n')
        with patch.object(loader.subprocess, "check_output", return_value=chains), \
             patch.object(loader, "nft") as run:
            self.assertEqual(loader.apply(new, old, ["127.0.0.0/8"]), "delta +1 -1")
        self.assertEqual(run.call_count, 2)
        batch = run.call_args.args[0]
        self.assertIn("delete element inet threat_intel hosts4_b { 0.0.0.1 }", batch)
        self.assertIn("add element inet threat_intel hosts4_b { 0.0.0.2 }", batch)
        self.assertIn("priority -199", batch)
        self.assertLess(batch.index("ct direction reply return"), batch.index("counter drop"))
        self.assertLess(batch.index("@allow_ipv4 return"), batch.index("counter drop"))
        self.assertIn(f"hosts4_b {new.updated}", batch)
        self.assertNotIn("delete set", batch)

    def test_failed_staging_only_removes_the_unreferenced_set(self):
        snapshot = loader.Snapshot("2026-12-29T15:00:00Z", array("I", [1]), [], [], 1)
        active = 'chain prerouting {\ncomment "threat_intel hosts4_a 2026-12-29T14:00:00Z"\n}'
        with patch.object(loader, "metadata", side_effect=[active, ""]), \
             patch.object(loader, "nft", side_effect=[None, None, RuntimeError("full"), None]) as run:
            with self.assertRaisesRegex(RuntimeError, "full"):
                loader.apply(snapshot, None, ["127.0.0.0/8"])
        self.assertEqual(run.call_args.args[0], "delete set inet threat_intel hosts4_b")
        self.assertFalse(any("flush chain" in call.args[0] for call in run.call_args_list))
