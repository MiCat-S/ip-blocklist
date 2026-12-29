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

    def test_local_exemptions_limit_protocol_family_and_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            allow, ports = Path(tmp) / "allow", Path(tmp) / "ports"
            allow.write_text("127.0.0.0/8\n192.0.2.1 # admin\n")
            ports.write_text("4 443 8443 443\n6 443\n")
            with patch.object(loader, "ALLOW", allow), patch.object(loader, "PORTS", ports):
                self.assertEqual(loader.local_config(), (
                    ["127.0.0.0/8", "192.0.2.1/32"], {4: [443, 8443], 6: [443]}))
                ports.write_text("4 65536\n")
                with self.assertRaises(ValueError):
                    loader.local_config()
        rules = loader.rules(4, "a", "2026-12-29T15:00:00Z", [443, 8443])
        self.assertIn("--ctdir REPLY", rules[0])
        for rule, proto in zip(rules[1:3], ("tcp", "udp")):
            self.assertIn(f"-p {proto} -m addrtype --dst-type LOCAL", rule)
            self.assertIn("--dports 443,8443 -j RETURN", rule)
        self.assertIn("ti_allow4_a src -j RETURN", rules[3])
        self.assertIn("ti_addr4_a src -j DROP", rules[4])
        self.assertIn("ti_net4_a src -j DROP", rules[5])
        self.assertEqual(len(loader.rules(6, "a", "t", list(range(1, 17)))), 6)

    def test_refresh_checks_port_changes_and_same_size_allowlist_changes(self):
        snapshot = loader.Snapshot("2026-12-29T15:00:00Z", array("I", [1]), [], [], 1)
        data = loader.datasets(snapshot, ["192.0.2.1/32"])[4]
        names = {f"ti_{key}_a" for key in data}
        chain = loader.Chain("a", loader.rules(4, "a", snapshot.updated, [443]), True)
        counts = {f"ti_{key}_a": len(spec[0]) for key, spec in data.items()}
        with patch.object(loader, "entries", side_effect=counts.__getitem__), \
             patch.object(loader, "run", return_value="add ti_allow4_a 192.0.2.1") as saved:
            self.assertTrue(loader.matches(chain, 4, snapshot, data, [443], names))
            self.assertFalse(loader.matches(chain, 4, snapshot, data, [8443], names))
            saved.return_value = "add ti_allow4_a 192.0.2.2"
            self.assertFalse(loader.matches(chain, 4, snapshot, data, [443], names))

    def test_switch_only_replaces_the_owned_chain(self):
        before = loader.Chain("a", [], True)
        after = loader.Chain("b", loader.rules(6, "b", "t", []), True)
        with patch.object(loader, "run") as run:
            loader.switch(6, before, after)
        self.assertEqual(run.call_args.args, ("ip6tables-restore", "--wait", "10", "--noflush"))
        batch = run.call_args.kwargs["data"]
        self.assertIn("-F TI_BLOCKLIST\n", batch)
        self.assertIn("ti_net6_b src -j DROP", batch)
        self.assertNotIn("PREROUTING", batch)
        self.assertNotIn("ti_allow4", batch)
        self.assertTrue(batch.endswith("COMMIT\n"))

    def test_failed_ipv6_switch_restores_previous_ipv4_and_discards_new_sets(self):
        snapshot = loader.Snapshot("2026-12-29T15:00:00Z", array("I", [1]), [], [], 1)
        old = loader.Chain("a", [], True)
        staged = ["ti_allow4_b", "ti_addr4_b", "ti_net4_b", "ti_net6_b"]
        with patch.object(loader, "current_chain", return_value=old), \
             patch.object(loader, "load_set"), \
             patch.object(loader, "run", side_effect=["", "\n".join(staged), "", "", "", ""]) as run, \
             patch.object(loader, "switch", side_effect=[None, RuntimeError("reject IPv6"), None]) as switch:
            with self.assertRaisesRegex(RuntimeError, "reject IPv6"):
                loader.apply(snapshot, ["127.0.0.0/8"], {4: [], 6: []})
        self.assertEqual([c.args[0] for c in switch.call_args_list], [4, 6, 4])
        self.assertEqual(switch.call_args.args[2], old)
        self.assertEqual([c.args[2] for c in run.call_args_list if c.args[1] == "destroy"], staged)

    def test_existing_unrelated_chain_is_not_replaced(self):
        with patch.object(loader, "run", return_value="-N TI_BLOCKLIST\n-A TI_BLOCKLIST -j DROP\n"):
            with self.assertRaisesRegex(RuntimeError, "foreign"):
                loader.current_chain(4)
