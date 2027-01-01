import ipaddress
import json
import subprocess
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

    def test_manual_cidrs_survive_aggregation_and_pass_loader(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            cfg_path = root / "sources.json"
            dist_dir = root / "dist"
            cfg = {
                "max_ipv4_prefix": 24, "max_ipv6_prefix": 48,
                "min_healthy_sources": 1, "min_total_ipv4": 1,
                "protected_ipv4": ["1.1.1.1/32"],
                "sources": [{"name": "fake", "url": "https://example.invalid/list"}],
                "manual_cidrs": ["203.0.113.0/24", "2001:db8:1234::/48"],
            }
            cfg["manual_cidrs"] = ["8.8.8.0/24", "2606:4700:4700::/48"]
            cfg_path.write_text(json.dumps(cfg))
            fake_v4 = {(i, i) for i in range(0x09090001, 0x09090001 + 30000, 3)}
            with patch.object(aggregate, "CONFIG_PATH", cfg_path), \
                 patch.object(aggregate, "DIST_DIR", dist_dir), \
                 patch.object(aggregate, "read_source", return_value=(fake_v4, set(), 0)):
                self.assertEqual(aggregate.main(), 0)
            snap = loader.read_snapshot(dist_dir / "blocklist-all.txt")
            self.assertIn("8.8.8.0/24", snap.ranges)
            self.assertIn("2606:4700:4700::/48", snap.ipv6)
            self.assertEqual(snap.v4_count, 10001)

            # Protected address overlap is rejected loudly.
            cfg["manual_cidrs"] = ["1.1.1.0/24"]
            cfg_path.write_text(json.dumps(cfg))
            with patch.object(aggregate, "CONFIG_PATH", cfg_path), \
                 patch.object(aggregate, "DIST_DIR", dist_dir), \
                 patch.object(aggregate, "read_source", return_value=(fake_v4, set(), 0)):
                with self.assertRaises(ValueError):
                    aggregate.main()

    def test_collapse_is_exact_across_overlaps_and_holes(self):
        nets = [ipaddress.ip_network(x) for x in ["1.2.3.0/30", "1.2.3.1/32", "1.2.3.4/32",
                                                 "1.2.3.6/31", "1.2.3.8/29", "2.3.4.5/32"]]
        pairs = [(int(n.network_address), int(n.broadcast_address)) for n in nets]
        self.assertEqual(list(aggregate.collapse_v4(pairs)), list(map(str, ipaddress.collapse_addresses(nets))))


class LoaderTests(unittest.TestCase):
    def test_mirror_reuses_matching_release_and_still_refreshes_asn(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache, policy = Path(tmp) / "list", Path(tmp) / "asn.json"
            stamp = "2026-12-29T15:00:00Z"
            cache.write_text(f"# list\n# Updated: {stamp}\n")
            policy.write_text(json.dumps({"asn": 64500, "prefixes": {
                "ipv4": ["1.2.3.0/24"], "ipv6": ["2606:4700::/48"]}}))
            stats = {"updated_at": stamp, "ipv4_intervals": 10000, "ipv6_intervals": 1}
            snapshot = loader.Snapshot(stamp, array("I"), [], ["2606:4700::/48"], 10000)
            base = "https://gh-proxy.com/" + loader.BASE
            with patch.object(loader, "BASE", base), patch.object(loader, "CACHE", cache), \
                 patch.object(loader, "ASN_FILE", policy), patch.object(loader.os, "umask"), \
                 patch.object(loader, "local_config", return_value=(["127.0.0.0/8"], {4: [], 6: []})), \
                 patch.object(loader.subprocess, "check_output", return_value=json.dumps(stats)) as get, \
                 patch.object(loader.subprocess, "run") as download, \
                 patch.object(loader, "read_snapshot", return_value=snapshot) as read, \
                 patch.object(loader, "fetch_origin", return_value=loader.read_origin(policy)) as routes, \
                 patch.object(loader, "apply", return_value="unchanged") as apply, \
                 patch.object(loader, "open", return_value=(Path(tmp) / "lock").open("w"), create=True), \
                 patch("sys.argv", ["loader"]):
                loader.main()
            self.assertEqual(get.call_args.args[0][-1], base + "/main/dist/stats.json")
            read.assert_called_once_with(cache)
            download.assert_not_called()
            routes.assert_called_once()
            self.assertEqual(apply.call_args.args[0].origin, loader.read_origin(policy))

    def test_mirror_downloads_changed_or_unverified_releases_and_rejects_older_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache, dest = Path(tmp) / "list", Path(tmp) / "new"
            stamp = "2026-12-29T15:00:00Z"
            cache.write_text(f"# list\n# Updated: {stamp}\n")
            snapshot = loader.Snapshot(stamp, array("I"), [], [], 10000)
            with patch.object(loader, "BASE", "https://gh-proxy.com/" + loader.BASE), \
                 patch.object(loader, "CACHE", cache), patch.object(loader, "read_snapshot", return_value=snapshot), \
                 patch.object(loader.subprocess, "check_output") as get, patch.object(loader.subprocess, "run") as download:
                for body in ({"updated_at": stamp, "ipv4_intervals": 10001, "ipv6_intervals": 0},
                             {"updated_at": "2026-12-30T15:00:00Z"}):
                    get.return_value = json.dumps(body)
                    loader.fetch_public("main", dest)
                    download.assert_called_once()
                    download.reset_mock()
                get.side_effect = subprocess.CalledProcessError(28, "curl")
                with patch("sys.stderr") as err:
                    loader.fetch_public("main", dest)
                    err.write.assert_called()
                download.assert_called_once()
                get.reset_mock()
                snapshot.updated = "2026-12-28T15:00:00Z"
                with self.assertRaisesRegex(ValueError, "stale feed"):
                    loader.fetch_public("pinned", dest)
                get.assert_not_called()
                self.assertIn(loader.BASE + "/pinned/dist/blocklist-all.txt", download.call_args.args[0])

    def test_origin_uses_configured_github_mirror_and_rejects_wrong_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "origin.json"
            doc = {"asn": 64500, "prefixes": {"ipv4": ["1.2.3.0/24"], "ipv6": ["2606:4700::/48"]}}
            path.write_text(json.dumps(doc))
            with patch.object(loader, "BASE", "https://mirror.test/" + loader.BASE), \
                 patch.object(loader.subprocess, "run") as fetch:
                origin = loader.fetch_origin(64500, path)
                url = "https://mirror.test/https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/64500/aggregated.json"
                self.assertIn(url, fetch.call_args.args[0])
                self.assertEqual(origin.prefixes, {4: ["1.2.3.0/24"], 6: ["2606:4700::/48"]})
                with self.assertRaisesRegex(ValueError, "expected AS"):
                    loader.fetch_origin(64501, path)
            for invalid in ([], ["::/0"], ["1.2.3.0/24"], ["fc00::/7"]):
                doc["prefixes"]["ipv6"] = invalid
                path.write_text(json.dumps(doc))
                with self.assertRaises(ValueError):
                    loader.read_origin(path)

    def test_origin_is_after_exceptions_and_rechecks_same_length_routes(self):
        origin = loader.Origin(64500, {4: ["1.2.3.0/24"], 6: ["2606:4700::/48"]})
        snapshot = loader.Snapshot("2026-12-29T15:00:00Z", array("I"), [], [], 0, origin)
        lines = loader.rules(4, "a", snapshot.updated, [443], origin)
        self.assertIn("ti_allow4_a src -j RETURN", lines[3])
        self.assertIn("ti_asn4_a src -m comment --comment AS64500 -j DROP", lines[4])
        self.assertIn("ti_addr4_a src -j DROP", lines[5])
        sets = loader.datasets(snapshot, ["127.0.0.0/8"])[6]
        names = {"ti_net6_b", "ti_asn6_b"}
        chain = loader.Chain("b", loader.rules(6, "b", snapshot.updated, [], origin), True)
        with patch.object(loader, "entries", side_effect=[0, 1, 0, 1]), \
             patch.object(loader, "run", return_value="add ti_asn6_b 2606:4700::/48"):
            self.assertTrue(loader.matches(chain, 6, snapshot, sets, [], names))
            origin.prefixes[6][0] = "2606:4700:1::/48"
            self.assertFalse(loader.matches(chain, 6, snapshot, sets, [], names))

    def test_optional_origin_failure_keeps_routes_but_refreshes_public_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "blocklist"
            policy = Path(tmp) / "asn.json"
            doc = {"asn": 64500, "prefixes": {"ipv4": ["1.2.3.0/24"], "ipv6": ["2606:4700::/48"]}}
            policy.write_text(json.dumps(doc))
            snapshot = loader.Snapshot("2026-12-29T15:00:00Z", array("I"), [], [], 0)
            def download(args, check):
                Path(args[-1]).write_text("public update")
            with patch.object(loader, "CACHE", cache), patch.object(loader, "ASN_FILE", policy), \
                 patch.object(loader, "local_config", return_value=(["127.0.0.0/8"], {4: [], 6: []})), \
                 patch.object(loader, "read_snapshot", return_value=snapshot), \
                 patch.object(loader, "fetch_origin", side_effect=subprocess.CalledProcessError(28, "curl")), \
                 patch.object(loader.subprocess, "run", side_effect=download), \
                 patch.object(loader, "apply", return_value="replaced") as apply, \
                 patch.object(loader, "open", return_value=(Path(tmp) / "lock").open("w"), create=True), \
                 patch("sys.argv", ["loader"]), patch.object(loader.os, "umask"):
                with self.assertRaisesRegex(RuntimeError, "kept cached AS64500"):
                    loader.main()
            self.assertEqual(apply.call_args.args[0].origin, loader.read_origin(policy))
            self.assertEqual(json.loads(policy.read_text()), doc)
            self.assertEqual(cache.read_text(), "public update")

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
