import os, sys, tempfile, types, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import torswitch as t
REAL_ERRORS = t.firewall_errors

class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        d = tmp.name
        self.log = []
        def run(cmd, check=True):
            self.log.append(" ".join(cmd))
            return types.SimpleNamespace(returncode=1 if "-D" in cmd else 0, stdout="x\ny\n", stderr="")
        for name, val in dict(run=run, has=lambda b: True, STATE_DIR=d, UNIT_DIR=d,
                              STATE_FILE=d + "/state.json", TORRC=d + "/torrc",
                              RESOLV=d + "/resolv", RESOLV_STATE=d + "/r.json",
                              install_self=lambda: None, firewall_errors=lambda u: [], QUIET=True).items():
            p = mock.patch.object(t, name, val); p.start(); self.addCleanup(p.stop)
        Path(t.RESOLV).write_text("nameserver 9.9.9.9\n")
        Path(t.TORRC).write_text("ExitNodes {us}\n")

class Tests(Base):
    def test_country(self):
        self.assertEqual(t.parse_country("DE"), "de")
        for bad in ("deu", "d}", "d\n"):
            self.assertRaises(ValueError, t.parse_country, bad)

    def test_bridge_injection(self):
        f = t.STATE_DIR + "/b"
        good = "obfs4 1.2.3.4:443 " + "A" * 40 + " cert=" + "A" * 70 + " iat-mode=0"
        Path(f).write_text("Bridge " + good + "\n")
        self.assertEqual(t.load_bridges(f), [good])
        Path(f).write_text("SocksPort 0.0.0.0:9050\n")
        self.assertRaises(ValueError, t.load_bridges, f)

    def test_torrc_roundtrip(self):
        t.save_state(country="de", bridges=["obfs4 x"])
        with mock.patch.object(t, "pt_binary", lambda: "/usr/bin/obfs4proxy"):
            t.configure_torrc()
        text = Path(t.TORRC).read_text()
        for s in ("ExitNodes {de}", "StrictNodes 1", "UseBridges 1", "Bridge obfs4 x", t.DISABLED + "ExitNodes"):
            self.assertIn(s, text)
        t.unconfigure_torrc()
        self.assertEqual(Path(t.TORRC).read_text(), "ExitNodes {us}\n")

    def test_watchdog_locks_on_change(self):
        with mock.patch.object(t, "fw_fingerprint", lambda: ["changed"]):
            self.assertFalse(t.watch_once(["original"]))
        self.assertIn("iptables -w -A TORSWITCH_LOCK -j DROP", self.log)
        self.assertIn("ip6tables -w -I FORWARD 1 -j TORSWITCH_LOCK", self.log)

    def test_watchdog_heals_dns(self):
        with mock.patch.object(t, "fw_fingerprint", lambda: 1):
            self.assertTrue(t.watch_once(1))
        self.assertTrue(t.resolv_is_ours())

    def test_units_order(self):
        t.write_units()
        lock = Path(os.path.join(t.UNIT_DIR, t.LOCK_UNIT)).read_text()
        self.assertIn("Before=network-pre.target", lock)

    def test_remove_clears_lock(self):
        t.remove_chains()
        self.assertIn("iptables -w -X TORSWITCH_LOCK", self.log)

    def test_timeouts_are_not_pass(self):
        def down(**k): raise OSError
        with mock.patch.multiple(t, check_ip=down, udp_reply=lambda *a: None, probe=lambda *a, **k: "unknown",
                                 gateway=lambda: "192.168.1.1", firewall_intact=lambda: True, protection_state=lambda: "PROTECTED"):
            self.assertEqual([r for _, r in t.leak_results()][3:], [None] * 5)

    def test_dns_parser(self):
        q = t.dns_query(t.ONION)
        head = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        ans = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"
        self.assertTrue(t.onion_answer(head + q[12:] + ans + bytes([10, 200, 1, 1])))
        self.assertFalse(t.onion_answer(head + q[12:] + ans + bytes([8, 8, 8, 8])))
        self.assertFalse(t.onion_answer(b"junk"))

    def test_missing_filter_is_degraded(self):
        t.save_state(rules=["full"])
        with mock.patch.multiple(t, locked=lambda: False, rules_active=lambda: True, fw_fingerprint=lambda: ["partial"], resolv_is_ours=lambda: True):
            self.assertEqual(t.protection_state(), "DEGRADED")

    def test_lockdown_tries_ipv6_after_ipv4_failure(self):
        def run(cmd, check=True):
            self.log.append(cmd[0])
            if cmd[0] == "iptables": raise RuntimeError("x")
        with mock.patch.multiple(t, run=run, lock_missing=lambda: []):
            t.lockdown()
        self.assertIn("ip6tables", self.log)

    def test_partial_rollback_is_reported(self):
        def boom(): raise RuntimeError("x")
        with mock.patch.multiple(t, restore_resolv=boom, rules_active=lambda: False, locked=lambda: False):
            self.assertFalse(t.rollback())

    def test_on_when_locked_or_active(self):
        with mock.patch.object(t, "locked", lambda: True):
            t.cmd_on()
        with mock.patch.multiple(t, locked=lambda: False, rules_active=lambda: True, protection_state=lambda: "DEGRADED"):
            t.cmd_on()

    def test_main_dispatch(self):
        for argv in (["off"], ["recover"], ["leaktest"], ["doctor"]):
            with mock.patch.multiple(t, rules_active=lambda: False, locked=lambda: False,
                                     LOCK_FILE=t.STATE_DIR + "/lock"), \
                 mock.patch.object(t.os, "geteuid", lambda: 0), mock.patch.object(t.time, "sleep", lambda s: None), \
                 mock.patch.object(sys, "argv", ["torswitch", *argv]):
                try:
                    t.main()
                except SystemExit as e:
                    self.assertEqual((argv[0], e.code), ("leaktest", 1))
                t.release_lock()

    def fake(self, present=(), stdout=""):
        def run(cmd, check=True):
            key = (cmd[0], cmd[-1])
            code = 0 if "-S" in cmd and key in present else 1
            return types.SimpleNamespace(returncode=code, stdout=stdout, stderr="iptables: No chain/target/match by that name.")
        return mock.patch.object(t, "run", run)

    def test_filter_without_nat_is_still_active(self):
        with self.fake(present={("iptables", t.FLT_CHAIN)}):
            self.assertTrue(t.rules_active())

    def test_partial_lock_is_not_blocked(self):
        with self.fake(present={("iptables", t.LOCK_CHAIN)}):
            self.assertEqual(t.protection_state(), "PARTIAL")

    def test_failure_mid_apply_rolls_back(self):
        def boom(u): raise RuntimeError("ip6tables failed")
        with mock.patch.multiple(t, preflight=lambda p: "u", rules_active=lambda: False, locked=lambda: False,
                                 apply_rules=boom):
            self.assertRaises(SystemExit, t.cmd_on)

    def test_off_and_recover_report_failure(self):
        def boom(): raise RuntimeError("x")
        with mock.patch.multiple(t, unconfigure_torrc=boom, rules_active=lambda: False, locked=lambda: False):
            self.assertRaises(SystemExit, t.cmd_off)
            self.assertFalse(t.cmd_recover())

    def test_no_circuit_guess(self):
        self.assertIsNone(t.pick_current([{"id": "1", "hops": [{"ip": "a"}]}], "", "b"))

    def test_failed_check_clears_ip(self):
        def down(**k): raise OSError
        w = t.IPWatcher(); w.ip, w.is_tor = "1.1.1.1", True
        with mock.patch.object(t, "check_ip", down):
            w.fetch()
        self.assertEqual((w.ip, w.is_tor), (None, None))

    def test_truncated_dns_reply(self):
        head = b"\x12\x34\x83\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        self.assertFalse(t.onion_answer(head + t.dns_query(t.ONION)[12:]))

    def test_rules_before_tor_starts(self):
        order = []
        with mock.patch.multiple(t, preflight=lambda p: "u", rules_active=lambda: False, locked=lambda: False,
                                 apply_rules=lambda u: order.append("rules"), restart_tor=lambda: order.append("tor"),
                                 wait_bootstrap=lambda *a: None, ensure_circuits=lambda: None, verify_tor=lambda: None):
            t.cmd_on()
        self.assertEqual(order, ["rules", "tor"])

    def test_failed_on_rolls_back(self):
        def boom(*a): raise RuntimeError("x")
        with mock.patch.multiple(t, preflight=lambda p: "u", rules_active=lambda: False, locked=lambda: False,
                                 restart_tor=boom):
            self.assertRaises(SystemExit, t.cmd_on)
        self.assertIn("systemctl stop " + t.WATCHDOG_UNIT, self.log)

    def test_successful_on_off(self):
        with mock.patch.multiple(t, preflight=lambda p: "u", rules_active=lambda: False, locked=lambda: False,
                                 wait_bootstrap=lambda *a, **k: None, ensure_circuits=lambda: None,
                                 verify_tor=lambda: None):
            t.cmd_on("de"); t.cmd_off()
        self.assertIn("systemctl restart " + t.WATCHDOG_UNIT, self.log)
        self.assertEqual(Path(t.RESOLV).read_text(), "nameserver 9.9.9.9\n")

class Regressions(Base):
    def test_conflict_after_blank_line(self):
        original = "Log notice stdout\n\ncontrolport 9051\n"
        Path(t.TORRC).write_text(original)
        t.configure_torrc()
        self.assertIn("\n" + t.DISABLED + "controlport 9051\n", Path(t.TORRC).read_text())
        t.unconfigure_torrc()
        self.assertEqual(Path(t.TORRC).read_text(), original)

    def test_single_line_and_conflux_circuits(self):
        hops = ",".join(["$" + "A" * 40] * 3)
        for purpose in ("GENERAL", "CONFLUX_LINKED"):
            reply = f"250-circuit-status=7 BUILT {hops} PURPOSE={purpose}\r\n250 OK\r\n"
            circs = t.parse_circuits(reply)
            self.assertEqual(len(circs), 1)
            stream = "250-stream-status=1 SUCCEEDED 7 example.com:443\r\n250 OK\r\n"
            self.assertEqual(t.pick_current(circs, stream)["id"], "7")

    def test_debian_tor_unit(self):
        t.restart_tor()
        t.tor_is_active()
        self.assertIn("systemctl restart tor@default", self.log)
        self.assertNotIn("systemctl is-active --quiet tor", self.log)

    def test_boot_lock_fails_closed(self):
        def boom(u): raise RuntimeError("x")
        locked = []
        with mock.patch.multiple(t, apply_rules=boom, tor_user=lambda: "u",
                                 lockdown=lambda: locked.append(1) or []):
            self.assertRaises(RuntimeError, t.cmd_boot_lock)
        self.assertEqual(locked, [1, 1])  # before replacing rules, and again on failure

    @unittest.skipIf(os.name == "nt", "POSIX permission bits are not emulated on Windows")
    def test_resolv_readable_with_strict_umask(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        t.set_resolv()
        self.assertEqual(os.stat(t.RESOLV).st_mode & 0o777, 0o644)

class Privacy(Base):
    def test_udp_dns_is_rejected_by_filter(self):
        t.apply_rules("u")
        self.assertIn("iptables -w -A TORSWITCH_FLT -p udp --dport 53 -j REJECT", self.log)

    def test_no_web_request_when_off(self):
        calls = []
        with mock.patch.multiple(t, protection_state=lambda: "OFF", check_ip=lambda **k: calls.append(1)):
            t.IPWatcher().fetch()
            with self.assertRaises(SystemExit):
                t.cmd_newnym()
        self.assertEqual(calls, [])

    def test_dns_backup_follows_new_network(self):
        t.set_resolv()
        Path(t.RESOLV).write_text("nameserver 192.168.5.1\n")
        t.set_resolv()
        t.restore_resolv()
        self.assertEqual(Path(t.RESOLV).read_text(), "nameserver 192.168.5.1\n")

    def test_corrupt_dns_backup_does_not_stick(self):
        Path(t.RESOLV_STATE).write_text("{")
        self.assertRaises(RuntimeError, t.restore_resolv)
        t.restore_resolv()

    def test_failed_boot_still_starts_watchdog(self):
        with mock.patch.multiple(t, firewall_intact=lambda: False, lockdown=lambda: []):
            self.assertRaises(RuntimeError, t.cmd_boot_connect)
        self.assertIn("systemctl restart " + t.WATCHDOG_UNIT, self.log)

class Jail(Base):
    def test_refuses_when_off(self):
        with mock.patch.object(t, "protection_state", lambda: "OFF"):
            self.assertEqual(t.cmd_proxy(["nmap"]), 1)
        self.assertEqual(self.log, [])

    def test_command_options_reach_the_tool(self):
        seen = []
        with mock.patch.object(t, "cmd_proxy", lambda c: seen.append(c) or 0), \
             mock.patch.object(t.os, "geteuid", lambda: 0), \
             mock.patch.object(sys, "argv", ["torswitch", "-p", "nmap", "-p", "80", "-h"]):
            self.assertRaises(SystemExit, t.main)
        self.assertEqual(seen, [["nmap", "-p", "80", "-h"]])

    def test_jail_refuses_real_network(self):
        with mock.patch.object(t.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")]):
            self.assertEqual(t.cmd_jail("/nonexistent", ["true"]), 1)

class Review(Base):
    def test_unverifiable_chain_counts_as_present(self):
        r = types.SimpleNamespace(returncode=1, stdout="", stderr="table is incompatible, use nft")
        with mock.patch.multiple(t, run=lambda *a, **k: r, WARNINGS=[]):
            self.assertTrue(t.rules_active())

    def test_boot_lock_closes_before_replacing_rules(self):
        order = []
        with mock.patch.multiple(t, lock_missing=lambda: ["x"], lockdown=lambda: order.append("lock") or [],
                                 remove_chains=lambda **k: order.append(("remove", k)),
                                 apply_rules=lambda u: order.append("rules"), tor_user=lambda: "u",
                                 remove_lock=lambda: order.append("unlock"), locked=lambda: False):
            t.cmd_boot_lock()
        self.assertEqual(order, ["lock", ("remove", {"keep_lock": True}), "rules", "unlock"])

class Verify(Base):
    def test_boot_lock_failure_at_any_stage_locks_again(self):
        def boom(*a, **k): raise RuntimeError("x")
        stages = [dict(remove_chains=boom), dict(apply_rules=boom), dict(remove_lock=boom),
                  dict(locked=lambda: True), dict(firewall_errors=lambda u: ["bad"])]
        for stage in stages:
            locks = []
            fakes = dict(lock_missing=lambda: [], lockdown=lambda: locks.append(1) or [], tor_user=lambda: "u",
                         remove_chains=lambda **k: None, apply_rules=lambda u: None,
                         remove_lock=lambda: None, locked=lambda: False)
            fakes.update(stage)
            with mock.patch.multiple(t, **fakes):
                self.assertRaises(RuntimeError, t.cmd_boot_lock)
            self.assertEqual(locks, [1], stage)

    def test_unverified_rules_are_not_saved(self):
        with mock.patch.object(t, "firewall_errors", lambda u: ["bad"]):
            self.assertRaises(RuntimeError, t.apply_rules, "u")
        self.assertNotIn("rules", t.load_state())

    def test_validator_rejects_empty_firewall(self):
        empty = types.SimpleNamespace(returncode=1, stdout="", stderr="")
        with mock.patch.object(t, "run", lambda *a, **k: empty):
            self.assertEqual(len(REAL_ERRORS("u")), 10)

    def test_dropped_ip_is_not_restored_by_a_running_request(self):
        watcher = t.IPWatcher()
        def slow(**k):
            watcher.drop()  # protection changes while the request is in flight
            return {"IP": "1.2.3.4", "IsTor": True}
        with mock.patch.multiple(t, protection_state=lambda: "PROTECTED", check_ip=slow):
            watcher.fetch()
        self.assertIsNone(watcher.ip)

if __name__ == "__main__":
    unittest.main()
