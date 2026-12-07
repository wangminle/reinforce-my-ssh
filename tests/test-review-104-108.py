"""回归主机密钥、启动参数、认证进程、撤销路径和公钥词法的复核缺口。"""

import importlib
import unittest
from unittest.mock import patch


crypto = importlib.import_module("test-crypto-key-strength")
guides = crypto.g


class TestReview104To108(unittest.TestCase):
    def test_rsa_2048_host_key_warns_when_inventory_is_complete(self):
        for module in crypto.MODULES:
            with self.subTest(script=module.SCRIPT):
                system, path = crypto.TestHostKeys().host(module, "rsa", crypto.TEST_KEYS["rsa2048"])
                system.can("sshd -T", f"hostkey {path}\nrequiredrsasize 2048\n")
                effective = crypto.effective(module, system)
                summary = {"entries": [], "coverage_complete": True}
                for usable, expected in ((True, "warn"), (False, "unknown")):
                    system.set_stat(path, 0o100600 if usable else 0o100644, 0)
                    hosts = module.host_key_facts(system, effective, (9, 6))
                    checks = {item["item"]: item for item in module.assess_crypto_policy(effective, summary, hosts)}
                    self.assertEqual(checks["弱密钥"]["status"], expected, checks)

    def test_query_replays_multiple_safe_options_in_order(self):
        options = ["LogLevel=VERBOSE", "PubkeyAuthentication=yes"]
        for module in crypto.MODULES:
            with self.subTest(script=module.SCRIPT):
                system = crypto.stub(module)
                system.set_read(f"/proc/{crypto.LISTENER_PID}/cmdline",
                                "\0".join(["/usr/sbin/sshd", "-D", "-o", options[0], "-o", options[1], ""]))
                runtime = module.sshd_runtime_facts(system, module.process_chain(system)[0], crypto.MONITOR_PID)
                self.assertEqual((runtime["replayable"], runtime["options"]), (True, options))
                module.sshd_effective(system, "/etc/ssh/sshd_config", None, options)
                self.assertEqual(system.calls[-1][-4:], ["-o", options[0], "-o", options[1]])
                for bad in (("-o", options[0], "-o", "PidFile=/tmp/sshd.pid"),
                            ("-C", "user=x", "-C", "user=y"), ("-o", options[0]) * 65):
                    with self.assertRaises(module.EvidenceError):
                        module.validate_sshd_query(("-T", *bad))

    def test_accepted_from_exited_auth_child_needs_same_boot_monitor_record(self):
        child_pid = 4243
        accepted = crypto.auth_record("Accepted", "publickey", "ed", pid=child_pid, identifier="sshd-auth")
        accepted["_COMM"] = "sshd-auth"
        for module in crypto.MODULES:
            with self.subTest(script=module.SCRIPT):
                self.assertIn("Network child is on pid", module.JOURNAL_FILTERED[module.JOURNAL_FILTERED.index("-g") + 1])
                for stamp, parent, boot, expected in (
                    (703, crypto.MONITOR_PID, crypto.BOOT_ID, "pass"),
                    (703, crypto.MONITOR_PID, "other-boot", "unknown"),
                    (711, crypto.MONITOR_PID, crypto.BOOT_ID, "unknown"),
                    (699, crypto.MONITOR_PID, crypto.BOOT_ID, "unknown"),
                    (703, crypto.LISTENER_PID, crypto.BOOT_ID, "unknown"),
                ):
                    started = crypto.record(f"debug2: Network child is on pid {child_pid}", seconds=stamp,
                                            pid=parent, boot_id=boot, identifier="sshd-session")
                    system = crypto.stub(module, session_name="sshd-session", journal_records=[started, accepted])
                    result = crypto.session(module, system, (10, 0))
                    self.assertEqual(result["status"], expected, result)
                    if expected == "pass":
                        self.assertEqual(result["instance"]["monitor"]["pid"], crypto.MONITOR_PID)

    def test_live_child_birth_and_parent_must_match(self):
        child_pid = 4243
        accepted = crypto.auth_record("Accepted", "publickey", "ed", pid=child_pid, identifier="sshd-auth")
        for module in crypto.MODULES:
            with self.subTest(script=module.SCRIPT):
                for child_start, expected in ((703, "pass"), (720, "unknown")):
                    system = crypto.stub(module, session_name="sshd-session", journal_records=[accepted])
                    system.set_read(f"/proc/{child_pid}/status",
                                    crypto.guide_support.proc_status(child_pid, "sshd-auth", crypto.MONITOR_PID))
                    system.set_read(f"/proc/{child_pid}/stat",
                                    crypto.guide_support.proc_stat(child_pid, "sshd-auth", crypto.MONITOR_PID, child_start))
                    self.assertEqual(crypto.session(module, system, (10, 0))["status"], expected)

    def test_journal_boot_id_matches_kernel_uuid_without_dashes(self):
        accepted = crypto.auth_record("Accepted", "publickey", "ed", boot_id=crypto.BOOT_ID.replace("-", ""))
        for module in crypto.MODULES:
            with self.subTest(script=module.SCRIPT):
                system = crypto.stub(module, journal_records=[accepted], session_name="sshd-session")
                self.assertEqual(crypto.session(module, system, (10, 0))["status"], "pass")

    def test_krl_reaches_both_reboot_checks_while_revocation_remains_unknown(self):
        path = "/etc/ssh/revoked.krl"
        for module in (crypto.STAGE0, crypto.STAGE2):
            with self.subTest(script=module.SCRIPT):
                system = crypto.stub(module, auth={"revokedkeys": path})
                system.touch_file(path)
                system.set_read(path, "SSHKRL\n\x00\x01\x02")
                args = ["--port", "62207", "--user", "fenix", "--allow", "203.0.113.0/24"]
                collect = module.collect if module is crypto.STAGE0 else module.resolve_context
                with (patch.object(module, "is_root", return_value=True),
                      patch.object(module, "reboot_facts", wraps=module.reboot_facts) as reboot):
                    result = collect(system, module.parse_args(args))
                self.assertIn(path, reboot.call_args.args[1])
                self.assertTrue(result["account"]["auth_sources"]["revoked"]["unknown"])

    def test_only_leading_hash_starts_a_comment(self):
        for module in crypto.MODULES:
            with self.subTest(script=module.SCRIPT):
                entry = module.authorized_key_entry('command="echo # visible" ' + crypto.TEST_KEYS["ed"], 2)
                self.assertEqual(entry["grade"], "strong")
                self.assertTrue(entry["options"]["restricted"])
                self.assertIsNone(entry["options"]["invalid"])
                self.assertIsNone(module.authorized_key_entry("  # full comment", 1))
                bad = module.authorized_key_entry(crypto.TEST_KEYS["ed"].split()[0] + " #invalid", 3)
                self.assertEqual(bad["grade"], "unknown")

    def test_partial_hint_accounts_for_current_log_level(self):
        for module in crypto.MODULES:
            with self.subTest(script=module.SCRIPT):
                for level, hint in (("INFO", "临时调到 VERBOSE"), ("DEBUG1", "核对 journal"), ("DEBUG3", "核对 journal")):
                    system = crypto.stub(module, auth={"authenticationmethods": "publickey,publickey", "loglevel": level})
                    result = crypto.session(module, system)
                    self.assertEqual(result["status"], "unknown")
                    self.assertTrue(any(hint in item for item in result["hints"]), result)

    def test_version_reports_observed_mixed_dump_without_altering_keys(self):
        for module in crypto.MODULES:
            with self.subTest(script=module.SCRIPT):
                system = guides.make_stub(module, version=None, dump_defaults=False)
                system.can("sshd -T", "RequiredRSASize 2048\nport 22\n")
                effective = crypto.effective(module, system)
                self.assertEqual(effective, {"requiredrsasize": ["2048"], "port": ["22"]})
                self.assertIn("转储指令名使用原大小写（10.4 起）", module.openssh_version(system, effective)["capabilities"])


if __name__ == "__main__":
    unittest.main()
