"""独立复核 CHK-071 后的残余边界回归（BUG-097～101、103 补闭环）。

全部通过 StubSystem 内存桩件运行，不接触真实系统、不改动远端。
运行：python3 tests/run-tests.py
"""
import importlib
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
guide_support = importlib.import_module("guide-support")
g = importlib.import_module("test-guides")
crypto = importlib.import_module("test-crypto-key-strength")
fixtures = importlib.import_module("key-fixtures")

STAGE0, STAGE1, STAGE2 = g.STAGE0, g.STAGE1, g.STAGE2
MODULES = (STAGE0, STAGE1, STAGE2)
TEST_KEYS = fixtures.TEST_KEYS
FP = crypto.FP
BTIME = crypto.BTIME
HARDENED = crypto.HARDENED
CONFIG_FILES = crypto.CONFIG_FILES
LISTENER_PID = guide_support.LISTENER_PID


class TestBug097CertificateFollowups(unittest.TestCase):
    def test_cert_debug3_signature_algorithm_with_cert_suffix(self):
        detail = "RSA-CERT %s ID test-user (serial 9) CA ED25519 %s" % (FP["rsa3072"], FP["ca"])
        accepted = crypto.record(
            "Accepted publickey for fenix from 203.0.113.9 port 54321 ssh2: " + detail)
        sha2_debug = crypto.record(
            "debug3: userauth_pubkey: have rsa-sha2-512-cert-v01@openssh.com signature for RSA-CERT %s CA ED25519 %s"
            % (FP["rsa3072"], FP["ca"]), seconds=709.5)
        sha1_debug = crypto.record(
            "debug3: userauth_pubkey: have ssh-rsa-cert-v01@openssh.com signature for RSA-CERT %s CA ED25519 %s"
            % (FP["rsa3072"], FP["ca"]), seconds=709.5)
        permissive = dict(HARDENED, requiredrsasize="3072",
                          pubkeyacceptedalgorithms="rsa-sha2-512-cert-v01@openssh.com,ssh-rsa-cert-v01@openssh.com")
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                # 正向：即使策略仍允许 ssh-rsa-cert，DEBUG3 的 rsa-sha2-512-cert 签名日志也能证明本次使用 SHA-2。
                system = crypto.stub(module, lines=["cert-authority " + TEST_KEYS["ca"]],
                                     auth=permissive, journal_records=[sha2_debug, accepted])
                result = crypto.session(module, system)
                self.assertEqual((result["status"], result["complete"], result["rsa_sha2"]),
                                 ("pass", True, True), result)
                self.assertEqual(result["signature"], "rsa-sha2-512-cert-v01@openssh.com")
                # 负向：DEBUG3 记录使用 ssh-rsa-cert-v01@openssh.com 必须判 fail。
                system = crypto.stub(module, lines=["cert-authority " + TEST_KEYS["ca"]],
                                     auth=permissive, journal_records=[sha1_debug, accepted])
                result = crypto.session(module, system)
                self.assertEqual((result["status"], result["complete"], result["rsa_sha2"]),
                                 ("fail", False, False), result)
                self.assertIn("SHA-1", result["detail"])

    def test_ed25519_cert_signed_by_rsa_ca_requires_sha2_ca_signature(self):
        detail = "ED25519-CERT %s ID test-user (serial 12) CA RSA %s" % (FP["ed"], FP["rsa2048"])
        accepted = crypto.record(
            "Accepted publickey for fenix from 203.0.113.9 port 54321 ssh2: " + detail)
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                # RSA CA 但 CASignatureAlgorithms 仍允许 ssh-rsa：即使底层是 Ed25519 证书也不能 pass。
                weak_ca_policy = dict(HARDENED, casignaturealgorithms="rsa-sha2-512,ssh-rsa")
                system = crypto.stub(module, lines=["cert-authority " + TEST_KEYS["rsa2048"]],
                                     auth=weak_ca_policy, journal_records=[accepted])
                result = crypto.session(module, system)
                self.assertEqual((result["status"], result["complete"]), ("unknown", False), result)
                self.assertIn("CA", result["detail"])
                # CASignatureAlgorithms 已排除 ssh-rsa 且未漂移：RSA-2048 CA 应带 legacy warn 并记 rsa_sha2=True。
                system = crypto.stub(module, lines=["cert-authority " + TEST_KEYS["rsa2048"]],
                                     auth=HARDENED, journal_records=[accepted])
                result = crypto.session(module, system)
                self.assertEqual((result["status"], result["complete"], result["rsa_sha2"]),
                                 ("warn", True, True), result)

    def test_legacy_ca_grade_preserved_and_pending_ca_blocked(self):
        detail = "RSA-CERT %s ID test-user (serial 15) CA RSA %s" % (FP["rsa3072"], FP["rsa2048"])
        accepted = crypto.record(
            "Accepted publickey for fenix from 203.0.113.9 port 54321 ssh2: " + detail)
        strong_floor = dict(HARDENED, requiredrsasize="3072",
                            pubkeyacceptedalgorithms="rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com")
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                # 底层 RequiredRSASize=3072，但签发 CA 为 RSA-2048（legacy）：不得被覆盖为 pass。
                system = crypto.stub(module, lines=["cert-authority " + TEST_KEYS["rsa2048"]],
                                     auth=strong_floor, journal_records=[accepted])
                result = crypto.session(module, system)
                self.assertEqual((result["status"], result["complete"]), ("warn", True), result)
                # CA 带未核实 from= 限制（status=pending）：不得静默通过。
                system = crypto.stub(module, lines=['cert-authority,from="10.0.0.1" ' + TEST_KEYS["rsa2048"]],
                                     auth=strong_floor, journal_records=[accepted])
                result = crypto.session(module, system)
                self.assertEqual((result["status"], result["complete"]), ("unknown", False), result)


class TestBug098RuntimeFollowups(unittest.TestCase):
    def test_host_flags_and_non_benign_flags_are_not_replayable(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                for cmdline in (
                    "/usr/sbin/sshd\0-D\0-h\0/etc/ssh/custom_host_key\0",
                    "/usr/sbin/sshd\0-D\0-c\0/etc/ssh/custom_cert\0",
                    "/usr/sbin/sshd\0-D\0-p\02222\0",
                    "/usr/sbin/sshd\0-D\0-E\0/tmp/sshd.log\0",
                    "/usr/sbin/sshd\0-D\0-h/etc/ssh/custom_host_key\0",
                ):
                    system = crypto.stub(module, auth=HARDENED)
                    system.set_read("/proc/%d/cmdline" % LISTENER_PID, cmdline)
                    facts = module.sshd_runtime_facts(system, module.process_chain(system)[0], guide_support.MONITOR_PID)
                    self.assertFalse(facts["replayable"], cmdline)
                # 紧贴的 -f/path 应正确解析配置路径且可重放。
                system = crypto.stub(module, auth=HARDENED)
                system.set_read("/proc/%d/cmdline" % LISTENER_PID, "/usr/sbin/sshd\0-D\0-f/etc/ssh/custom.conf\0")
                facts = module.sshd_runtime_facts(system, module.process_chain(system)[0], guide_support.MONITOR_PID)
                self.assertEqual((facts["replayable"], facts["config"]), (True, "/etc/ssh/custom.conf"))

    def test_custom_config_include_tree_is_expanded_for_drift(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = g.make_stub(module, auth=HARDENED)
                system.touch_file("/etc/ssh/custom.conf")
                system.set_read("/etc/ssh/custom.conf", "Include /etc/ssh/custom.d/*.conf\n")
                system.touch_dir("/etc/ssh/custom.d", ["10-auth.conf"])
                system.touch_file("/etc/ssh/custom.d/10-auth.conf")
                system.set_read("/etc/ssh/custom.d/10-auth.conf", "PermitRootLogin no\n")
                files = module.sshd_config_files(system, "/etc/ssh/custom.conf")
                self.assertIn("/etc/ssh/custom.conf", files)
                self.assertIn("/etc/ssh/custom.d/10-auth.conf", files)

    def test_mfa_reload_between_partial_and_accepted_blocks_non_drift(self):
        lines = [TEST_KEYS["rsa3072"], TEST_KEYS["ed"]]
        first = crypto.auth_record("Partial", "publickey", "rsa3072", seconds=709.2)
        sighup = crypto.record("Received SIGHUP; restarting.", seconds=709.6, pid=LISTENER_PID)
        second = crypto.auth_record("Accepted", "publickey", "ed", seconds=710.0)
        mfa = dict(HARDENED, authenticationmethods="publickey,publickey", loglevel="VERBOSE")
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = crypto.stub(module, lines=lines, auth=mfa, journal_records=[first, sighup, second])
                # 配置在 Partial(709.2) 之后、SIGHUP(709.6) 之前改动：首因素发生在重载之前，不得判未漂移。
                system.mtimes[CONFIG_FILES[0]] = BTIME + 709.4
                result = crypto.session(module, system)
                self.assertFalse(result["non_drift"], result)
                self.assertEqual((result["status"], result["complete"]), ("unknown", False), result)


class TestBug099Stage2Followups(unittest.TestCase):
    def test_candidate_validation_replays_options_and_checks_user_vs_root_semantics(self):
        system = g.make_stub(STAGE2, session_port=62207, listeners=[62207], disk_ports=(62207,),
                             backup=True, auth=HARDENED, allowlist_rules=g.ALLOW_RULES)
        system.set_read("/proc/%d/cmdline" % LISTENER_PID,
                        "/usr/sbin/sshd\0-D\0-f\0/etc/ssh/custom.conf\0-o\0LogLevel=VERBOSE\0")
        system.touch_file("/etc/ssh/custom.conf")
        system.set_read("/etc/ssh/custom.conf", "Include /etc/ssh/sshd_config.d/*.conf\n")
        system.mtimes["/etc/ssh/custom.conf"] = BTIME - 86400
        options = STAGE2.parse_args(["--port", "62207", "--user", "fenix", "--allow", "203.0.113.0/24"])
        ctx = STAGE2.resolve_context(system, options)
        command = STAGE2.candidate_validation_command(ctx, "publickey")
        self.assertIn("-f /etc/ssh/custom.conf", command)
        self.assertIn("-o LogLevel=VERBOSE", command)

        # 提取内嵌 Python 候选校验脚本并用假 sudo/sshd 实测用户/root 不同语义。
        marker = "<<'SSH_CANDIDATE_PY'"
        self.assertIn(marker, command)
        script_body = command.split(marker, 1)[1].split("\n", 1)[1].rsplit("SSH_CANDIDATE_PY", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            fake_sudo = Path(directory) / "sudo"
            fake_sudo.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys\n"
                "args = sys.argv[1:]\n"
                "ctx = args[args.index('-C') + 1] if '-C' in args else ''\n"
                "mode = os.environ['MODE']\n"
                "if ctx.startswith('user=root,'):\n"
                "    if mode == 'root-open':\n"
                "        print('permitrootlogin yes')\n"
                "    else:\n"
                "        # root 更严格地禁用 pubkeyauthentication=no 时，只要 permitrootlogin=no 仍应放行。\n"
                "        print('permitrootlogin no\\npubkeyauthentication no\\nauthenticationmethods any')\n"
                "else:\n"
                "    if mode == 'user-pass':\n"
                "        print('permitrootlogin no\\npubkeyauthentication yes\\npasswordauthentication yes\\nauthenticationmethods publickey')\n"
                "    else:\n"
                "        # OpenSSH 8.2 的转储只有旧名 challengeresponseauthentication；必须核对其值，不能当作缺失放行。\n"
                "        print('permitrootlogin no\\npubkeyauthentication yes\\npasswordauthentication no\\nchallengeresponseauthentication no\\nauthenticationmethods publickey')\n",
                encoding="utf-8",
            )
            fake_sudo.chmod(0o755)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ.get("PATH", ""))
            ok = subprocess.run([sys.executable, "-c", script_body], env=dict(env, MODE="ok"),
                                capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)
            for bad_mode in ("root-open", "user-pass"):
                bad = subprocess.run([sys.executable, "-c", script_body], env=dict(env, MODE=bad_mode),
                                     capture_output=True, text=True)
                self.assertNotEqual(bad.returncode, 0, bad_mode)

    def test_hardening_preemptions_checks_custom_config_and_match_wrapped_include(self):
        system = g.make_stub(STAGE2, auth=HARDENED)
        # 自定义主配置未 Include 20-hardening.conf：必须提示冲突，不能以为 drop-in 会生效。
        system.touch_file("/etc/ssh/custom.conf")
        system.set_read("/etc/ssh/custom.conf", "Port 62207\n")
        self.assertTrue(STAGE2.hardening_preemptions(system, "publickey", "/etc/ssh/custom.conf"))
        # Include 落在 Match 块之后：20-hardening.conf 不会全局生效。
        system.set_read("/etc/ssh/sshd_config", "Match User deploy\nInclude /etc/ssh/sshd_config.d/*.conf\n")
        self.assertTrue(STAGE2.hardening_preemptions(system, "publickey", "/etc/ssh/sshd_config"))


class TestBug101HostKeyFollowups(unittest.TestCase):
    def host(self, module, name, public, system=None):
        system = system or g.make_stub(module, auth={})
        system.set_stat("/etc/ssh", 0o40755, 0)
        path = "/etc/ssh/ssh_host_%s_key" % name
        system.touch_file(path)
        system.set_stat(path, 0o100600, 0)
        system.touch_file(path + ".pub")
        system.set_read(path + ".pub", public + "\n")
        return system, path

    def test_agent_with_disk_key_and_orphan_cert_mark_coverage_incomplete(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                # 磁盘有合法 Ed25519，但同时配置了 HostKeyAgent：代理内密钥未覆盖，不得报 pass/na。
                system, ed = self.host(module, "ed25519", TEST_KEYS["ed"])
                system.can("sshd -T", "hostkey %s\nhostkeyagent /run/ssh-agent.sock\n" % ed)
                facts = module.host_key_facts(system, crypto.effective(module, system), (9, 6))
                self.assertFalse(facts["coverage_complete"])
                result = {item["item"]: item for item in module.assess_crypto_policy(
                    {"requiredrsasize": "2048"}, {"entries": [], "coverage_complete": True}, facts, (9, 6))}
                self.assertEqual(result["弱密钥"]["status"], "unknown")
                self.assertEqual(result["RequiredRSASize"]["status"], "unknown")

                # 孤立的 HostCertificate（不匹配任何 HostKey）：coverage_complete 必须为 False。
                system, rsa = self.host(module, "rsa", TEST_KEYS["rsa3072"])
                system.can("sshd -T", "hostkey %s\nhostcertificate /etc/ssh/orphan-cert.pub\n" % rsa)
                system.touch_file("/etc/ssh/orphan-cert.pub")
                system.set_read("/etc/ssh/orphan-cert.pub", TEST_KEYS["hostcert"] + "\n")
                facts = module.host_key_facts(system, crypto.effective(module, system), (9, 6))
                self.assertFalse(facts["coverage_complete"])
                result = {item["item"]: item for item in module.assess_crypto_policy(
                    {"requiredrsasize": "2048"}, {"entries": [], "coverage_complete": True}, facts, (9, 6))}
                self.assertEqual(result["弱密钥"]["status"], "unknown")

    def test_zero_host_keys_on_disk_reports_unknown(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = g.make_stub(module, auth={}, host_key=False) if "host_key" in g.make_stub.__code__.co_varnames else g.make_stub(module, auth={})
                # 确保默认主机密钥路径均不存在。
                for path in module.DEFAULT_HOST_KEY_FILES:
                    system.files.discard(path)
                    system.files.discard(path + ".pub")
                    system.reads.pop(path + ".pub", None)
                facts = module.host_key_facts(system, crypto.effective(module, system), (9, 6))
                self.assertFalse(facts["coverage_complete"])
                result = {item["item"]: item for item in module.assess_crypto_policy(
                    {"requiredrsasize": "2048"}, {"entries": [], "coverage_complete": True}, facts, (9, 6))}
                self.assertEqual(result["弱密钥"]["status"], "unknown")
                self.assertEqual(result["RequiredRSASize"]["status"], "unknown")


class TestBug103Stage1Followups(unittest.TestCase):
    def test_custom_system_path_never_chowns_etc_ssh_or_default_authorized_keys(self):
        system = g.make_stub(STAGE1, auth=dict(HARDENED, authorizedkeysfile="/etc/ssh/new_keys"))
        options = STAGE1.parse_args(["--port", "62207", "--user", "fenix"])
        ctx = STAGE1.resolve_context(system, options)
        steps = {item["id"]: item for item in STAGE1.build_steps(system, options, ctx)}
        commands = "\n".join(steps["2-account"]["do"])
        self.assertIn("/etc/ssh/new_keys", commands)
        self.assertNotIn("install -d -m 700 -o fenix", commands)
        self.assertFalse(any(line.lstrip().startswith("ssh-copy-id") for line in steps["2-account"]["do"]))
        self.assertNotIn("/.ssh/authorized_keys", commands)

    def test_authorized_keys_file_none_never_emits_ssh_copy_id(self):
        system = g.make_stub(STAGE1, auth=dict(HARDENED, authorizedkeysfile="none",
                                               authorizedkeyscommand="/usr/local/bin/fetch-keys"))
        options = STAGE1.parse_args(["--port", "62207", "--user", "fenix"])
        ctx = STAGE1.resolve_context(system, options)
        steps = {item["id"]: item for item in STAGE1.build_steps(system, options, ctx)}
        commands = "\n".join(steps["2-account"]["do"])
        self.assertFalse(any(line.lstrip().startswith("ssh-copy-id") for line in steps["2-account"]["do"]))
        self.assertNotIn("/.ssh/authorized_keys", commands)
        self.assertIn("AuthorizedKeysCommand", commands)


if __name__ == "__main__":
    unittest.main()
