"""CHK-073 复核重开项（BUG-098/099/101/103）与 DOC-032 的回归。

全部通过 StubSystem 内存桩件、临时假 sudo 运行，不接触真实系统、不改动远端。
运行：python3 tests/run-tests.py
"""
import importlib
import os
import subprocess
import sys
import tempfile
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
BTIME = crypto.BTIME
HARDENED = crypto.HARDENED
CONFIG_FILES = crypto.CONFIG_FILES
LISTENER_PID = guide_support.LISTENER_PID
MONITOR_PID = guide_support.MONITOR_PID
LISTENER_TITLE = "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\0"


def reload_pair(reload_at, listening=True):
    records = [crypto.record("Received SIGHUP; restarting.", seconds=reload_at, pid=LISTENER_PID)]
    if listening:
        records.append(crypto.record("Server listening on 0.0.0.0 port 22.", seconds=reload_at + 0.1,
                                     pid=LISTENER_PID))
    return records


class TestBug098GenerationBinding(unittest.TestCase):
    def evidence(self, module, config_mtime, records, key="rsa2048"):
        system = crypto.stub(module, lines=[TEST_KEYS[key]], auth=HARDENED, key=key)
        system.mtimes[CONFIG_FILES[0]] = BTIME + config_mtime
        system.can("journalctl", guide_support.journal_json(
            records + [crypto.auth_record("Accepted", "publickey", key)]))
        return crypto.session(module, system)

    def test_connection_born_before_reload_is_drift(self):
        # 连接进程 700 出生、配置 705 修改、监听者 707 重载、710 才完成认证：旧连接用的是 700 时的策略。
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                result = self.evidence(module, 705, reload_pair(707))
                self.assertFalse(result["non_drift"], result)
                self.assertEqual((result["status"], result["complete"]), ("unknown", False), result)

    def test_reload_before_birth_with_later_config_is_not_drift(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                result = self.evidence(module, 650, reload_pair(655))
                self.assertTrue(result["non_drift"], result)
                self.assertEqual((result["status"], result["complete"]), ("warn", True), result)

    def test_unconfirmed_reload_before_birth_cannot_prove_generation(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                result = self.evidence(module, 650, reload_pair(655, listening=False))
                self.assertFalse(result["non_drift"], result)
                self.assertEqual(result["status"], "unknown")

    def test_reload_confirmation_after_connection_birth_does_not_prove_generation(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                result = self.evidence(module, 650, reload_pair(699.95))
                self.assertFalse(result["non_drift"], result)
                self.assertEqual(result["status"], "unknown")

    def test_journal_filter_collects_listener_confirmation(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                self.assertTrue(any("Server listening" in token for token in module.JOURNAL_FILTERED))
                module.validate_read_only_command(("journalctl",) + module.JOURNAL_FILTERED)

    def test_listener_title_is_restored_into_argv(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                self.assertEqual(module.instance_argv(["sshd: /usr/sbin/sshd -D [listener] 1 of 10-100 startups"]),
                                 (["/usr/sbin/sshd", "-D"], True))
                self.assertEqual(module.instance_argv(["sshd: /usr/sbin/sshd -D -f /etc/ssh/a.conf -o LogLevel=VERBOSE "
                                                       "[listener] 0 of 10-100 startups"])[0],
                                 ["/usr/sbin/sshd", "-D", "-f", "/etc/ssh/a.conf", "-o", "LogLevel=VERBOSE"])
                self.assertEqual(module.instance_argv(["sshd: fenix [priv]"]), (None, True))
                self.assertEqual(module.instance_argv(["/usr/sbin/sshd", "-D"]), (["/usr/sbin/sshd", "-D"], False))
                # 含空白的参数无法还原，裸词使其不可重放。
                system = crypto.stub(module, auth=HARDENED)
                system.set_read("/proc/%d/cmdline" % LISTENER_PID,
                                "sshd: /usr/sbin/sshd -D -f /etc/ssh/my conf [listener] 0 of 10-100 startups\0")
                facts = module.sshd_runtime_facts(system, module.process_chain(system)[0], MONITOR_PID)
                self.assertFalse(facts["replayable"], facts)

    def test_regular_listener_title_keeps_effective_policy_collection(self):
        options0 = STAGE0.parse_args(["--port", "62207", "--user", "fenix"])
        options1 = STAGE1.parse_args(["--port", "62207", "--user", "fenix"])
        options2 = STAGE2.parse_args(["--port", "62207", "--user", "fenix", "--allow", "203.0.113.0/24"])
        for module, options in ((STAGE0, options0), (STAGE1, options1), (STAGE2, options2)):
            with self.subTest(script=module.SCRIPT):
                system = g.make_stub(module, auth=HARDENED)
                system.set_read("/proc/%d/cmdline" % LISTENER_PID, LISTENER_TITLE)
                if module is STAGE0:
                    g.patch_environment(module, system)
                    facts = module.collect(system, options)
                    self.assertTrue(facts["runtime"]["replayable"], facts["runtime"])
                    self.assertTrue(facts["effective"]["user_context"])
                    evidence = facts["session"]["evidence"]
                else:
                    ctx = module.resolve_context(system, options)
                    self.assertTrue(ctx["runtime"]["replayable"], ctx["runtime"])
                    self.assertTrue(ctx["effective"])
                    evidence = ctx["session_evidence"]
                self.assertEqual((evidence["status"], evidence["complete"]), ("pass", True), evidence)


class TestBug099PreemptionAndReload(unittest.TestCase):
    def test_main_config_without_include_never_loads_candidate(self):
        system = g.make_stub(STAGE2, auth=HARDENED)
        system.set_read("/etc/ssh/sshd_config", "Port 62207\n")
        conflicts = STAGE2.hardening_preemptions(system, "publickey")
        self.assertTrue(any("未 Include" in item for item in conflicts), conflicts)
        system.set_read("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 62207\n")
        self.assertEqual(STAGE2.hardening_preemptions(system, "publickey"), [])

    def test_match_after_candidate_from_other_sources_overrides(self):
        system = g.make_stub(STAGE2, auth=HARDENED)
        include = "Include /etc/ssh/sshd_config.d/*.conf\n"
        # 主配置在 Include 之后的 Match 覆盖密码认证。
        system.set_read("/etc/ssh/sshd_config", include + "Match User deploy\n  PasswordAuthentication yes\n")
        conflicts = STAGE2.hardening_preemptions(system, "publickey")
        self.assertTrue(any("Match 内 passwordauthentication yes" in item for item in conflicts), conflicts)
        # 无关的 Match 内容不阻断；相同取值也不算覆盖。
        system.set_read("/etc/ssh/sshd_config", include + "Match Address 10.0.0.0/8\n  X11Forwarding no\n"
                        "  PasswordAuthentication no\n")
        self.assertEqual(STAGE2.hardening_preemptions(system, "publickey"), [])
        # 词典序晚于候选的 drop-in 里的 Match 同样覆盖。
        system.set_read("/etc/ssh/sshd_config", include)
        system.touch_dir("/etc/ssh/sshd_config.d", ["30-late.conf"])
        system.touch_file("/etc/ssh/sshd_config.d/30-late.conf")
        system.set_read("/etc/ssh/sshd_config.d/30-late.conf",
                        "Match Address 198.51.100.0/24\n  AuthenticationMethods any\n")
        conflicts = STAGE2.hardening_preemptions(system, "publickey")
        self.assertTrue(any("30-late.conf:2 Match 内 authenticationmethods any" in item for item in conflicts), conflicts)
        # 全局后置行输给先到的候选，不构成冲突。
        system.set_read("/etc/ssh/sshd_config.d/30-late.conf", "PasswordAuthentication yes\n")
        self.assertEqual(STAGE2.hardening_preemptions(system, "publickey"), [])

    def ctx_for(self, system, *extra):
        options = STAGE2.parse_args(["--port", "62207", "--user", "fenix", "--allow", "203.0.113.0/24", *extra])
        return options, STAGE2.resolve_context(system, options)

    def stage2_system(self):
        return g.make_stub(STAGE2, session_port=62207, listeners=[62207], disk_ports=(62207,), backup=True,
                           auth=HARDENED, allowlist_rules=g.ALLOW_RULES)

    def candidate_script(self, command):
        marker = "<<'SSH_CANDIDATE_PY'"
        return command.split(marker, 1)[1].split("\n", 1)[1].rsplit("SSH_CANDIDATE_PY", 1)[0]

    def run_candidate(self, script, body):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "sudo"
            fake.write_text("#!/usr/bin/env python3\nimport sys\nargs = sys.argv[1:]\n"
                            "ctx = args[args.index('-C') + 1] if '-C' in args else ''\n" + body, encoding="utf-8")
            fake.chmod(0o755)
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ.get("PATH", ""))
            return subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True)

    GOOD = ("print('permitrootlogin no\\npubkeyauthentication yes\\npasswordauthentication no\\n"
            "kbdinteractiveauthentication no\\nauthenticationmethods publickey')\n")

    def test_candidate_checks_every_declared_source_and_tailnet(self):
        options, ctx = self.ctx_for(self.stage2_system(), "--tailnet", "--allow", "198.51.100.0/24")
        command = STAGE2.candidate_validation_command(ctx, "publickey")
        for address in ("203.0.113.9", "203.0.113.1", "198.51.100.1", "100.64.0.1", "fd7a:115c:a1e0::1"):
            self.assertIn("addr=" + address, command)
        script = self.candidate_script(command)
        ok = self.run_candidate(script, "if ctx.startswith('user=root,'):\n    print('permitrootlogin no')\nelse:\n    " + self.GOOD)
        self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)
        # 只有声明的另一来源命中 Match Address 放开密码认证：单一来源校验会漏掉它。
        override = ("if ctx.startswith('user=root,'):\n    print('permitrootlogin no')\n"
                    "elif 'addr=198.51.100.1,' in ctx:\n    print('permitrootlogin no\\npubkeyauthentication yes\\n"
                    "passwordauthentication yes\\nkbdinteractiveauthentication no\\nauthenticationmethods publickey')\n"
                    "else:\n    " + self.GOOD)
        bad = self.run_candidate(script, override)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("198.51.100.1", bad.stderr)
        # tailnet 来源同理。
        tail = override.replace("198.51.100.1", "100.64.0.1")
        self.assertNotEqual(self.run_candidate(script, tail).returncode, 0)

    def test_legacy_challengeresponse_name_is_verified_not_skipped(self):
        options, ctx = self.ctx_for(self.stage2_system())
        script = self.candidate_script(STAGE2.candidate_validation_command(ctx, "publickey"))
        legacy = ("if ctx.startswith('user=root,'):\n    print('permitrootlogin no')\nelse:\n"
                  "    print('permitrootlogin no\\npubkeyauthentication yes\\npasswordauthentication no\\n"
                  "challengeresponseauthentication %s\\nauthenticationmethods publickey')\n")
        self.assertEqual(self.run_candidate(script, legacy % "no").returncode, 0)
        self.assertNotEqual(self.run_candidate(script, legacy % "yes").returncode, 0)
        missing = ("if ctx.startswith('user=root,'):\n    print('permitrootlogin no')\nelse:\n"
                   "    print('permitrootlogin no\\npubkeyauthentication yes\\npasswordauthentication no\\n"
                   "authenticationmethods publickey')\n")
        self.assertNotEqual(self.run_candidate(script, missing).returncode, 0)

    def test_effective_dump_maps_legacy_challengeresponse_name(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = g.make_stub(module, auth={"challengeresponseauthentication": "yes"}, dump_defaults=False)
                effective = module.sshd_effective(system, "/etc/ssh/sshd_config", "user=fenix,host=h,addr=203.0.113.9")
                self.assertEqual(effective["kbdinteractiveauthentication"], ["yes"])
                system = g.make_stub(module, auth={"challengeresponseauthentication": "yes",
                                                   "kbdinteractiveauthentication": "no"}, dump_defaults=False)
                effective = module.sshd_effective(system, "/etc/ssh/sshd_config", "user=fenix,host=h,addr=203.0.113.9")
                self.assertEqual(effective["kbdinteractiveauthentication"], ["no"])

    def test_legacy_candidate_disables_both_keyboard_interactive_switches(self):
        system = self.stage2_system()
        system.can("sshd -T", "".join(f"{key} {value}\n" for key, value in {
            **g.DUMP_DEFAULTS, **HARDENED, "challengeresponseauthentication": "yes",
        }.items()))
        options, ctx = self.ctx_for(system)
        stages = {step["id"]: step for step in STAGE2.build_steps(system, options, ctx)}
        self.assertIn("ChallengeResponseAuthentication no", "\n".join(stages["2-auth"]["do"]))
        script = self.candidate_script(STAGE2.candidate_validation_command(ctx, "publickey"))
        base = "if ctx.startswith('user=root,'):\n    print('permitrootlogin no')\nelse:\n    " + self.GOOD
        for value, expected in (("no", 0), ("yes", 1)):
            candidate = base + f"    print('challengeresponseauthentication {value}')\n"
            self.assertEqual(self.run_candidate(script, candidate).returncode, expected)

    def test_reload_target_must_be_bound_to_observed_listener(self):
        system = self.stage2_system()
        options, ctx = self.ctx_for(system)
        self.assertEqual(ctx["ssh_unit"], "ssh.service")
        self.assertIn("systemctl reload ssh.service", STAGE2.candidate_validation_command(ctx, "publickey"))
        # sshd.service 才是本次监听进程所属服务：reload 它，而不是想当然的 ssh.service。
        system.can("systemctl show ssh.service -p MainPID --value", "999\n")
        system.can("systemctl show sshd.service -p MainPID --value", "%d\n" % LISTENER_PID)
        options, ctx = self.ctx_for(system)
        self.assertEqual(ctx["ssh_unit"], "sshd.service")
        self.assertIn("systemctl reload sshd.service", STAGE2.candidate_validation_command(ctx, "publickey"))
        # 两个单元都不拥有该监听进程：不生成 reload，2-auth 阻断并说明。
        system.can("systemctl show sshd.service -p MainPID --value", "998\n")
        options, ctx = self.ctx_for(system)
        self.assertIsNone(ctx["ssh_unit"])
        command = STAGE2.candidate_validation_command(ctx, "publickey")
        self.assertNotIn("systemctl reload", command)
        self.assertIn("不生成 reload", command)
        steps = {item["id"]: item for item in STAGE2.build_steps(system, options, ctx)}
        self.assertEqual(steps["2-auth"]["status"], "blocked")
        self.assertIn("reload-target", steps["2-auth"]["blocked_by"])
        self.assertIn("reload 目标未绑定", steps["2-auth"]["evidence"])

    def test_confirm_prompt_matches_warn_and_unknown_semantics(self):
        options, ctx = self.ctx_for(self.stage2_system())
        steps = {item["id"]: item for item in STAGE2.build_steps(self.stage2_system(), options, ctx)}
        confirm = steps["3-confirm"]
        text = confirm["why"] + "\n".join(confirm["verify"])
        self.assertIn("PASS 或 WARN", text)
        self.assertIn("必需项 UNKNOWN", text)
        self.assertNotIn("全部为 pass", text)
        self.assertNotIn("应全部为 pass", text)


class TestBug101PublicOnlyHostKey(unittest.TestCase):
    def host(self, module, with_private):
        system = g.make_stub(module, auth={})
        system.set_stat("/etc/ssh", 0o40755, 0)
        path = "/etc/ssh/ssh_host_ed25519_key"
        system.touch_file(path + ".pub")
        system.set_read(path + ".pub", TEST_KEYS["ed"] + "\n")
        if with_private:
            system.touch_file(path)
            system.set_stat(path, 0o100600, 0)
        else:
            system.files.discard(path)
        return system, path

    def test_public_file_hostkey_without_agent_is_not_complete_coverage(self):
        for module in MODULES:
            for with_private in (False, True):
                with self.subTest(script=module.SCRIPT, private=with_private):
                    system, path = self.host(module, with_private)
                    system.can("sshd -T", "hostkey %s.pub\n" % path)
                    facts = module.host_key_facts(system, crypto.effective(module, system), (9, 6))
                    self.assertFalse(facts["coverage_complete"], facts)
                    self.assertTrue(facts["keys"][0]["evidence_unknown"], facts)
                    results = {item["item"]: item for item in module.assess_crypto_policy(
                        {"requiredrsasize": "2048"}, {"entries": [], "coverage_complete": True}, facts, (9, 6))}
                    self.assertEqual(results["弱密钥"]["status"], "unknown")
                    self.assertEqual(results["RequiredRSASize"]["status"], "unknown")
                    self.assertIn("私钥或代理", "".join(facts["notes"]))


class TestBug103SharedSystemKeyFile(unittest.TestCase):
    def account_commands(self, **auth):
        system = g.make_stub(STAGE1, auth=dict(HARDENED, **auth))
        options = STAGE1.parse_args(["--port", "62207", "--user", "fenix"])
        ctx = STAGE1.resolve_context(system, options)
        steps = {item["id"]: item for item in STAGE1.build_steps(system, options, ctx)}
        return steps

    def test_shared_system_file_is_never_chowned_or_chmodded(self):
        steps = self.account_commands(authorizedkeysfile="/etc/ssh/shared_keys")
        commands = steps["2-account"]["do"]
        joined = "\n".join(commands)
        self.assertIn("/etc/ssh/shared_keys", joined)
        for line in commands:
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            self.assertFalse(stripped.startswith(("sudo chown", "sudo chmod")) and "/etc/ssh" in stripped, line)
            self.assertFalse(stripped.startswith("sudo install -d") and "/etc/ssh" in stripped, line)
        self.assertIn("不要把它 chown", joined)
        self.assertIn("test -r", joined)

    def test_home_custom_path_keeps_user_ownership_guidance(self):
        steps = self.account_commands(authorizedkeysfile="/home/fenix/.ssh/keys.d/extra")
        joined = "\n".join(steps["2-account"]["do"])
        self.assertIn("sudo chown -- fenix /home/fenix/.ssh/keys.d/extra", joined)
        self.assertIn("sudo chmod 600 -- /home/fenix/.ssh/keys.d/extra", joined)


class TestDoubleKeyClientGuidance(unittest.TestCase):
    def steps(self, methods):
        system = g.make_stub(STAGE1, session_port=62207, listeners=[62207], disk_ports=(62207,), backup=True,
                             auth=dict(HARDENED, authenticationmethods=methods))
        options = STAGE1.parse_args(["--port", "62207", "--user", "fenix"])
        ctx = STAGE1.resolve_context(system, options)
        return {item["id"]: item for item in STAGE1.build_steps(system, options, ctx)}

    def test_publickey_publickey_requires_two_distinct_identities(self):
        steps = self.steps("publickey,publickey")
        for step_id in ("2-account", "4-verify-new"):
            joined = "\n".join(steps[step_id]["do"])
            self.assertIn("-i ~/.ssh/<第1把私钥> -i ~/.ssh/<第2把私钥>", joined, step_id)
            self.assertIn("2 次不同的公钥", joined, step_id)
        single = self.steps("publickey")
        for step_id in ("2-account", "4-verify-new"):
            joined = "\n".join(single[step_id]["do"])
            self.assertIn("-i ~/.ssh/<你的私钥>", joined)
            self.assertNotIn("第2把私钥", joined)


if __name__ == "__main__":
    unittest.main()
