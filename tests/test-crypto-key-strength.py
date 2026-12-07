"""密钥等级、认证来源、结构化日志会话证据与算法策略的回归测试（设计文档第 4.6 节矩阵）。

全部通过 StubSystem 内存桩件与 ssh-keygen 离线生成的测试公钥运行，不接触真实系统。
生产检查器不调用 ssh-keygen；这里仅在 ssh-keygen 可用时用它复核夹具指纹。
运行：python3 tests/run-tests.py
"""
import ast
import base64
import importlib
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
g = importlib.import_module("test-guides")  # 连字符文件名：按模块名导入
guide_support = g.guide_support
STAGE0, STAGE1, STAGE2 = g.STAGE0, g.STAGE1, g.STAGE2
MODULES = (STAGE0, STAGE1, STAGE2)
TEST_KEYS, FINGERPRINTS = g.TEST_KEYS, g.FINGERPRINTS
FP = {name: value[1] for name, value in FINGERPRINTS.items()}
LABEL = g.SHORT_NAMES
BTIME = 1000000000  # make_stub 默认 btime；监听者 btime+600 启动，会话进程 btime+700，Accepted btime+710
BOOT_ID, MONITOR_PID, LISTENER_PID = guide_support.BOOT_ID, guide_support.MONITOR_PID, guide_support.LISTENER_PID
CONNECTION = {"source": "203.0.113.9", "source_port": 54321, "local": "10.0.0.5", "port": 22}
CONFIG_FILES = ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/10-newport.conf"]
KEYFILE = "/home/fenix/.ssh/authorized_keys"
# 旧占位串保留为畸形样例：不能通过强密钥门槛。
PLACEHOLDER = "ssh-ed25519 AAAATEST key fenix"
HARDENED = {
    "permitrootlogin": "prohibit-password", "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
    "authenticationmethods": "publickey", "pubkeyauthentication": "yes",
    "authorizedkeysfile": ".ssh/authorized_keys", "strictmodes": "yes", "loglevel": "INFO",
}


# ---------------------------------------------------------------- 夹具与辅助


def fresh(name):
    """未被打过补丁的脚本模块（保留真实的 System 类）。"""
    module = types.ModuleType("fresh_" + name.replace("-", "_").replace(".", "_"))
    exec(compile(g.load_script(name).SOURCE, name, "exec"), module.__dict__)
    return module


def set_keys(system, lines, path=KEYFILE):
    text = "".join(line.rstrip("\n") + "\n" for line in lines)
    system.set_read(path, text)
    system.touch_file(path)
    system.set_stat(path, 0o100600, 1000)
    return system


def stub(module, lines=None, auth=None, full=None, **kwargs):
    """达标基线桩件：full 为 None 时在默认算法指令之上叠加 HARDENED 与 auth，否则完全使用 full 的转储。"""
    system = g.make_stub(module, auth=dict(HARDENED, **(auth or {})), dump_defaults=full is None, **kwargs)
    if full is not None:
        system.can("sshd -T", "".join("%s %s\n" % (k, v) for k, v in full.items()))
    if lines is not None:
        set_keys(system, lines)
    return system


def effective(module, system, context="user=fenix,host=host,addr=203.0.113.9"):
    return module.sshd_effective(system, "/etc/ssh/sshd_config", context)


def account(module, system, version=(9, 6)):
    return module.account_facts(system, "fenix", effective(module, system), version)


def session(module, system, version=(9, 6), extra=None):
    options = {"config_files": CONFIG_FILES, "account": account(module, system, version), "version": version}
    options.update(extra or {})
    return module.session_evidence(system, dict(CONNECTION), "fenix", effective(module, system), options)


def record(message, seconds=710, pid=MONITOR_PID, boot_id=BOOT_ID, identifier="sshd"):
    return {"__REALTIME_TIMESTAMP": "%d" % round((BTIME + seconds) * 1000000), "_PID": str(pid),
            "_BOOT_ID": boot_id, "SYSLOG_IDENTIFIER": identifier, "MESSAGE": message}


def auth_record(state, method, key=None, detail=True, **kwargs):
    label = LABEL.get(TEST_KEYS[key].split()[0], "ED25519") if key else None
    text = "%s %s for fenix from 203.0.113.9 port 54321 ssh2" % (state, method)
    if detail and label:
        text += ": " + label + " " + FP[key]
    return record(text, **kwargs)


def s(data):
    return len(data).to_bytes(4, "big") + data


def mpint_bytes(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return b"\x00" + raw if raw[0] & 0x80 else raw


def blob_line(name, *fields):
    return name.decode() + " " + base64.b64encode(s(name) + b"".join(fields)).decode()


def rsa_line(exponent=65537, bits=2048, modulus=None):
    modulus = (1 << (bits - 1)) | 0x15213 if modulus is None else modulus
    return blob_line(b"ssh-rsa", s(mpint_bytes(exponent)), s(mpint_bytes(modulus)))


def dsa_line():
    return blob_line(b"ssh-dss", s(mpint_bytes((1 << 1023) | 0x1F)), s(mpint_bytes((1 << 255) | 0x4D)),
                     s(mpint_bytes(2)), s(mpint_bytes(3)))


def sk_ed25519_line(application=b"fido://example"):
    return blob_line(b"sk-ssh-ed25519@openssh.com", s(bytes(range(32))), s(application))


def sk_ecdsa_line(curve=b"nistp256", application=b"fido://example", size=32,
                  name=b"sk-ecdsa-sha2-nistp256@openssh.com"):
    return blob_line(name, s(curve), s(b"\x04" + bytes(2 * size)), s(application))


def mldsa_line(name=b"ssh-mldsa44-ed25519", length=1344):
    return blob_line(name, s(bytes(length)))


def entry(status="accepted", grade="strong", key_type="ssh-ed25519", bits=256, role="user", reasons=None):
    return {"status": status, "grade": grade, "type": key_type, "bits": bits, "fingerprint": "SHA256:x", "role": role,
            "reasons": list(reasons or []), "oversize": False}


def host_key(grade="strong", key_type="ssh-ed25519", bits=256, excluded=False, path="/etc/ssh/ssh_host_ed25519_key"):
    return {"path": path, "grade": grade, "type": key_type, "bits": bits, "excluded_by_rsa_size": excluded,
            "fingerprint": "SHA256:h"}


def checks(module, auth, entries=None, hosts=None, version=(9, 6), complete=True, hostbased=False):
    effective = {key: [value] for key, value in dict(auth).items()}
    result = module.assess_crypto_policy(effective, {"entries": entries or [], "coverage_complete": complete},
                                         hosts or [], version, hostbased)
    return {item["item"]: item for item in result}


GRADE = {"ed": ("ssh-ed25519", 256, "strong"), "ca": ("ssh-ed25519", 256, "strong"),
         "rsa1024": ("ssh-rsa", 1024, "critical"), "rsa2048": ("ssh-rsa", 2048, "legacy"),
         "rsa3072": ("ssh-rsa", 3072, "strong"), "rsaca1024": ("ssh-rsa", 1024, "critical"),
         "rsaca2048": ("ssh-rsa", 2048, "legacy"),
         "ec256": ("ecdsa-sha2-nistp256", 256, "strong"), "ec384": ("ecdsa-sha2-nistp384", 384, "strong"),
         "ec521": ("ecdsa-sha2-nistp521", 521, "strong"),
         "certA": ("ssh-ed25519-cert-v01@openssh.com", 256, "strong"),
         "certB": ("ssh-ed25519-cert-v01@openssh.com", 256, "strong"),
         "rsa3072cert": ("ssh-rsa-cert-v01@openssh.com", 3072, "strong"),
         "rsa1024cert": ("ssh-rsa-cert-v01@openssh.com", 1024, "critical"),
         "weakcacert": ("ssh-rsa-cert-v01@openssh.com", 2048, "legacy"),
         "rsacacert": ("ssh-ed25519-cert-v01@openssh.com", 256, "strong"),
         "ec256cert": ("ecdsa-sha2-nistp256-cert-v01@openssh.com", 256, "strong"),
         "expiredcert": ("ssh-ed25519-cert-v01@openssh.com", 256, "strong"),
         "hostcert": ("ssh-ed25519-cert-v01@openssh.com", 256, "strong"),
         "noprincipalcert": ("ssh-ed25519-cert-v01@openssh.com", 256, "strong")}


# ---------------------------------------------------------------- 白名单与测试桩件


class TestWhitelistAndStub(unittest.TestCase):
    def test_journal_json_whitelisted_and_changing_forms_rejected(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                module.validate_read_only_command(("journalctl",) + module.JOURNAL_FILTERED)
                module.validate_read_only_command(("journalctl",) + module.JOURNAL_CAPPED)
                self.assertEqual(module.JOURNAL_FILTERED[-4:], ("-o", "json", "-q", "--no-pager"))
                self.assertTrue(any("signature for" in token for token in module.JOURNAL_FILTERED))
                for tail in (("--rotate",), ("--vacuum-time=1d",), ("--flush",),
                             ("-b", "-u", "ssh", "-o", "cat", "--no-pager"), ("--setup-keys",)):
                    with self.assertRaises(module.EvidenceError, msg=str(tail)):
                        module.validate_read_only_command(("journalctl",) + tail)

    def test_sshd_query_flags_replayed_safely(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                module.validate_read_only_command(("sshd", "-t"))
                module.validate_read_only_command(
                    ("sshd", "-T", "-f", "/etc/ssh/sshd_config", "-o", "Port=2222",
                     "-C", "user=fenix,host=h,addr=10.0.0.1,lport=2222"))
                module.validate_read_only_command(("sshd", "-T", "-o", "Port=2222", "-o", "Port=2223"))
                for args in (("sshd", "-T", "-E", "/tmp/x"), ("sshd", "-t", "-E", "x"), ("sshd", "-T", "-D"),
                             ("sshd", "-r"), ("sshd",), ("sshd", "-T", "-o", "Include=/x"),
                             ("sshd", "-T", "-o", "AuthorizedKeysCommand=/x"), ("sshd", "-T", "-o", "HostKey=/x"),
                             ("sshd", "-T", "-o", "PidFile=/x"), ("sshd", "-T", "-f", "relative"),
                             ("sshd", "-T", "-f", "/etc/ssh/a b"), ("sshd", "-T", "-C", "user=a;rm -rf /"),
                             ("sshd", "-T", "-o", "Port=22\n"), ("sshd", "-T", "-o", "port")):
                    with self.assertRaises(module.EvidenceError, msg=str(args)):
                        module.validate_read_only_command(args)

    def test_stub_distinguishes_authorized_keys_and_authorized_keys2(self):
        system = g.bind_stub(STAGE0, g.StubSystem())
        system.set_read(KEYFILE, "first\n")
        self.assertEqual(system.read(KEYFILE), "first\n")
        with self.assertRaises(STAGE0.EvidenceError):
            system.read(KEYFILE + "2")
        system.set_read("/home/fenix/.ssh/", "fallback\n")
        self.assertEqual(system.read(KEYFILE), "first\n")
        self.assertEqual(system.read(KEYFILE + "2"), "fallback\n")

    def test_stub_bounded_reading_reports_size_and_rejects_special_files(self):
        system = g.bind_stub(STAGE1, g.StubSystem())
        system.set_read(KEYFILE, "é\n")
        self.assertEqual(system.read_bounded(KEYFILE, 10), ("é\n", {"size": 3}))
        system.sizes[KEYFILE] = 1048577
        with self.assertRaisesRegex(STAGE1.EvidenceError, "超过读取上限"):
            system.read_bounded(KEYFILE)
        system.special.add(KEYFILE)
        with self.assertRaisesRegex(STAGE1.EvidenceError, "不是普通文件"):
            system.read_bounded(KEYFILE, 2000000)

    def test_real_bounded_reader_accepts_symlinks_and_never_blocks_on_fifo(self):
        reader = fresh("stage0-check.sh").System()
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "target.pub"
            target.write_text("ssh-ed25519 x\n")
            link = Path(folder) / "link.pub"
            link.symlink_to(target)
            text, info = reader.read_bounded(str(link))
            self.assertEqual((text, info["size"]), ("ssh-ed25519 x\n", 14))
            fifo = Path(folder) / "fifo.pub"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(Exception, "不是普通文件"):
                reader.read_bounded(str(fifo))
            with self.assertRaisesRegex(Exception, "超过读取上限"):
                reader.read_bounded(str(target), limit=3)

    def test_stub_refuses_commands_rejected_by_the_script_whitelist(self):
        system = g.make_stub(STAGE2)
        with self.assertRaises(STAGE2.EvidenceError):
            system.run("journalctl", "--rotate")
        with self.assertRaises(STAGE2.EvidenceError):
            system.run("sshd", "-T", "-E", "/tmp/log")


# ---------------------------------------------------------------- 公钥、证书和路径


class TestPublicKeyParsing(unittest.TestCase):
    def test_fixtures_match_type_bits_grade_and_reference_fingerprint(self):
        for module in MODULES:
            for name, line in TEST_KEYS.items():
                with self.subTest(script=module.SCRIPT, key=name):
                    parsed = module.parse_openssh_pubkey(line + " trailing comment with spaces")
                    self.assertEqual((parsed["type"], parsed["bits"], parsed["grade"]), GRADE[name])
                    self.assertEqual(parsed["fingerprint"], FP[name])
                    self.assertTrue(parsed["fingerprint_md5"].startswith("MD5:"))
                    self.assertIsNone(parsed["reason"])
                    # 返回值只有摘要字段：不含公钥编码、注释或证书 ID。
                    self.assertNotIn(line.split()[1][:24], str(parsed))
                    self.assertNotIn("test-user", str(parsed))

    def test_fixtures_cross_checked_with_ssh_keygen_when_available(self):
        tool = shutil.which("ssh-keygen")
        if not tool:
            self.skipTest("缺 ssh-keygen，无法离线复核夹具指纹")
        with tempfile.TemporaryDirectory() as folder:
            for name, line in TEST_KEYS.items():
                path = Path(folder) / (name + ".pub")
                path.write_text(line + "\n")
                result = subprocess.run([tool, "-lf", str(path)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, name)
                self.assertEqual(result.stdout.split()[:2], [str(FINGERPRINTS[name][0]), FINGERPRINTS[name][1]], name)

    def test_certificate_summary_fields(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                parse = module.parse_openssh_pubkey
                first, second = parse(TEST_KEYS["certA"]), parse(TEST_KEYS["certB"])
                # 同底层指纹、同 CA、同序列号，仅 key ID 不同：证书摘要必须能区分。
                self.assertEqual(first["fingerprint"], second["fingerprint"])
                self.assertEqual(first["cert"]["ca"]["fingerprint"], FP["ca"])
                self.assertEqual((first["cert"]["serial"], first["cert"]["principals"]), (5, 2))
                self.assertNotEqual(first["cert_digest"], second["cert_digest"])
                self.assertFalse(first["cert"]["sha1_signature"])
                weak = parse(TEST_KEYS["weakcacert"])
                self.assertEqual((weak["grade"], weak["cert"]["ca"]["grade"]), ("legacy", "critical"))
                self.assertEqual(parse(TEST_KEYS["rsa1024cert"])["grade"], "critical")
                self.assertEqual(parse(TEST_KEYS["rsacacert"])["cert"]["ca"]["grade"], "legacy")
                host = parse(TEST_KEYS["hostcert"])
                self.assertEqual(host["cert"]["kind"], module.CERT_HOST)
                self.assertEqual(parse(TEST_KEYS["certA"])["cert"]["kind"], module.CERT_USER)
                # 证书签名算法必须与签发者类型一致。
                self.assertEqual(parse(TEST_KEYS["rsa3072cert"])["cert"]["signature_type"], "ssh-ed25519")

    def test_declared_outer_type_must_match_encoded_type(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                swapped = TEST_KEYS["ed"].replace("ssh-ed25519 ", "ssh-rsa ", 1)
                parsed = module.parse_openssh_pubkey(swapped)
                self.assertEqual(parsed["grade"], "unknown")
                self.assertIn("类型", parsed["reason"])
                outer, encoded = TEST_KEYS["rsa1024cert"].split()
                blob = base64.b64decode(encoded)
                # 把证书外层类型换成 Ed25519 证书，内部仍是 RSA 字段。
                body = blob[len(s(outer.encode())):]
                mixed = s(b"ssh-ed25519-cert-v01@openssh.com") + body
                parsed = module.parse_openssh_pubkey("ssh-ed25519-cert-v01@openssh.com " + base64.b64encode(mixed).decode())
                self.assertEqual(parsed["grade"], "unknown")

    def test_malformed_and_truncated_inputs_are_unknown_never_raise(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                parse = module.parse_openssh_pubkey
                encoded = TEST_KEYS["ed"].split()[1]
                raw = base64.b64decode(encoded)
                samples = {
                    "empty": "", "type-only": "ssh-ed25519", "bad-base64": "ssh-ed25519 AAAA?===",
                    "non-canonical-base64": "ssh-ed25519 " + encoded + "=",
                    "truncated": "ssh-ed25519 " + base64.b64encode(raw[:-6]).decode(),
                    "trailing": "ssh-ed25519 " + base64.b64encode(raw + b"\x00").decode(),
                    "unknown-type": "ssh-ed448 " + encoded, "placeholder": PLACEHOLDER,
                    "comment-only": "# comment", "known_hosts_marker": "@cert-authority " + TEST_KEYS["ed"],
                }
                for label, text in samples.items():
                    parsed = parse(text)
                    self.assertEqual(parsed["grade"], "unknown", label)
                    self.assertIsNone(parsed["fingerprint"], label)
                self.assertIn("base64", parse(samples["bad-base64"])["reason"])
                self.assertEqual(parse(samples["type-only"])["reason"], "缺少 base64 编码")
                self.assertEqual(parse(samples["empty"])["reason"], "缺少公钥")

    def test_rsa_public_numbers_are_validated(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                parse = module.parse_openssh_pubkey
                self.assertEqual(parse(rsa_line(exponent=65536))["grade"], "unknown")
                self.assertEqual(parse(rsa_line(exponent=1))["grade"], "unknown")
                self.assertIn("指数", parse(rsa_line(exponent=2))["reason"])
                self.assertEqual(parse(rsa_line(exponent=3, bits=2048))["grade"], "legacy")
                self.assertEqual(parse(rsa_line(bits=3071))["grade"], "legacy")
                self.assertEqual(parse(rsa_line(bits=3072))["grade"], "strong")
                self.assertEqual(parse(rsa_line(bits=1023))["grade"], "critical")
                non_canonical = blob_line(b"ssh-rsa", s(b"\x00\x01\x00\x01"), s(mpint_bytes(1 << 2047 | 1)))
                self.assertEqual(parse(non_canonical)["grade"], "unknown")

    def test_security_key_application_field_and_curves(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                parse = module.parse_openssh_pubkey
                sk = parse(sk_ed25519_line())
                self.assertEqual((sk["type"], sk["sk"], sk["grade"]), ("sk-ssh-ed25519@openssh.com", True, "strong"))
                ec = parse(sk_ecdsa_line())
                self.assertEqual((ec["type"], ec["grade"], ec["curve"]), ("sk-ecdsa-sha2-nistp256@openssh.com", "strong", "nistp256"))
                # 10.5 起的 webauthn 名称沿用同一结构。
                webauthn = parse(sk_ecdsa_line(name=b"webauthn-sk-ecdsa-sha2-nistp256@openssh.com"))
                self.assertEqual(webauthn["grade"], "strong")
                self.assertEqual(parse(sk_ed25519_line()[:60])["grade"], "unknown")
                self.assertEqual(parse(sk_ecdsa_line(curve=b"nistp384"))["grade"], "unknown")
                self.assertEqual(parse(sk_ecdsa_line(size=48))["grade"], "unknown")
                mismatch = blob_line(b"ecdsa-sha2-nistp256", s(b"nistp384"), s(b"\x04" + bytes(96)))
                self.assertEqual(parse(mismatch)["grade"], "unknown")

    def test_mldsa_names_and_length(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                parse = module.parse_openssh_pubkey
                for name in (b"ssh-mldsa44-ed25519", b"ssh-mldsa44-ed25519@openssh.com"):
                    parsed = parse(mldsa_line(name))
                    self.assertEqual((parsed["type"], parsed["grade"]), (name.decode(), "strong"))
                self.assertEqual(parse(mldsa_line(length=1343))["grade"], "unknown")
                self.assertEqual(parse(mldsa_line(length=1345))["grade"], "unknown")

    def test_dsa_structure(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                parsed = module.parse_openssh_pubkey(dsa_line())
                self.assertEqual((parsed["type"], parsed["bits"], parsed["grade"]), ("ssh-dss", 1024, "critical"))

    def test_authorized_keys_lexing_options_expiry_and_markers(self):
        ed = TEST_KEYS["ed"]
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                entry = module.authorized_key_entry('command="printf \\"a b\\"",no-pty,from="*.example.com",restrict ' + ed, 7)
                flags = entry["options"]
                self.assertEqual((entry["line"], entry["grade"], entry["fingerprint"]), (7, "strong", FP["ed"]))
                self.assertTrue(flags["command"] and flags["no_pty"] and flags["from"] and flags["restrict"] and flags["restricted"])
                # 密钥后的注释字段可以含任意文本；它不是前导选项。
                plain = module.authorized_key_entry(ed + " # command=\"x\" ssh-rsa AAAA", 1)
                self.assertEqual((plain["fingerprint"], plain["options"]["command"]), (FP["ed"], False))
                expired = module.authorized_key_entry('expiry-time="20200101" ' + ed, 1)
                self.assertIsNotNone(expired["options"]["expiry"])
                future = module.authorized_key_entry('expiry-time="20991231235959Z" ' + ed, 1)
                self.assertEqual(future["options"]["expiry"], 4102444799)
                self.assertIsNone(module.authorized_key_entry('expiry-time="tomorrow" ' + ed, 1)["options"]["expiry"])
                broken = module.authorized_key_entry('command="unclosed ' + ed, 1)
                self.assertTrue(broken["options"]["invalid"])
                for marker in ("@revoked ", "@cert-authority "):
                    stray = module.authorized_key_entry(marker + ed, 1)
                    self.assertTrue(stray["options"]["invalid"], marker)  # known_hosts 语法在 authorized_keys 中按畸形处理
                self.assertIsNone(module.authorized_key_entry("# " + ed, 1))
                self.assertIsNone(module.authorized_key_entry("   ", 1))
                escaped = module.authorized_key_entry('command="echo \\"hello\\"",permitopen="host:22" ' + ed, 1)
                self.assertTrue(escaped["options"]["command"])

    def test_authorized_keys_entries_limits(self):
        ed = TEST_KEYS["ed"]
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                entries, notes = module.authorized_key_entries(ed + "\n\n# c\n" + PLACEHOLDER + "\n")
                self.assertEqual([item["grade"] for item in entries], ["strong", "unknown"])
                self.assertEqual(notes, [])
                many, notes = module.authorized_key_entries((ed + "\n") * 4100)
                self.assertEqual(len(many), module.KEY_ENTRY_LIMIT)
                self.assertTrue(notes)
                oversize, notes = module.authorized_key_entries(ed + " " + "x" * module.KEY_LINE_LIMIT + "\n")
                self.assertTrue(oversize[0]["oversize"])
                self.assertTrue(notes)

    def test_analyze_authorized_keys_reads_through_budget(self):
        system = stub(STAGE0, [TEST_KEYS["rsa2048"], PLACEHOLDER])
        entries, notes = STAGE0.analyze_authorized_keys(system, KEYFILE)
        self.assertEqual([item["grade"] for item in entries], ["legacy", "unknown"])
        system.sizes[KEYFILE] = STAGE0.KEY_FILE_LIMIT + 1
        with self.assertRaisesRegex(STAGE0.EvidenceError, "上限"):
            STAGE0.analyze_authorized_keys(system, KEYFILE)
        self.assertEqual(STAGE0.KEY_FILE_LIMIT, 1048576)


# ---------------------------------------------------------------- 认证来源、权限与撤销


class TestAuthSources(unittest.TestCase):
    def test_default_two_files_are_both_examined(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, auth={"authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2"})
                system.files.discard(KEYFILE)
                system.reads.pop(KEYFILE)
                set_keys(system, [TEST_KEYS["rsa2048"]], KEYFILE + "2")
                facts = account(module, system)
                sources = facts["auth_sources"]
                self.assertEqual([item["state"] for item in sources["files"]], ["missing", "read"])
                # 旧行数口径只描述默认文件；结构化摘要覆盖全部生效来源。
                self.assertFalse(facts["authorized_keys_readable"])
                self.assertEqual(facts["keys"]["legacy"], 1)
                self.assertEqual(facts["keys"]["management_candidates"], 1)
                self.assertTrue(module.account_ready(facts))
                self.assertTrue(sources["coverage_complete"])

    def test_missing_dump_directive_reports_gap_and_uses_upstream_defaults(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, full={k: v for k, v in HARDENED.items() if k != "authorizedkeysfile"})
                facts = account(module, system)
                self.assertFalse(facts["auth_sources"]["coverage_complete"])
                self.assertTrue(any("authorizedkeysfile" in gap for gap in facts["auth_sources"]["gaps"]))
                self.assertEqual(len(facts["auth_sources"]["files"]), 2)

    def test_none_and_authorized_keys_command(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                facts = account(module, stub(module, auth={"authorizedkeysfile": "none"}))
                self.assertEqual((facts["auth_sources"]["files"], facts["keys"]["management_candidates"]), ([], 0))
                self.assertFalse(module.account_ready(facts))
                facts = account(module, stub(module, auth={
                    "authorizedkeyscommand": "/usr/bin/fetch %u", "authorizedkeyscommanduser": "nobody",
                    "authorizedprincipalscommand": "/usr/bin/principals %u", "authorizedprincipalscommanduser": "nobody"}))
                sources = facts["auth_sources"]
                # 授权命令只采集配置，不执行；它可能提供静态文件之外的密钥，覆盖保持不完整。
                self.assertEqual((sources["command"]["user"], sources["principals"]["command"]["user"]), ("nobody", "nobody"))
                self.assertFalse(sources["coverage_complete"])
                self.assertEqual(facts["keys"]["management_candidates"], 1)

    def test_custom_path_owned_by_root_mode_0600_is_not_a_false_positive(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, auth=dict(HARDENED, authorizedkeysfile="/etc/ssh/authorized_keys/%u"))
                path = "/etc/ssh/authorized_keys/fenix"
                system.set_stat("/etc/ssh/authorized_keys", 0o40755, 0)
                set_keys(system, [TEST_KEYS["ed"]], path)
                system.set_stat(path, 0o100600, 0, gid=0)
                facts = account(module, system)
                self.assertFalse(module.account_ready(facts))
                self.assertIn("无读取权限", facts["keys"]["entries"][0]["reasons"][0])
                system.set_stat(path, 0o100644, 0, gid=0)
                facts = account(module, system)
                self.assertTrue(module.account_ready(facts))
                self.assertEqual(facts["keys"]["candidates_verified"], 1)
                # 家目录对组可写时 StrictModes 让 sshd 拒绝采用默认文件。
                system = stub(module, lines=[TEST_KEYS["ed"]])
                system.set_stat("/home/fenix", 0o40770, 1000)
                facts = account(module, system)
                self.assertTrue(any("StrictModes" in reason for reason in facts["keys"]["entries"][0]["reasons"]))

    def test_glob_expansion_depends_on_server_version(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, auth=dict(HARDENED, authorizedkeysfile="/etc/ssh/keys/*.pub"))
                system.touch_dir("/etc/ssh/keys", ["fenix.pub"])
                set_keys(system, [TEST_KEYS["ed"]], "/etc/ssh/keys/fenix.pub")
                system.set_stat("/etc/ssh/keys", 0o40755, 0)
                # 版本未知：通配符支持不确定，保守记缺口。
                facts = account(module, system, version=None)
                self.assertEqual(facts["auth_sources"]["files"], [])
                self.assertTrue(any("通配符" in gap for gap in facts["auth_sources"]["gaps"]))
                # 10.0 之前通配符按字面处理，该路径不存在。
                facts = account(module, system, version=(9, 6))
                self.assertEqual([item["state"] for item in facts["auth_sources"]["files"]], ["missing"])
                self.assertEqual(facts["keys"]["management_candidates"], 0)
                facts = account(module, system, version=(10, 0))
                self.assertEqual([item["path"] for item in facts["auth_sources"]["files"]], ["/etc/ssh/keys/fenix.pub"])
                self.assertEqual(facts["keys"]["management_candidates"], 1)

    def test_strict_modes_checks_whole_ancestor_chain(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[TEST_KEYS["ed"]])
                system.set_stat("/home", 0o40777, 0)
                facts = account(module, system)
                self.assertFalse(module.account_ready(facts))
                self.assertIn("StrictModes", facts["keys"]["entries"][0]["reasons"][0])
                self.assertTrue(facts["permissions_safe"])  # 旧字段只看默认文件链的三段，保持原口径

    def test_principals_file(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=["cert-authority,principals=\"fenix\" " + TEST_KEYS["ca"]],
                              auth=dict(HARDENED, authorizedprincipalsfile="/etc/ssh/principals/%u"))
                path = "/etc/ssh/principals/fenix"
                system.set_read(path, "fenix\n# admin\n")
                system.touch_file(path)
                system.set_stat("/etc/ssh/principals", 0o40755, 0)
                system.set_stat(path, 0o100644, 0, gid=0)
                facts = account(module, system)
                self.assertEqual(facts["keys"]["ca_paths"], 1)
                self.assertTrue(module.account_ready(facts))
                listed = facts["auth_sources"]["principals"]["file"]["files"][0]
                self.assertEqual((listed["state"], listed["count"], listed["readable"]), ("read", 1, True))
                system.set_stat(path, 0o100600, 0, gid=0)
                facts = account(module, system)
                self.assertFalse(facts["auth_sources"]["coverage_complete"])

    def test_trusted_user_ca_keys_path(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[], auth=dict(HARDENED, trustedusercakeys="/etc/ssh/user_ca"))
                system.set_read("/etc/ssh/user_ca", TEST_KEYS["ca"] + "\n")
                system.touch_file("/etc/ssh/user_ca")
                facts = account(module, system)
                self.assertEqual((facts["keys"]["ca"], facts["keys"]["ca_paths"]), (1, 1))
                self.assertTrue(module.account_ready(facts))
                system.set_read("/etc/ssh/user_ca", TEST_KEYS["rsaca1024"] + "\n")
                facts = account(module, system)
                self.assertEqual(facts["keys"]["ca_paths"], 0)
                self.assertFalse(module.account_ready(facts))
                self.assertEqual(facts["keys"]["entries"][0]["role"], "ca")

    def test_revoked_keys_text_krl_and_unreadable(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                auth = dict(HARDENED, revokedkeys="/etc/ssh/revoked_keys")
                system = stub(module, lines=[TEST_KEYS["ed"], TEST_KEYS["rsa2048"]], auth=auth)
                system.set_read("/etc/ssh/revoked_keys", TEST_KEYS["rsa2048"] + "\n")
                system.touch_file("/etc/ssh/revoked_keys")
                facts = account(module, system)
                statuses = {item["grade"]: item["status"] for item in facts["keys"]["entries"]}
                self.assertEqual(statuses, {"strong": "accepted", "legacy": "rejected"})
                self.assertIn("撤销", facts["keys"]["entries"][1]["reasons"][0])
                # KRL 无法静态求值：保留条目但状态未知。
                system.set_read("/etc/ssh/revoked_keys", "SSHKRL\n\x00\x01\x02")
                facts = account(module, system)
                self.assertTrue(all(item["status"] == "unknown" for item in facts["keys"]["entries"]))
                self.assertFalse(facts["auth_sources"]["coverage_complete"])
                # 已配置的撤销文件不存在：sshd 对全部用户拒绝公钥认证，按可用性硬失败。
                system.files.discard("/etc/ssh/revoked_keys")
                facts = account(module, system)
                self.assertTrue(facts["auth_sources"]["pubkey_refused"])
                self.assertTrue(all(item["status"] == "rejected" for item in facts["keys"]["entries"]))
                self.assertFalse(module.account_ready(facts))

    def test_restricted_expired_and_ca_lines_are_not_management_candidates(self):
        ed = TEST_KEYS["ed"]
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                lines = ['command="id" ' + ed, "restrict " + ed, "no-pty " + ed, 'from="203.0.113.0/24" ' + ed,
                         'expiry-time="20200101" ' + ed, TEST_KEYS["certA"], PLACEHOLDER]
                facts = account(module, stub(module, lines=lines))
                keys = facts["keys"]
                self.assertEqual((keys["management_candidates"], keys["restricted"], keys["pending"]), (0, 3, 1))
                self.assertEqual((keys["rejected"], keys["unknown"], keys["status_unknown"]), (2, 1, 1))
                self.assertFalse(module.account_ready(facts))
                # 只有一条受信 CA 行：授权取决于证书，属于可用的 CA 路径而非无限制管理候选。
                facts = account(module, stub(module, lines=["cert-authority " + TEST_KEYS["ca"]]))
                self.assertEqual((facts["keys"]["management_candidates"], facts["keys"]["ca_paths"]), (0, 1))
                self.assertTrue(module.account_ready(facts))

    def test_weak_keys_cannot_be_candidates_and_policy_blocks_sha1_rsa(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                facts = account(module, stub(module, lines=[TEST_KEYS["rsa1024"], TEST_KEYS["rsa2048"]],
                                             auth={"requiredrsasize": "1024"}))
                self.assertEqual((facts["keys"]["critical"], facts["keys"]["legacy"], facts["keys"]["management_candidates"]), (1, 1, 1))
                self.assertEqual(facts["keys"]["entries"][0]["status"], "accepted")
                facts = account(module, stub(module, lines=[TEST_KEYS["rsa2048"]], full={
                    **HARDENED, "pubkeyacceptedkeytypes": "ssh-ed25519,rsa-sha2-256,ssh-rsa"}), version=(8, 2))
                self.assertEqual(facts["keys"]["sha1_only"], 0)
                self.assertEqual(facts["keys"]["management_candidates"], 1)
                facts = account(module, stub(module, lines=[TEST_KEYS["rsa2048"]],
                                             auth={"requiredrsasize": "4096"}))
                self.assertIn("RequiredRSASize", facts["keys"]["entries"][0]["reasons"][0])
                facts = account(module, stub(module, lines=[dsa_line()]), version=(10, 0))
                self.assertIn("移除 DSA", facts["keys"]["entries"][0]["reasons"][0])

    def test_symlink_target_permissions_are_checked(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[TEST_KEYS["ed"]])
                target = "/etc/ssh/keys/fenix"
                system.realpaths[KEYFILE] = target
                system.set_stat("/etc", 0o40755, 0)
                system.set_stat("/etc/ssh", 0o40755, 0)
                system.set_stat("/etc/ssh/keys", 0o40755, 0)
                system.set_stat(target, 0o100600, 0, gid=0)
                facts = account(module, system)
                self.assertFalse(module.account_ready(facts))
                self.assertEqual(facts["keys"]["candidates_verified"], 0)

    def test_oversize_fifo_and_budget_limits_leave_coverage_incomplete(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[TEST_KEYS["ed"]])
                system.sizes[KEYFILE] = module.KEY_FILE_LIMIT + 1
                facts = account(module, system)
                self.assertEqual(facts["auth_sources"]["files"][0]["state"], "unreadable")
                self.assertFalse(facts["auth_sources"]["coverage_complete"])
                system.sizes.clear()
                system.special.add(KEYFILE)
                self.assertEqual(account(module, system)["auth_sources"]["files"][0]["state"], "unreadable")
                system.special.clear()
                system.set_read(KEYFILE, TEST_KEYS["ed"] + " " + "c" * module.KEY_LINE_LIMIT + "\n")
                facts = account(module, system)
                self.assertTrue(facts["keys"]["entries"][0]["oversize"])
                self.assertEqual(facts["keys"]["entries"][0]["status"], "unknown")

    def test_pubkey_disabled_or_algorithm_rejection_blocks_entries(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                facts = account(module, stub(module, auth={"pubkeyauthentication": "no"}))
                self.assertEqual(facts["keys"]["entries"][0]["status"], "rejected")
                facts = account(module, stub(module, auth={"pubkeyacceptedalgorithms": "ssh-ed25519"}))
                self.assertEqual(facts["keys"]["entries"][0]["status"], "accepted")
                facts = account(module, stub(module, lines=[TEST_KEYS["ec256"]], auth={"pubkeyacceptedalgorithms": "ssh-ed25519"}))
                self.assertEqual(facts["keys"]["entries"][0]["status"], "rejected")
                # 列表里的修饰或通配名称无法静态解释，且没有精确匹配到本密钥类型。
                facts = account(module, stub(module, auth={"pubkeyacceptedalgorithms": "ecdsa-sha2-nistp256,+rsa-sha2-*"}))
                self.assertEqual(facts["keys"]["entries"][0]["status"], "unknown")
                facts = account(module, stub(module, auth={"pubkeyacceptedalgorithms": "ssh-ed25519,+rsa-sha2-*"}))
                self.assertEqual(facts["keys"]["entries"][0]["status"], "accepted")


# ---------------------------------------------------------------- 结构化日志与会话证据


class TestSessionEvidence(unittest.TestCase):
    def test_current_ed25519_session_passes_and_binds_instance(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[TEST_KEYS["ed"]], auth=HARDENED)
                result = session(module, system)
                self.assertEqual((result["status"], result["method"], result["complete"]), ("pass", "publickey", True), result)
                self.assertTrue(result["non_drift"])
                self.assertEqual((result["instance"]["mode"], result["instance"]["replayable"]), ("daemon", True))
                self.assertEqual(result["combinations"], [["publickey"]])

    def test_9_8_process_split_names(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, auth=HARDENED, session_name="sshd-session")
                self.assertEqual(session(module, system)["status"], "pass")
                system = stub(module, auth=HARDENED, session_name="sshd-session", unprivileged=True)
                result = session(module, system)
                self.assertEqual((result["status"], result["instance"]["monitor"]["pid"]), ("pass", MONITOR_PID))
                # 逐连接实例（Accept=yes / inetd）：没有监听者，每条连接重新读取配置。
                system = stub(module, auth=HARDENED, listener=False)
                self.assertEqual(session(module, system)["instance"]["mode"], "per-connection")

    def test_unrelated_records_do_not_prove_the_session(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                cases = {
                    "other-port": [auth_record("Accepted", "publickey", "ed")],
                    "old-boot": [auth_record("Accepted", "publickey", "ed", boot_id="older-boot")],
                    "other-pid": [auth_record("Accepted", "publickey", "ed", pid=777)],
                    "identifier": [auth_record("Accepted", "publickey", "ed", identifier="sudo")],
                    "generic": [auth_record("Accepted", "publickey", detail=False)],
                    "unknown-key": [auth_record("Accepted", "publickey", "ca")],
                    "failed-only": [auth_record("Failed", "publickey", "ca")],
                }
                cases["other-port"][0]["MESSAGE"] = cases["other-port"][0]["MESSAGE"].replace("port 54321", "port 54322")
                cases["other-user"] = [auth_record("Accepted", "publickey", "ed")]
                cases["other-user"][0]["MESSAGE"] = cases["other-user"][0]["MESSAGE"].replace("for fenix ", "for root ")
                for label, records in cases.items():
                    system = stub(module, lines=[TEST_KEYS["ed"]], auth=HARDENED, journal_records=records)
                    result = session(module, system)
                    self.assertEqual(result["status"], "unknown", label)
                    self.assertFalse(result["complete"], label)
                # 端口复用：同一四元组的旧记录早于本次会话进程启动。
                system = stub(module, auth=HARDENED, journal_records=[auth_record("Accepted", "publickey", "ed", seconds=650)])
                result = session(module, system)
                self.assertEqual(result["status"], "unknown")
                self.assertIn("端口复用", result["detail"])
                # 没有 journal 可读。
                system = stub(module, auth=HARDENED, journal_records=[])
                self.assertEqual(session(module, system)["status"], "unknown")

    def test_console_or_tmux_session_cannot_stand_in_for_ssh(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, auth=HARDENED)
                system.set_read("/proc/400/status", guide_support.proc_status(400, "bash", 1))
                system.set_read("/proc/400/stat", guide_support.proc_stat(400, "bash", 1, 701))
                result = session(module, system)
                self.assertEqual(result["status"], "unknown")
                self.assertIn("全新 SSH 会话", result["detail"])

    def test_rsa_identity_needs_sha2_proof(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                # 未漂移实例 + 策略已排除 ssh-rsa：由策略推导通过；2048–3071 位带 WARN。
                system = stub(module, lines=[TEST_KEYS["rsa2048"]], auth=HARDENED, key="rsa2048")
                result = session(module, system)
                self.assertEqual((result["status"], result["rsa_sha2"]), ("warn", True), result)
                system = stub(module, lines=[TEST_KEYS["rsa3072"]], auth=HARDENED, key="rsa3072")
                self.assertEqual(session(module, system)["status"], "pass")
                # 配置晚于运行实例：运行态漂移，不能由策略推导。
                system = stub(module, lines=[TEST_KEYS["rsa3072"]], auth=HARDENED, key="rsa3072")
                system.mtimes[CONFIG_FILES[0]] = BTIME + 650
                result = session(module, system)
                self.assertEqual((result["status"], result["non_drift"], result["rsa_sha2"]), ("unknown", False, None))
                self.assertTrue(result["hints"])
                # 策略仍允许 ssh-rsa：过渡密钥不能过门槛。
                system = stub(module, lines=[TEST_KEYS["rsa3072"]], key="rsa3072",
                              auth={"pubkeyacceptedalgorithms": "rsa-sha2-512,rsa-sha2-256,ssh-rsa"})
                self.assertEqual(session(module, system)["status"], "unknown")
                # 启动参数里的安全 -o 已纳入求值，才算同一运行实例；写盘或加载类参数不能重放。
                system = stub(module, lines=[TEST_KEYS["rsa3072"]], key="rsa3072")
                system.set_read("/proc/%d/cmdline" % LISTENER_PID,
                                "/usr/sbin/sshd\0-D\0-o\0PubkeyAcceptedAlgorithms=ssh-ed25519,ssh-rsa\0")
                facts = module.sshd_runtime_facts(system, module.process_chain(system)[0], MONITOR_PID)
                self.assertEqual((facts["replayable"], facts["options"]),
                                 (True, ["PubkeyAcceptedAlgorithms=ssh-ed25519,ssh-rsa"]))
                system.set_read("/proc/%d/cmdline" % LISTENER_PID, "/usr/sbin/sshd\0-D\0-o\0HostKey=/x\0")
                facts = module.sshd_runtime_facts(system, module.process_chain(system)[0], MONITOR_PID)
                self.assertEqual((facts["replayable"], facts["host_key_override"]), (False, True))
                self.assertIn("不能安全重放", facts["detail"])

    def test_old_baseline_default_info_log_blocks_and_explains(self):
        # Ubuntu 20.04 / OpenSSH 8.2：旧指令名、默认列表仍含 ssh-rsa、没有 RequiredRSASize、日志 INFO。
        baseline = {k: v for k, v in HARDENED.items() if k != "loglevel"}
        baseline.update({"pubkeyacceptedkeytypes": "ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-rsa,ssh-dss"})
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[TEST_KEYS["rsa2048"]], full=baseline, key="rsa2048", version="8.2p1")
                result = session(module, system, version=(8, 2))
                self.assertEqual(result["status"], "unknown")
                self.assertTrue(result["non_drift"])
                hint = " ".join(result["hints"])
                for word in ("Ed25519", "ssh-rsa-cert-v01@openssh.com", "sshd -t"):
                    self.assertIn(word, hint)
                self.assertIn("RSA 身份", result["detail"])

    def test_debug3_signature_log_is_stronger_evidence(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                fp = FP["rsa3072"]
                debug = record("debug3: user_key_verify: publickey have rsa-sha2-512 signature for RSA " + fp, seconds=709.5)
                # 即使配置漂移，绑定本次认证的签名日志也能证明 RSA-SHA2。
                system = stub(module, lines=[TEST_KEYS["rsa3072"]], auth=HARDENED, key="rsa3072", journal_records=[debug, auth_record("Accepted", "publickey", "rsa3072")])
                system.mtimes[CONFIG_FILES[0]] = BTIME + 650
                result = session(module, system)
                self.assertEqual((result["status"], result["rsa_sha2"], result["signature"]), ("pass", True, "rsa-sha2-512"), result)
                sha1 = record("debug3: user_key_verify: publickey have ssh-rsa signature for RSA " + fp, seconds=709.5)
                system = stub(module, lines=[TEST_KEYS["rsa3072"]], auth=HARDENED, key="rsa3072", journal_records=[sha1, auth_record("Accepted", "publickey", "rsa3072")])
                result = session(module, system)
                self.assertEqual(result["status"], "fail")
                self.assertIn("SHA-1", result["detail"])
                # 指纹对不上的签名日志不属于本次认证。
                other = record("debug3: user_key_verify: publickey have ssh-rsa signature for RSA " + FP["rsa2048"], seconds=709.5)
                system = stub(module, lines=[TEST_KEYS["rsa3072"]], auth=HARDENED, key="rsa3072",
                              journal_records=[other, auth_record("Accepted", "publickey", "rsa3072")])
                self.assertEqual(session(module, system)["status"], "pass")

    def test_weak_or_dsa_identity_fails_even_with_evidence(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[TEST_KEYS["rsa1024"]], key="rsa1024", full={
                    **HARDENED, "requiredrsasize": "1024", "pubkeyacceptedalgorithms": "ssh-rsa,rsa-sha2-256"})
                result = session(module, system)
                self.assertEqual(result["status"], "fail")
                self.assertIn("弱密钥", result["detail"])
                dsa = dsa_line()
                system = stub(module, lines=[dsa], full={**HARDENED, "pubkeyacceptedkeytypes": "ssh-ed25519,ssh-dss"}, version="8.2p1")
                fingerprint = module.parse_openssh_pubkey(dsa)["fingerprint"]
                message = "Accepted publickey for fenix from 203.0.113.9 port 54321 ssh2: DSA " + fingerprint
                system.can("journalctl", guide_support.journal_json([record(message)]))
                result = session(module, system, version=(8, 2))
                self.assertEqual(result["status"], "fail")
                self.assertIn("DSA", result["detail"])

    def test_certificate_login_is_bound_to_trusted_ca(self):
        detail = "ED25519-CERT %s ID test-user (serial 5) CA ED25519 %s" % (FP["ed"], FP["ca"])
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                message = "Accepted publickey for fenix from 203.0.113.9 port 54321 ssh2: " + detail
                system = stub(module, lines=["cert-authority " + TEST_KEYS["ca"]], auth=HARDENED,
                              journal_records=[record(message)])
                result = session(module, system)
                self.assertEqual(result["status"], "pass", result)
                system = stub(module, lines=["cert-authority " + TEST_KEYS["rsaca1024"]], auth=HARDENED,
                              journal_records=[record(message.replace(FP["ca"], FP["rsaca1024"]))])
                result = session(module, system)
                self.assertEqual(result["status"], "fail")
                self.assertIn("弱 CA", result["detail"])
                # 证书条目直接登记在 authorized_keys 不能作为信任来源。
                system = stub(module, lines=[TEST_KEYS["certA"]], auth=HARDENED, journal_records=[record(message)])
                self.assertEqual(session(module, system)["status"], "unknown")

    def test_multifactor_requires_every_factor(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                lines = [TEST_KEYS["ed"], TEST_KEYS["ca"]]
                verbose = dict(HARDENED, loglevel="VERBOSE")
                first = auth_record("Partial", "publickey", "ed", seconds=709.2)
                second = auth_record("Accepted", "publickey", "ca")
                system = stub(module, lines=lines, auth=dict(HARDENED, authenticationmethods="publickey,publickey"),
                              journal_records=[first, second])
                result = session(module, system)
                self.assertEqual((result["status"], result["combinations"]), ("pass", [["publickey", "publickey"]]), result)
                # INFO 日志只有一条 Accepted：不能证明第一把密钥。
                system = stub(module, lines=lines, auth=dict(HARDENED, authenticationmethods="publickey,publickey"),
                              journal_records=[second])
                result = session(module, system)
                self.assertEqual(result["status"], "unknown")
                self.assertTrue(any("VERBOSE" in hint for hint in result["hints"]))
                # 同一把密钥用两次不构成双因素。
                system = stub(module, lines=lines, auth=dict(verbose, authenticationmethods="publickey,publickey"),
                              journal_records=[auth_record("Partial", "publickey", "ca", seconds=709.2), second])
                self.assertEqual(session(module, system)["status"], "unknown")
                # Accepted 之前已使用密码：组合含密码因素。
                system = stub(module, lines=lines, auth=dict(verbose, authenticationmethods="password,publickey"),
                              journal_records=[auth_record("Partial", "password", detail=False, seconds=709.2), second])
                result = session(module, system)
                self.assertEqual(result["status"], "fail")
                self.assertIn("password", result["detail"])
                for other in ("keyboard-interactive", "hostbased"):
                    system = stub(module, lines=lines, auth=dict(verbose, authenticationmethods="publickey," + other),
                                  journal_records=[second, auth_record("Partial", other, detail=False, seconds=709.5)])
                    self.assertEqual(session(module, system)["status"], "fail", other)
                # 带备选组合：单 publickey 备选已由本次 Accepted 满足。
                system = stub(module, lines=lines, auth=dict(HARDENED, authenticationmethods="publickey publickey,publickey"),
                              journal_records=[second])
                result = session(module, system)
                self.assertEqual((result["status"], result["combinations"]), ("pass", [["publickey"]]))
                # sshd-auth 子进程留下的 Partial 记录按进程归属绑定。
                system = stub(module, lines=lines, auth=dict(verbose, authenticationmethods="publickey,publickey"),
                              journal_records=[auth_record("Partial", "publickey", "ed", seconds=709.2, pid=4243, identifier="sshd-auth"), second],
                              session_name="sshd-session")
                system.set_read("/proc/4243/status", guide_support.proc_status(4243, "sshd-auth", MONITOR_PID))
                system.set_read("/proc/4243/stat", guide_support.proc_stat(4243, "sshd-auth", MONITOR_PID, 703))
                result = session(module, system)
                self.assertEqual(result["status"], "pass", result)
                system.set_read("/proc/4243/status", guide_support.proc_status(4243, "sshd-auth", 1))
                self.assertEqual(session(module, system)["status"], "unknown")

    def test_rsa_certificate_requires_strength_and_user_signature_proof(self):
        detail = "RSA-CERT %s ID test-rsa (serial 8) CA ED25519 %s" % (FP["rsa1024"], FP["ca"])
        accepted = record("Accepted publickey for fenix from 203.0.113.9 port 54321 ssh2: " + detail)
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                policy = dict(HARDENED, requiredrsasize="1024",
                              pubkeyacceptedalgorithms="rsa-sha2-512-cert-v01@openssh.com,ssh-rsa-cert-v01@openssh.com")
                system = stub(module, lines=["cert-authority " + TEST_KEYS["ca"]], full=policy,
                              journal_records=[accepted])
                result = session(module, system)
                self.assertFalse(result["complete"])
                self.assertNotEqual(result["status"], "pass")
                policy.update(requiredrsasize="2048", pubkeyacceptedalgorithms="rsa-sha2-512-cert-v01@openssh.com")
                system = stub(module, lines=["cert-authority " + TEST_KEYS["ca"]], full=policy,
                              journal_records=[accepted])
                result = session(module, system)
                self.assertEqual((result["status"], result["complete"], result["rsa_sha2"]), ("warn", True, True), result)
                sha1 = record("debug3: user_key_verify: publickey have ssh-rsa signature for RSA " + FP["rsa1024"], seconds=709.5)
                system = stub(module, lines=["cert-authority " + TEST_KEYS["ca"]], full=policy,
                              journal_records=[sha1, accepted])
                self.assertEqual(session(module, system)["status"], "fail")

    def test_reload_after_authentication_cannot_prove_earlier_policy(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[TEST_KEYS["rsa3072"]], auth=HARDENED, key="rsa3072")
                system.mtimes[CONFIG_FILES[0]] = BTIME + 650
                late_reload = record("Received SIGHUP; restarting.", seconds=711, pid=LISTENER_PID)
                system.can("journalctl", guide_support.journal_json(
                    [late_reload, auth_record("Accepted", "publickey", "rsa3072")]))
                result = session(module, system)
                self.assertFalse(result["non_drift"])
                self.assertEqual(result["status"], "unknown")
                # 监听者标题是上游把启动命令行拼成的单条字符串：还原出的 -f 与良性标志可重放，配置路径不得丢失。
                system.set_read("/proc/%d/cmdline" % LISTENER_PID,
                                "sshd: /usr/sbin/sshd -D -f /etc/ssh/custom.conf [listener] 0 of 10-100 startups\0")
                runtime = module.sshd_runtime_facts(system, module.process_chain(system)[0], MONITOR_PID)
                self.assertEqual((runtime["replayable"], runtime["config"]), (True, "/etc/ssh/custom.conf"))
                # 其他被重写的标题（连接进程标题等）仍无法还原。
                system.set_read("/proc/%d/cmdline" % LISTENER_PID, "sshd: fenix [priv]\0")
                runtime = module.sshd_runtime_facts(system, module.process_chain(system)[0], MONITOR_PID)
                self.assertFalse(runtime["replayable"])
                self.assertIn("重写", runtime["detail"])

    def test_non_publickey_login_is_reported(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, auth=HARDENED, journal_method="password")
                result = session(module, system)
                self.assertEqual((result["status"], result["method"]), ("fail", "password"))
                self.assertEqual(module.session_auth(system, dict(CONNECTION), "fenix", effective(module, system)), "password")
                # 旧契约：没有可归属的认证记录时返回 None。
                self.assertIsNone(module.session_auth(system, dict(CONNECTION, source="198.51.100.7"), "fenix"))

    def test_old_partial_record_cannot_complete_multifactor(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                lines = [TEST_KEYS["ed"], TEST_KEYS["ca"]]
                records = [auth_record("Partial", "publickey", "ed", seconds=650),
                           auth_record("Accepted", "publickey", "ca")]
                system = stub(module, lines=lines,
                              auth=dict(HARDENED, loglevel="VERBOSE", authenticationmethods="publickey,publickey"),
                              journal_records=records)
                self.assertEqual(session(module, system)["status"], "unknown")

    def test_config_drift_of_include_files_counts(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = stub(module, lines=[TEST_KEYS["rsa2048"]], auth=HARDENED, key="rsa2048")
                system.mtimes[CONFIG_FILES[1]] = BTIME + 699
                self.assertFalse(session(module, system)["non_drift"])
                # 最近一次 SIGHUP 重启晚于配置 mtime：实例已重新加载。
                sighup = record("Received SIGHUP; restarting.", seconds=699.9, pid=LISTENER_PID)
                listening = record("Server listening on 0.0.0.0 port 22.", seconds=699.95, pid=LISTENER_PID)
                system.can("journalctl", guide_support.journal_json(
                    [sighup, listening, auth_record("Accepted", "publickey", "rsa2048")]))
                result = session(module, system)
                self.assertTrue(result["non_drift"], result)
                self.assertEqual(result["status"], "warn")


# ---------------------------------------------------------------- 策略与兼容


class TestCryptoPolicy(unittest.TestCase):
    def test_macs_strict_baseline(self):
        defaults = {"ciphers": "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
                    "macs": "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com"}
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                # 10.6p2 默认值：允许非 AEAD 回退且含 hmac-sha1*，严格基线判失败。
                self.assertEqual(checks(module, defaults)["MACs"]["status"], "fail")
                self.assertIn("新连接证据", checks(module, defaults)["MACs"]["detail"])
                aead = dict(defaults, ciphers="chacha20-poly1305@openssh.com,aes256-gcm@openssh.com")
                self.assertEqual(checks(module, aead)["MACs"]["status"], "warn")
                self.assertEqual(checks(module, dict(aead, macs="hmac-sha2-256-etm@openssh.com"))["MACs"]["status"], "pass")
                umac = dict(defaults, macs="umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com")
                self.assertEqual(checks(module, umac)["MACs"]["status"], "warn")
                self.assertEqual(checks(module, {"ciphers": "aes256-gcm@openssh.com"})["MACs"]["status"], "unknown")

    def test_kex_ciphers_and_signature_names(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                for name in ("diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1"):
                    self.assertEqual(checks(module, {"kexalgorithms": name})["KEX"]["status"], "fail")
                self.assertEqual(checks(module, {"kexalgorithms": "diffie-hellman-group14-sha1"})["KEX"]["status"], "warn")
                for pq in ("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256"):
                    self.assertEqual(checks(module, {"kexalgorithms": pq + ",curve25519-sha256"})["KEX"]["status"], "pass", pq)
                self.assertEqual(checks(module, {"kexalgorithms": "curve25519-sha256"})["KEX"]["status"], "warn")
                self.assertEqual(checks(module, {"kexalgorithms": "curve25519-sha256"}, version=(8, 2))["KEX"]["detail"], "目标版本不支持混合 PQ KEX（迁移信息），未启用 SHA-1 KEX")
                self.assertEqual(checks(module, {"kexalgorithms": "+curve25519-sha256"})["KEX"]["status"], "unknown")
                for name in ("3des-cbc", "arcfour", "blowfish-cbc", "cast128-cbc", "none"):
                    self.assertEqual(checks(module, {"ciphers": name})["Ciphers"]["status"], "fail", name)
                self.assertEqual(checks(module, {"ciphers": "aes128-cbc,aes256-ctr"})["Ciphers"]["status"], "warn")
                # 签名算法与公钥类型区分：rsa-sha2-* 配合 ssh-rsa 公钥不触发 SHA-1 告警。
                rsa = {"pubkeyacceptedalgorithms": "rsa-sha2-256,rsa-sha2-512", "casignaturealgorithms": "rsa-sha2-512",
                       "hostkeyalgorithms": "rsa-sha2-512"}
                self.assertEqual(checks(module, rsa)["签名算法"]["status"], "pass")
                self.assertEqual(checks(module, dict(rsa, pubkeyacceptedalgorithms="rsa-sha2-256,ssh-rsa"))["签名算法"]["status"], "warn")
                self.assertEqual(checks(module, dict(rsa, pubkeyacceptedalgorithms="rsa-sha2-256,ssh-rsa"),
                                        entries=[entry(grade="legacy", key_type="ssh-rsa", bits=2048)])["签名算法"]["status"], "fail")
                self.assertEqual(checks(module, dict(rsa, casignaturealgorithms="rsa-sha2-512,ssh-rsa"),
                                        entries=[entry(role="ca", key_type="ssh-rsa", bits=2048, grade="legacy")])["签名算法"]["status"], "fail")
                self.assertEqual(checks(module, dict(rsa, hostkeyalgorithms="rsa-sha2-512,ssh-rsa-cert-v01@openssh.com"),
                                        hosts=[host_key("strong", "ssh-rsa", 3072)])["签名算法"]["status"], "fail")
                self.assertEqual(checks(module, dict(rsa, pubkeyacceptedalgorithms="ssh-ed25519,ssh-dss"))["签名算法"]["status"], "warn")
                self.assertEqual(checks(module, dict(rsa, pubkeyacceptedalgorithms="*"))["签名算法"]["status"], "unknown")
                self.assertEqual(checks(module, dict(rsa, hostbasedauthentication="yes", hostbasedacceptedalgorithms="ssh-rsa"),
                                        hostbased=True)["签名算法"]["status"], "fail")
                self.assertEqual(checks(module, {"pubkeyacceptedkeytypes": "ssh-ed25519"})["签名算法"]["status"], "pass")

    def test_weak_keys_required_rsa_size_and_aggregation(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                weak = entry(grade="critical", key_type="ssh-rsa", bits=1024)
                self.assertEqual(checks(module, {}, [weak])["弱密钥"]["status"], "fail")
                self.assertEqual(checks(module, {}, [dict(weak, status="rejected")])["弱密钥"]["status"], "warn")
                self.assertEqual(checks(module, {}, [dict(weak, status="unknown")])["弱密钥"]["status"], "unknown")
                self.assertEqual(checks(module, {}, [entry(grade="legacy", key_type="ssh-rsa", bits=2048)])["弱密钥"]["status"], "warn")
                self.assertEqual(checks(module, {}, complete=False)["弱密钥"]["status"], "unknown")
                self.assertEqual(checks(module, {}, [weak], complete=False)["弱密钥"]["status"], "fail")
                self.assertEqual(checks(module, {}, hosts=[host_key("critical", "ssh-rsa", 1024)])["弱密钥"]["status"], "unknown")
                self.assertEqual(checks(module, {})["RequiredRSASize"]["status"], "na")
                self.assertEqual(checks(module, {"requiredrsasize": "abc"})["RequiredRSASize"]["status"], "unknown")
                self.assertEqual(checks(module, {"requiredrsasize": "1024"}, [entry(grade="legacy", key_type="ssh-rsa", bits=2048)])["RequiredRSASize"]["status"], "warn")
                self.assertEqual(checks(module, {"requiredrsasize": "2048"}, [entry(grade="legacy", key_type="ssh-rsa", bits=2048)])["RequiredRSASize"]["status"], "pass")
                # 有效用户密钥全部达标，但候选 3072 会筛掉 RSA-2048 主机密钥。
                self.assertEqual(checks(module, {"requiredrsasize": "3072"}, [entry()], [host_key("legacy", "ssh-rsa", 2048, path="/etc/ssh/ssh_host_rsa_key")])["RequiredRSASize"]["status"], "fail")
                blocked = entry(status="rejected", key_type="ssh-rsa", bits=2048, reasons=["RSA 低于 RequiredRSASize 3072"])
                self.assertEqual(checks(module, {"requiredrsasize": "3072"}, [blocked])["RequiredRSASize"]["status"], "fail")
                self.assertEqual(checks(module, {"requiredrsasize": "3072"}, [blocked, entry()])["RequiredRSASize"]["status"], "na")
                # 汇总顺序：FAIL → 必需证据 UNKNOWN → WARN → PASS；na 跳过。
                self.assertEqual(module.aggregate_status([{"status": "warn"}, {"status": "unknown"}]), "unknown")
                self.assertEqual(module.aggregate_status([{"status": "pass"}, {"status": "warn"}]), "warn")
                self.assertEqual(module.aggregate_status([{"status": "warn"}, {"status": "fail"}, {"status": "unknown"}]), "fail")
                self.assertEqual(module.aggregate_status([{"status": "na"}, {"status": "pass"}]), "pass")
                self.assertEqual(module.aggregate_status([{"status": "na"}]), "na")
                self.assertEqual(module.assess_crypto_policy(None)[0]["status"], "unknown")


# ---------------------------------------------------------------- 版本与名称


class TestVersionAndNames(unittest.TestCase):
    def dump(self, text):
        system = g.make_stub(STAGE0, dump_defaults=False)
        system.can("sshd -T", text)
        return system

    def test_version_probe_sources_and_conservative_fallback(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = g.make_stub(module, version="8.2p1")
                self.assertEqual(module.openssh_version(system, effective(module, system))["tuple"], (8, 2))
                system = g.make_stub(module, version=None)
                system.set_read("/usr/sbin/sshd", "x" * 10 + "OpenSSH_10.6p2 LibreSSL" + "\x00" * 4)
                facts = module.openssh_version(system)
                self.assertEqual((facts["version"], facts["source"]), ("10.6p2", "binary"))
                system = g.make_stub(module, version=None)
                facts = module.openssh_version(system)
                self.assertEqual((facts["version"], facts["tuple"], facts["source"]), (None, None, None))
                # 版本未知时走保守分支。
                self.assertIsNone(module.pubkey_policy({"pubkeyauthentication": "yes"}, None)["dsa_removed"])
                self.assertEqual(module.resolve_auth_paths(system, "/etc/ssh/keys/*.pub", "/home/fenix", "fenix", 1000, None)[1],
                                 "通配符支持取决于 OpenSSH 版本（10.0 起），服务端版本未知")
                system = g.make_stub(module, version="10.4p1", auth={"requiredrsasize": "3072"})
                facts = module.openssh_version(system, effective(module, system))
                self.assertEqual(facts["capabilities"], ["requiredrsasize（9.1 起）", "pubkeyacceptedalgorithms（8.5 起）"])

    def test_sshd_effective_normalizes_names_and_replays_safe_options(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = g.bind_stub(module, self.dump(
                    "Port 22\nport 2222\nAuthenticationMethods publickey\nhostkey /a\nhostkey /b\n"
                    "PubkeyAcceptedKeyTypes ssh-ed25519\nAuthorizedKeysFile none\nRevokedKeys any\n"))
                options = module.sshd_effective(system, "/etc/ssh/sshd_config", "user=fenix,addr=203.0.113.9", ["Port=62207"])
                self.assertEqual(options["port"], ["22", "2222"])
                self.assertEqual(options["hostkey"], ["/a", "/b"])
                self.assertEqual(options["authenticationmethods"], ["publickey"])
                self.assertEqual(options["pubkeyacceptedkeytypes"], ["ssh-ed25519"])
                call = system.calls[-1]
                self.assertEqual(call[:2], ["sshd", "-T"])
                self.assertIn("Port=62207", call)
                self.assertIn("-C", call)
                # 旧名称别名在求值策略时归一。
                policy = module.pubkey_policy({"pubkeyacceptedkeytypes": ["ssh-ed25519"]})
                self.assertEqual(policy["algorithms"], ["ssh-ed25519"])
                # 写盘或加载类 -o 选项不能重放。
                for bad in ("HostKey=/x", "AuthorizedKeysCommand=/x", "PidFile=/x"):
                    with self.assertRaises(module.EvidenceError, msg=bad):
                        module.sshd_effective(system, "/etc/ssh/sshd_config", None, [bad])

    def test_dsa_and_mldsa_version_changes(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                lines = [dsa_line()]
                facts = account(module, stub(module, lines=lines, full={**HARDENED, "pubkeyacceptedkeytypes": "ssh-ed25519,ssh-dss"}, version="8.2p1"), (8, 2))
                self.assertEqual(facts["keys"]["entries"][0]["status"], "accepted")
                facts = account(module, stub(module, lines=lines, full={**HARDENED, "pubkeyacceptedkeytypes": "ssh-ed25519,ssh-dss"}, version="10.6p1"), (10, 6))
                self.assertIn("移除 DSA", facts["keys"]["entries"][0]["reasons"][0])
                for name, version in ((b"ssh-mldsa44-ed25519@openssh.com", (10, 4)), (b"ssh-mldsa44-ed25519@openssh.com", (10, 5)),
                                      (b"ssh-mldsa44-ed25519", (10, 6))):
                    parsed = module.parse_openssh_pubkey(mldsa_line(name))
                    self.assertEqual((parsed["type"], parsed["grade"]), (name.decode(), "strong"), str(version))


# ---------------------------------------------------------------- 主机密钥与阈值


class TestHostKeys(unittest.TestCase):
    def host(self, module, name, public, private=True, attrs=True, system=None):
        system = system or g.make_stub(module, auth={})
        system.set_stat("/etc/ssh", 0o40755, 0)
        path = "/etc/ssh/ssh_host_%s_key" % name
        if private:
            system.touch_file(path)
            system.set_stat(path, 0o100600 if attrs else 0o100644, 0)
        system.touch_file(path + ".pub")
        system.set_read(path + ".pub", public + "\n")
        return system, path

    def test_pure_ed25519_and_default_candidate_set(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system, path = self.host(module, "ed25519", TEST_KEYS["ed"])
                facts = module.host_key_facts(system, effective(module, system), (9, 6))
                self.assertFalse(facts["explicit"])
                self.assertEqual(len(facts["keys"]), 3)
                key = facts["keys"][2]
                self.assertEqual((key["path"], key["public"], key["private"], key["private_attrs_ok"]), (path, True, True, True))
                self.assertEqual((key["type"], key["grade"], key["fingerprint"]), ("ssh-ed25519", "strong", FP["ed"]))
                self.assertFalse(facts["keys"][0]["public"])
                # 10.4 起默认候选另含 ML-DSA/Ed25519。
                self.assertEqual(len(module.host_key_facts(system, effective(module, system), (10, 5))["keys"]), 4)
                self.assertEqual(module.host_key_facts(system, None)["keys"], [])

    def test_rsa_threshold_exclusion_and_transitional_host_key(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system, path = self.host(module, "rsa", TEST_KEYS["rsa1024"], private=False)
                system.can("sshd -T", "hostkey %s\nrequiredrsasize 3072\n" % path)
                key = module.host_key_facts(system, effective(module, system), (9, 6))["keys"][0]
                self.assertEqual((key["grade"], key["excluded_by_rsa_size"], key["private"]), ("critical", True, False))
                self.assertTrue(key["public"])
                system.can("sshd -T", "hostkey %s\nrequiredrsasize 1024\n" % path)
                self.assertFalse(module.host_key_facts(system, effective(module, system), (9, 6))["keys"][0]["excluded_by_rsa_size"])
                system, path = self.host(module, "rsa", TEST_KEYS["rsa2048"])
                system.can("sshd -T", "hostkey %s\nrequiredrsasize 1024\n" % path)
                key = module.host_key_facts(system, effective(module, system), (9, 6))["keys"][0]
                self.assertEqual((key["grade"], key["excluded_by_rsa_size"]), ("legacy", False))
                system.set_stat(path, 0o100644, 0)
                self.assertFalse(module.host_key_facts(system, effective(module, system), (9, 6))["keys"][0]["private_attrs_ok"])

    def test_multiple_keys_missing_pub_agent_and_certificate(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system, ed = self.host(module, "ed25519", TEST_KEYS["ed"])
                system, rsa = self.host(module, "rsa", TEST_KEYS["rsa3072"], system=system)
                system.touch_file("/etc/ssh/ssh_host_ecdsa_key")
                system.set_stat("/etc/ssh/ssh_host_ecdsa_key", 0o100600, 0)
                system.can("sshd -T", "hostkey %s\nhostkey %s\nhostkey /etc/ssh/ssh_host_ecdsa_key\nhostcertificate %s-cert.pub\nhostkeyagent /run/ssh-agent.sock\n" % (ed, rsa, ed))
                system.set_read(ed + "-cert.pub", TEST_KEYS["hostcert"] + "\n")
                system.touch_file(ed + "-cert.pub")
                facts = module.host_key_facts(system, effective(module, system), (9, 6))
                self.assertTrue(facts["explicit"] and facts["agent"])
                self.assertEqual([key["grade"] for key in facts["keys"]], ["strong", "strong", None])
                self.assertFalse(facts["keys"][2]["public"])  # 缺失 .pub：私钥存在但类型未知
                certificate = facts["keys"][0]["certificate"]
                self.assertTrue(facts["keys"][0]["cert_matches"])
                self.assertEqual((certificate["serial"], certificate["principals"], certificate["ca_grade"]), (13, 1, "strong"))
                # 主机证书与主机公钥不匹配时不能当作同一身份。
                system.set_read(ed + ".pub", TEST_KEYS["ec256"] + "\n")
                facts = module.host_key_facts(system, effective(module, system), (9, 6))
                self.assertFalse(facts["keys"][0]["cert_matches"])


# ---------------------------------------------------------------- 共用逻辑一致性


class TestHostKeyCoverage(unittest.TestCase):
    def test_agent_only_and_certificate_identity_matching(self):
        for module in MODULES:
            with self.subTest(script=module.SCRIPT):
                system = g.make_stub(module, auth={})
                system.can("sshd -T", "hostkeyagent /run/ssh-agent.sock\n")
                facts = module.host_key_facts(system, effective(module, system), (9, 6))
                self.assertFalse(facts["coverage_complete"])
                result = checks(module, {"requiredrsasize": "2048"}, hosts=facts["keys"])
                self.assertEqual(result["弱密钥"]["status"], "unknown")
                self.assertEqual(result["RequiredRSASize"]["status"], "unknown")
                system, ed = self.host(module, "ed25519", TEST_KEYS["ed"])
                system, rsa = self.host(module, "rsa", TEST_KEYS["rsa3072"], system=system)
                system.can("sshd -T", "hostkey %s\nhostkey %s\nhostcertificate %s-cert.pub\n" % (rsa, ed, ed))
                system.set_read(ed + "-cert.pub", TEST_KEYS["hostcert"] + "\n")
                system.touch_file(ed + "-cert.pub")
                facts = module.host_key_facts(system, effective(module, system), (9, 6))
                self.assertIsNone(facts["keys"][0]["certificate"])
                self.assertTrue(facts["keys"][1]["cert_matches"])
                self.assertEqual(facts["keys"][1]["certificate"]["path"], ed + "-cert.pub")

    def host(self, module, name, public, system=None):
        system = system or g.make_stub(module, auth={})
        system.set_stat("/etc/ssh", 0o40755, 0)
        path = "/etc/ssh/ssh_host_%s_key" % name
        system.touch_file(path)
        system.set_stat(path, 0o100600, 0)
        system.touch_file(path + ".pub")
        system.set_read(path + ".pub", public + "\n")
        return system, path


class TestWorkflowIntegration(unittest.TestCase):
    def test_stage1_uses_effective_sources_and_recommends_ed25519(self):
        system = g.make_stub(STAGE1, auth=dict(HARDENED, authorizedkeysfile="none"))
        options = STAGE1.parse_args(["--port", "62207", "--user", "fenix"])
        ctx = STAGE1.resolve_context(system, options)
        steps = {item["id"]: item for item in STAGE1.build_steps(system, options, ctx)}
        self.assertEqual(steps["2-account"]["status"], "todo")
        self.assertIn("ssh-keygen -t ed25519", "\n".join(steps["2-account"]["do"]))

    def test_stage2_preserves_verified_double_publickey_policy(self):
        verbose = dict(HARDENED, permitrootlogin="no", authenticationmethods="publickey,publickey", loglevel="VERBOSE")
        records = [auth_record("Partial", "publickey", "ed", seconds=709.2),
                   auth_record("Accepted", "publickey", "ca")]
        system = g.make_stub(STAGE2, session_port=62207, listeners=[62207], disk_ports=(62207,),
                             backup=True, auth=verbose, allowlist_rules=g.ALLOW_RULES, journal_records=records)
        set_keys(system, [TEST_KEYS["ed"], TEST_KEYS["ca"]])
        options = STAGE2.parse_args(["--port", "62207", "--user", "fenix", "--allow", "203.0.113.0/24",
                                     "--rescue-confirmed"])
        ctx = STAGE2.resolve_context(system, options)
        steps = {item["id"]: item for item in STAGE2.build_steps(system, options, ctx)}
        self.assertEqual(steps["2-auth"]["status"], "done")
        self.assertIn("AuthenticationMethods publickey,publickey", steps["2-auth"]["do"])

    def test_stage2_preemption_blocks_candidate_and_validation_precedes_reload(self):
        system = g.make_stub(STAGE2, session_port=62207, listeners=[62207], disk_ports=(62207,),
                             backup=True, auth=HARDENED, allowlist_rules=g.ALLOW_RULES)
        system.set_read("/etc/ssh/sshd_config", "AuthenticationMethods publickey,password\n")
        options = STAGE2.parse_args(["--port", "62207", "--user", "fenix", "--allow", "203.0.113.0/24",
                                     "--rescue-confirmed"])
        ctx = STAGE2.resolve_context(system, options)
        steps = {item["id"]: item for item in STAGE2.build_steps(system, options, ctx)}
        auth = steps["2-auth"]
        self.assertEqual(auth["status"], "blocked")
        self.assertIn("auth-precedence", auth["blocked_by"])
        self.assertFalse(any(line.startswith("sudo tee") for line in auth["do"]))
        system.set_read("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 62207\n")
        ctx = STAGE2.resolve_context(system, options)
        steps = {item["id"]: item for item in STAGE2.build_steps(system, options, ctx)}
        command = "\n".join(steps["2-auth"]["do"])
        self.assertLess(command.index("sudo sshd -t"), command.index("sudo sshd -T -C"))
        self.assertLess(command.index("sudo sshd -T -C"), command.index("systemctl reload"))

    def test_preemption_respects_include_position_and_candidate_checks_root(self):
        system = g.make_stub(STAGE2, auth=HARDENED)
        system.set_read("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nAuthenticationMethods publickey,password\n")
        self.assertEqual(STAGE2.hardening_preemptions(system, "publickey"), [])
        system.touch_dir("/etc/ssh/sshd_config.d", ["05-mfa.conf"])
        system.touch_file("/etc/ssh/sshd_config.d/05-mfa.conf")
        system.set_read("/etc/ssh/sshd_config.d/05-mfa.conf", "AuthenticationMethods publickey,password\n")
        self.assertTrue(STAGE2.hardening_preemptions(system, "publickey"))
        options = STAGE2.parse_args(["--port", "62207", "--user", "fenix", "--allow", "203.0.113.0/24"])
        ctx = STAGE2.resolve_context(system, options)
        command = candidate = STAGE2.candidate_validation_command(ctx, "publickey,publickey")
        self.assertIn("user=root", command)
        self.assertIn("'authenticationmethods': 'publickey,publickey'", command)
        self.assertIn("&& sudo systemctl reload ssh.service", command)

    def test_stage1_target_match_and_custom_install_path(self):
        system = g.make_stub(STAGE1)
        original = system.run_allow_fail

        def routed(*args):
            result = original(*args)
            if args[0] == "sshd" and "-T" in args and "-C" in args:
                context = args[args.index("-C") + 1]
                lines = [line for line in result.stdout.splitlines() if not line.startswith("authorizedkeysfile ")]
                path = "/etc/ssh/new_keys" if "lport=62207" in context else ".ssh/authorized_keys"
                result = types.SimpleNamespace(returncode=result.returncode, stderr=result.stderr,
                                               stdout="\n".join(lines + ["authorizedkeysfile " + path]) + "\n")
            return result

        system.run_allow_fail = routed
        path = "/etc/ssh/new_keys"
        set_keys(system, [TEST_KEYS["ed"]], path)
        for parent in ("/etc", "/etc/ssh"):
            system.set_stat(parent, 0o40755, 0)
        options = STAGE1.parse_args(["--port", "62207", "--user", "fenix"])
        ctx = STAGE1.resolve_context(system, options)
        self.assertEqual(ctx["effective"]["authorizedkeysfile"], [path])
        self.assertEqual(ctx["session_effective"]["authorizedkeysfile"], [".ssh/authorized_keys"])
        steps = {item["id"]: item for item in STAGE1.build_steps(system, options, ctx)}
        commands = "\n".join(steps["2-account"]["do"] + steps["4-verify-new"]["do"])
        self.assertIn("sudo tee -a -- " + path, commands)
        self.assertIn("-S none", commands)
        self.assertIn("IdentitiesOnly=yes", commands)

    def test_host_key_backup_is_a_hard_requirement(self):
        system = g.make_stub(STAGE1, backup=True)
        self.assertTrue(STAGE1.backup_facts(system, STAGE1.BACKUP_ROOT)["complete"])
        system.dirs.pop(STAGE1.BACKUP_ROOT + "/20261027-160000/ssh-host-keys")
        facts = STAGE1.backup_facts(system, STAGE1.BACKUP_ROOT)
        self.assertFalse(facts["complete"])
        self.assertIn("ssh-host-keys", facts["missing"])
        self.assertIn("/etc/ssh/ssh_host_*", STAGE1.backup_commands(STAGE1.BACKUP_ROOT)[0])

    def test_reboot_facts_tracks_explicit_key_and_revocation_paths(self):
        path = "/etc/ssh/revoked_keys"
        system = g.make_stub(STAGE0)
        system.touch_file(path)
        system.mtimes[path] = BTIME + 1
        self.assertFalse(STAGE0.reboot_facts(system, [path])["booted_after_hardening"])


SHARED_START = "# ---------------------------------------------------------------- 共享取证实现（三脚本文本一致）"
SHARED_END = "# ---------------------------------------------------------------- 共享取证实现结束"


class TestSharedLogicConsistency(unittest.TestCase):
    def test_shared_block_is_textually_identical(self):
        blocks = []
        for module in MODULES:
            source = g.load_script(module.SCRIPT).SOURCE
            self.assertEqual(source.count(SHARED_START), 1, module.SCRIPT)
            blocks.append(source.split(SHARED_START)[1].split(SHARED_END)[0])
        self.assertEqual(blocks[0], blocks[1])
        self.assertEqual(blocks[1], blocks[2])

    def test_shared_definitions_have_identical_ast(self):
        names = ["validate_read_only_command", "validate_sshd_query", "System", "KeyReader", "ReadBudget", "parse_openssh_pubkey",
                 "decode_public_key", "authorized_key_entries", "analyze_authorized_keys", "parse_auth_options", "entry_status",
                 "key_summary", "path_access", "resolve_auth_paths", "auth_source_facts", "account_facts", "pubkey_policy",
                 "sshd_effective", "openssh_version", "process_chain", "sshd_runtime_facts", "instance_non_drift", "auth_journal",
                 "session_evidence", "session_auth", "host_key_facts", "assess_crypto_policy", "aggregate_status", "account_ready"]
        trees = [ast.parse(g.load_script(module.SCRIPT).SOURCE) for module in MODULES]
        for name in names:
            dumps = []
            for tree in trees:
                node = next((item for item in tree.body if isinstance(item, (ast.FunctionDef, ast.ClassDef)) and item.name == name), None)
                dumps.append(ast.dump(node) if node else None)
            with self.subTest(name=name):
                self.assertIsNotNone(dumps[0])
                self.assertEqual(dumps[0], dumps[1])
                self.assertEqual(dumps[1], dumps[2])


if __name__ == "__main__":
    unittest.main()
