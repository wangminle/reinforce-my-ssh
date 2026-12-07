"""本地上传器的离线桩件测试；working-scripts 不随克隆分发，缺失时明确跳过。"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UPLOADERS = [ROOT / "working-scripts" / name for name in
             ("upload-ssh-guides-to-aliyun-1.sh", "upload-ssh-guides-to-jdcloud-1.sh")]
FILES = ("stage0-check.sh", "stage1-port-key.sh", "stage2-lockdown.sh")

HASH_TOOL = r'''#!/usr/bin/env python3
import hashlib, json, os, sys
with open(os.path.join(os.environ["CALL_LOG"]), "a") as log:
    log.write(json.dumps([os.path.basename(sys.argv[0])] + sys.argv[1:]) + "\n")
path = sys.argv[-1]
print(hashlib.sha256(open(path, "rb").read()).hexdigest() + "  " + path)
'''

SSH_TOOL = r'''#!/usr/bin/env python3
import hashlib, json, os, sys
with open(os.path.join(os.environ["CALL_LOG"]), "a") as log:
    log.write(json.dumps(["ssh"] + sys.argv[1:]) + "\n")
mode = os.environ.get("MODE", "ok")
if mode == "ssh-error":
    sys.exit(1)
command = sys.argv[-1]
if "mkdir -p" in command:
    sys.exit(0)
sys.stdin.read()
root = os.environ["REPO_ROOT"]
files = ["stage0-check.sh", "stage1-port-key.sh", "stage2-lockdown.sh"]
for index, name in enumerate(files):
    digest = hashlib.sha256(open(os.path.join(root, name), "rb").read()).hexdigest()
    if mode == "mismatch" and index == 0:
        digest = "0" * 64
    elif mode == "malformed" and index == 0:
        digest = "xyz"
    elif mode == "empty" and index == 0:
        digest = ""
    print("SUM", name, digest)
    if mode == "help-missing" and index == 1:
        continue
    print("HELP", name)
sys.exit(1 if mode == "remote-error" else 0)
'''

SCP_TOOL = r'''#!/usr/bin/env python3
import json, os, sys
with open(os.path.join(os.environ["CALL_LOG"]), "a") as log:
    log.write(json.dumps(["scp"] + sys.argv[1:]) + "\n")
sys.exit(1 if os.environ.get("MODE") == "scp-error" else 0)
'''


class UploadScripts(unittest.TestCase):
    def setUp(self):
        if not all(path.is_file() for path in UPLOADERS):
            self.skipTest("本机未提供被 Git 忽略的 working-scripts 上传器")
        self.temp = tempfile.TemporaryDirectory()
        self.bin = Path(self.temp.name) / "bin"
        self.bin.mkdir()
        self.log = Path(self.temp.name) / "calls.jsonl"
        self.log.touch()
        self.addCleanup(self.temp.cleanup)

    def install_tools(self, primary=True):
        for name, content in (("ssh", SSH_TOOL), ("scp", SCP_TOOL),
                              ("shasum", HASH_TOOL), ("sha256sum", HASH_TOOL)):
            if name == "sha256sum" and not primary:
                continue
            path = self.bin / name
            path.write_text(content)
            path.chmod(0o755)
        for name in ("python3", "bash", "tr", "wc", "awk", "dirname"):
            source = shutil.which(name)
            if not source:
                self.skipTest("缺少测试所需系统工具：" + name)
            (self.bin / name).symlink_to(source)

    def run_uploader(self, uploader=UPLOADERS[0], *args, mode="ok", remote_dir="ssh-guides"):
        env = dict(os.environ, PATH=str(self.bin), CALL_LOG=str(self.log), MODE=mode,
                   REPO_ROOT=str(ROOT), REMOTE_DIR=remote_dir)
        return subprocess.run([str(uploader), *args], capture_output=True, text=True, env=env)

    def calls(self, name=None):
        rows = [json.loads(line) for line in self.log.read_text().splitlines()]
        return [row for row in rows if name is None or row[0] == name]

    def test_help_dry_run_and_invalid_remote_directories_are_offline(self):
        for uploader in UPLOADERS:
            with self.subTest(uploader=uploader.name, action="help"):
                self.setUp()
                self.install_tools()
                result = self.run_uploader(uploader, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)
            with self.subTest(uploader=uploader.name, action="dry-run"):
                self.setUp()
                self.install_tools()
                result = self.run_uploader(uploader, "--dry-run")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("SHA-256", result.stdout)
                self.assertEqual(self.calls("ssh"), [])
                self.assertEqual(self.calls("scp"), [])
            for value in ("", "/absolute", "-unsafe", "../escape", "a/../b", "a b", "a$b"):
                with self.subTest(uploader=uploader.name, remote_dir=value):
                    self.setUp()
                    self.install_tools()
                    result = self.run_uploader(uploader, "--dry-run", remote_dir=value)
                    self.assertNotEqual(result.returncode, 0, value)
                    self.assertEqual(self.calls(), [])

    def test_real_upload_flow_uses_one_merged_remote_verification(self):
        for primary in (True, False):
            for uploader in UPLOADERS:
                with self.subTest(uploader=uploader.name, primary=primary):
                    self.setUp()
                    self.install_tools(primary=primary)
                    result = self.run_uploader(uploader)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("完成。", result.stdout)
                    self.assertEqual(len(self.calls("ssh")), 2)  # mkdir + 合并核验
                    self.assertEqual(len(self.calls("scp")), 1)
                    self.assertEqual(len(self.calls("sha256sum" if primary else "shasum")), 3)
                    self.assertEqual(self.calls("shasum" if primary else "sha256sum"), [])

    def test_failures_never_report_success(self):
        for mode in ("ssh-error", "scp-error", "remote-error", "mismatch", "malformed", "empty", "help-missing"):
            with self.subTest(mode=mode):
                self.setUp()
                self.install_tools()
                result = self.run_uploader(mode=mode)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("完成。", result.stdout)
                self.tearDown()


if __name__ == "__main__":
    unittest.main()
