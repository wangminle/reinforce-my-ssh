#!/usr/bin/env bash
# stage0-check.sh —— SSH 加固三步指导体系：第 0 步，只读现状检查
#
# 本脚本【纯只读】：不修改 SSH/防火墙/systemd 配置，不写状态文件，
# 不安装定时器，不代执行任何命令，也没有任何形式的自动回滚。
# 它只做三件事：
#   1. 采集当前系统事实（会话、监听、认证、防火墙、账户、备份、旧版痕迹、重启证据）；
#   2. 对照声明的目标（--port/--user/--allow）判断当前处于加固流程的哪一步；
#   3. 打印下一步应运行的指导脚本（stage1-port-key.sh / stage2-lockdown.sh）。
# UFW 证据按 IPv4/IPv6 分开：未知规则保守不通过，tailnet 须有双族完整接口放行。
# 所有建议命令由操作员本人（或其监督下的智能体）手工执行。
#
# 退出码：0=未声明目标且采集完成，或已声明目标全部达成；
#         1=阻断性异常（旧版待确认事务、sshd 配置损坏）；
#         2=步骤未完成、需要 sudo，或必要采集失败。
# 设计文档：plans/DESIGN-v2.md。旧版自动执行体系已废弃，见 legacy/README.md。

set -uo pipefail
umask 077

if ! command -v python3 >/dev/null 2>&1; then
  echo "缺少 python3；请先安装：sudo apt-get install python3" >&2
  exit 2
fi

SELF_PATH=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/$(basename -- "${BASH_SOURCE[0]}")
export REINFORCE_SELF="$SELF_PATH"

exec python3 - "$@" <<'REINFORCE_STAGE0_PY'
"""stage0-check.sh：只读现状检查与加固阶段定位；绝不修改系统。"""
import argparse
import base64
import calendar
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

SCRIPT = "stage0-check.sh"
STAGE1 = "stage1-port-key.sh"
STAGE2 = "stage2-lockdown.sh"
BACKUP_ROOT = "/var/backups/ssh-hardening"
LEGACY_STATE_ROOT = "/var/lib/reinforce-my-ssh"
LEGACY_MANAGED = (
    "/etc/ssh/sshd_config.d/00-reinforce-my-ssh.conf",
    "/etc/nftables.d/reinforce-my-ssh.nft",
    "/usr/local/sbin/reinforce-my-ssh-firewall",
    "/etc/systemd/system/reinforce-my-ssh-firewall.service",
    "/etc/systemd/system/ssh.socket.d/00-reinforce-my-ssh.conf",
)
LEGACY_SCHEME_TRACES = (
    "/etc/systemd/system/ssh-firewall.service",
    "/etc/systemd/system/ssh.socket.d/override.conf",
    "/etc/ssh/sshd_config.d/99-hardening.conf",
)
SSHD_CONFIG = "/etc/ssh/sshd_config"
SSHD_CONFIG_D = "/etc/ssh/sshd_config.d"
SOCKET_DROPIN_DIR = "/etc/systemd/system/ssh.socket.d"
TAILSCALE_IFACE = "/sys/class/net/tailscale0"
CGNAT = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")

PASS, FAIL, WARN, UNKNOWN = "pass", "fail", "warn", "unknown"
LABELS = {PASS: "已达标", FAIL: "未达标", WARN: "需注意", UNKNOWN: "无法证实"}

# 只读命令白名单：第二个元素是允许的首个子命令集合（None 表示不限制）。
READ_ONLY_COMMANDS = {
    "ss": None,
    "id": None,
    "getent": None,
    "sshd": {"-t", "-T"},
    "nft": {"list", "-j"},
    "ufw": {"status"},
    "systemctl": {"show", "is-active", "is-enabled", "list-timers", "cat", "status"},
    "journalctl": None,
}

class EvidenceError(Exception):
    pass
# ---------------------------------------------------------------- 共享取证实现（三脚本文本一致）
JOURNAL_FILTERED = ("-b", "-u", "ssh", "-u", "sshd", "-u", "ssh@*", "-g",
                    "Accepted|Partial|Postponed|Received SIGHUP|Server listening|signature for|Network child is on pid",
                    "-o", "json", "-q", "--no-pager")
JOURNAL_CAPPED = ("-b", "-u", "ssh", "-u", "sshd", "-u", "ssh@*", "-n", "50000",
                  "-o", "json", "-q", "--no-pager")

# 只允许重放到 sshd -T 的 -o 关键字：只参与配置求值的声明型指令，不含可执行、写盘或密钥加载类指令。
SSHD_OPTION_KEYWORDS = frozenset("""
addressfamily authenticationmethods authorizedkeysfile authorizedprincipalsfile listenaddress port
casignaturealgorithms channeltimeout ciphers clientalivecountmax clientaliveinterval compression
disableforwarding fingerprinthash gatewayports gssapicleanupcredentials gssapidelegatecredentials
gssapienablek5users gssapikeyexchange hostbasedacceptedalgorithms hostbasedauthentication
hostbasedusesnamefrompacketonly hostkeyalgorithms ignorerhosts ignoreuserknownhosts
kbdinteractiveauthentication kerberosauthentication kerberosgetafstoken kerberosorlocalpasswd
kerberosticketcleanup kexalgorithms loglevel logverbose logingracetime macs maxauthtries
maxsessions maxstartups permitemptypasswords permitlisten permitopen permitrootlogin permittty
permittunnel permituserrc printlastlog printmotd pubkeyacceptedalgorithms pubkeyacceptedkeytypes
pubkeyauthentication pubkeyauthoptions requiredrsasize revokedkeys strictmodes unusedconnectiontimeout
usedns usepam x11displayoffset x11forwarding x11uselocalhost
""".split())

KEY_LINE_LIMIT = 8192
KEY_FILE_LIMIT = 1048576
KEY_ENTRY_LIMIT = 4096
KEY_PATH_LIMIT = 64
KEY_TOTAL_LIMIT = 8388608
RSA_MINIMUM_BITS = 1024
RSA_LEGACY_FLOOR = 2048
RSA_STRONG_FLOOR = 3072
MLDSA_PUBLIC_BYTES = 1344
KEY_STRONG, KEY_LEGACY, KEY_CRITICAL, KEY_UNKNOWN = "strong", "legacy", "critical", "unknown"
CERT_USER, CERT_HOST = 1, 2
CERT_SUFFIX = "-cert-v01@openssh.com"
C_PASS, C_FAIL, C_WARN, C_UNKNOWN, C_NA = "pass", "fail", "warn", "unknown", "na"
ED25519_NAME = "ssh-ed25519"
MLDSA_NAMES = ("ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519@openssh.com")
ECDSA_SIZES = {"nistp256": (256, 32), "nistp384": (384, 48), "nistp521": (521, 66)}
ECDSA_NAMES = tuple("ecdsa-sha2-" + curve for curve in ECDSA_SIZES)
SECURITY_KEY_NAMES = ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
                      "webauthn-sk-ecdsa-sha2-nistp256@openssh.com")
KNOWN_KEY_NAMES = frozenset(("ssh-rsa", "ssh-dss", ED25519_NAME) + ECDSA_NAMES + SECURITY_KEY_NAMES + MLDSA_NAMES)
CERT_PLAIN = {name + CERT_SUFFIX: name for name in
              ("ssh-rsa", "ssh-dss", ED25519_NAME) + ECDSA_NAMES + SECURITY_KEY_NAMES}
CERT_PLAIN.update({"rsa-sha2-256" + CERT_SUFFIX: "ssh-rsa", "rsa-sha2-512" + CERT_SUFFIX: "ssh-rsa",
                   "ssh-mldsa44-ed25519-cert": "ssh-mldsa44-ed25519",
                   "ssh-mldsa44-ed25519-cert-v01@openssh.com": "ssh-mldsa44-ed25519@openssh.com"})
WEAK_SIGNATURES = frozenset(("ssh-rsa", "ssh-dss", "ssh-rsa" + CERT_SUFFIX, "ssh-dss" + CERT_SUFFIX))
SHA1_RSA_CERT = "ssh-rsa" + CERT_SUFFIX
# PQ KEX 精确识别三个名称；mlkem 自 9.9 进入默认列表，sntrup 自 8.5 可用。
PQ_KEX = frozenset(("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"))
AEAD_CIPHERS = frozenset(("chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"))
RETIRED_CIPHERS = frozenset(("3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc", "none"))
CBC_CIPHERS = frozenset(("aes128-cbc", "aes192-cbc", "aes256-cbc"))
STRICT_KEX_SHA1 = frozenset(("diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1"))
WEAK_MACS_PREFIX = ("hmac-md5", "hmac-sha1")
UMAC64_PREFIX = "umac-64"
DEFAULT_AUTHORIZED_KEYS_FILES = (".ssh/authorized_keys", ".ssh/authorized_keys2")
DEFAULT_HOST_KEY_FILES = ("/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key")
KRL_MAGIC = "SSHKRL\n\x00"
AUTH_LOG_PATTERN = re.compile(
    r"^(Accepted|Partial|Failed|Postponed) (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+) ssh2(?:: (.*))?$")
AUTH_DETAIL_PATTERN = re.compile(
    r"^(?P<type>\S+) (?P<fp>(?:SHA256|MD5):[A-Za-z0-9+/=:]+)"
    r"(?: ID .*? \(serial (?P<serial>\d+)\) CA (?P<catype>\S+) (?P<cafp>(?:SHA256|MD5):[A-Za-z0-9+/=:]+))?(?:, .*)?$")
# DEBUG3 的 `have <签名算法> signature for <类型> <指纹>`，证书另跟 ` CA <类型> <指纹>`。
SIGNATURE_LOG_PATTERN = re.compile(
    r"have ((?:rsa-sha2-256|rsa-sha2-512|ssh-rsa)(?:-cert-v01@openssh\.com)?) signature for (\S+) ((?:SHA256|MD5):[A-Za-z0-9+/=:]+)"
    r"(?: CA \S+ ((?:SHA256|MD5):[A-Za-z0-9+/=:]+))?")
# 监听者运行中把标题重写为 `sshd: <启动命令行，按空格拼接> [listener] N of A-B startups`（上游 sshd.c 监听循环）。
LISTENER_TITLE_PATTERN = re.compile(r"^sshd: (?P<args>\S.*?) \[listener\](?: \d+ of \d+-\d+ startups)?$")
BENIGN_SSHD_FLAGS = frozenset(("-D", "-e", "-i", "-d", "-dd", "-ddd", "-q", "-4", "-6"))
# authorized_keys 标志选项 → (内部标志, 取值)；允许取反的标志以上游的 no- 前缀形式登记。
AUTH_FLAGS = {"restrict": ("restrict", True), "cert-authority": ("cert_authority", True),
              "port-forwarding": ("no_port_forwarding", False), "agent-forwarding": ("no_agent_forwarding", False),
              "x11-forwarding": ("no_x11_forwarding", False), "touch-required": ("no_touch_required", False),
              "pty": ("no_pty", False), "user-rc": ("no_user_rc", False), "verify-required": ("verify_required", True),
              "no-port-forwarding": ("no_port_forwarding", True), "no-agent-forwarding": ("no_agent_forwarding", True),
              "no-x11-forwarding": ("no_x11_forwarding", True), "no-touch-required": ("no_touch_required", True),
              "no-pty": ("no_pty", True), "no-user-rc": ("no_user_rc", True),
              "no-verify-required": ("verify_required", False)}
AUTH_VALUES = {"command": "command", "environment": "environment", "from": "from", "expiry-time": "expiry",
               "principals": "principals", "permitlisten": "permitlisten", "permitopen": "permitopen",
               "tunnel": "tunnel"}
CERT_CRITICAL_NAMES = ("force-command", "source-address", "verify-required")


def validate_sshd_query(tail):
    """sshd 只接受 -t/-T 加 -f 配置路径、-C 连接上下文与白名单关键字的 -o 赋值；-E 等写盘或守护进程标志一律拒绝。"""
    rest, seen, options = list(tail[1:]), set(), 0
    while rest:
        flag, value = rest[0], rest[1] if len(rest) > 1 else None
        if value is None or flag not in ("-f", "-C", "-o"):
            raise EvidenceError("拒绝 sshd 参数")
        del rest[:2]
        if flag == "-o":
            keyword, sep, setting = value.partition("=")
            options += 1
            if (options > 64 or not sep or keyword.strip().lower() not in SSHD_OPTION_KEYWORDS
                    or len(setting) > 4096 or any(ord(ch) < 32 or ord(ch) == 127 for ch in setting)):
                raise EvidenceError("拒绝 sshd -o 选项：" + keyword[:40])
            continue
        elif flag == "-f":
            if (not value.startswith("/") or len(value) > 4096
                    or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)):
                raise EvidenceError("拒绝 sshd -f 路径")
        elif not re.fullmatch(
                r"(?:user|host|addr|laddr|lport|rdomain)=[A-Za-z0-9._:\[\]/+*?-]{1,255}"
                r"(?:,(?:user|host|addr|laddr|lport|rdomain)=[A-Za-z0-9._:\[\]/+*?-]{1,255}){0,5}", value):
            raise EvidenceError("拒绝 sshd -C 上下文")
        if flag in seen:
            raise EvidenceError("拒绝重复的 sshd 参数")
        seen.add(flag)


def validate_read_only_command(args):
    if not args or args[0] not in READ_ONLY_COMMANDS:
        raise EvidenceError("拒绝非只读命令")
    tool, tail = args[0], tuple(args[1:])
    allowed = READ_ONLY_COMMANDS[tool]
    if allowed is not None and (not tail or tail[0] not in allowed):
        raise EvidenceError("拒绝非只读子命令")
    exact = {
        "ss": {("-tlnpH",)},
        "nft": {("-j", "list", "ruleset"), ("list", "tables"), ("list", "ruleset")},
        "ufw": {("status", "verbose")},
        "journalctl": {JOURNAL_FILTERED, JOURNAL_CAPPED},
    }
    if tool in exact and tail not in exact[tool]:
        raise EvidenceError("拒绝未经声明的只读命令参数：" + tool)
    if tool == "sshd":
        validate_sshd_query(tail)


class System:
    """只执行白名单内的只读命令；一切失败都以证据异常上报，不猜测。"""

    def __init__(self):
        self.calls = []

    def run_allow_fail(self, *args):
        validate_read_only_command(args)
        self.calls.append(list(args))
        try:
            return subprocess.run(list(args), capture_output=True, text=True, timeout=60)
        except OSError as exc:
            raise EvidenceError("无法运行 " + args[0] + "：" + str(exc))
        except subprocess.TimeoutExpired:
            raise EvidenceError("命令超时：" + args[0])

    def run(self, *args):
        result = self.run_allow_fail(*args)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip().splitlines()
            raise EvidenceError(args[0] + " 退出码 " + str(result.returncode) + "：" + (detail[0][:180] if detail else "无输出"))
        return result.stdout

    def read(self, path):
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise EvidenceError("无法读取 " + path + "：" + exc.strerror)

    def read_bounded(self, path, limit=KEY_FILE_LIMIT):
        """有界读取普通文件，返回 (文本, {"size": 实际字节数})。

        O_NONBLOCK 防止在 open 处阻塞于 FIFO 或设备节点；随后用同一描述符 fstat 核对 S_ISREG，
        再按上限读取，路径替换或文件增长不会使预检失效。不设 O_NOFOLLOW，符号链接指向普通文件时照常读取。
        """
        import stat
        fd = None
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
            attrs = os.fstat(fd)
            if not stat.S_ISREG(attrs.st_mode):
                raise EvidenceError("不是普通文件：" + path)
            if attrs.st_size > limit:
                raise EvidenceError("文件超过读取上限（%d 字节）：%s" % (limit, path))
            chunks, total = [], 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise EvidenceError("读取超过上限（%d 字节）：%s" % (limit, path))
                chunks.append(chunk)
        except OSError as exc:
            raise EvidenceError("无法读取 " + path + "：" + str(exc.strerror or exc))
        finally:
            if fd is not None:
                os.close(fd)
        return b"".join(chunks).decode("utf-8", "replace"), {"size": total}

    def exists(self, path):
        try:
            Path(path).stat()
            return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as exc:
            raise EvidenceError("无法检查路径 " + path + "：" + str(exc))

    def is_dir(self, path):
        import stat
        try:
            return stat.S_ISDIR(Path(path).stat().st_mode)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError as exc:
            raise EvidenceError("无法检查目录 " + path + "：" + str(exc))

    def list_dir(self, path):
        try:
            return sorted(p.name for p in Path(path).iterdir())
        except OSError as exc:
            raise EvidenceError("无法列出目录 " + path + "：" + exc.strerror)

    def stat(self, path):
        try:
            return Path(path).stat()
        except OSError as exc:
            raise EvidenceError("无法读取属性 " + path + "：" + exc.strerror)

    def realpath(self, path):
        try:
            return str(Path(path).resolve(strict=True))
        except OSError as exc:
            raise EvidenceError("无法解析路径 " + path + "：" + str(exc))

    def mtime(self, path):
        try:
            return Path(path).stat().st_mtime
        except OSError:
            return None


class KeyFormatError(ValueError):
    """公钥编码不符合 OpenSSH wire 结构。"""


class KeyReader:
    """SSH wire 格式的只进读取器；截断、越界或尾随字节一律抛出 KeyFormatError。"""

    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, count):
        if count < 0 or self.pos + count > len(self.data):
            raise KeyFormatError("字段截断")
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def uint(self, width):
        """读取 width 字节的大端无符号整数。"""
        return int.from_bytes(self.take(width), "big")

    def string(self):
        return self.take(self.uint(4))

    def text(self):
        value = self.string()
        if b"\0" in value:
            raise KeyFormatError("字符串含 NUL")
        return value.decode("utf-8", "replace")

    def mpint(self):
        raw = self.string()
        if not raw:
            return 0
        if raw[0] & 0x80 or (len(raw) > 1 and raw[0] == 0 and not raw[1] & 0x80):
            raise KeyFormatError("mpint 不是规范正数编码")
        return int.from_bytes(raw, "big")

    def finished(self):
        if self.pos != len(self.data):
            raise KeyFormatError("存在多余尾字节")


class ReadBudget:
    """一次取证的有界读取预算：路径数与累计字节数超过上限即报证据异常。"""

    def __init__(self, paths=KEY_PATH_LIMIT, total=KEY_TOTAL_LIMIT):
        self.path_limit, self.bytes_left, self.paths_used = paths, total, 0

    def read(self, system, path, limit=KEY_FILE_LIMIT):
        if self.paths_used >= self.path_limit:
            raise EvidenceError("公钥来源路径数超过上限 %d" % self.path_limit)
        self.paths_used += 1
        text, info = system.read_bounded(path, limit)
        self.bytes_left -= info.get("size", len(text))
        if self.bytes_left < 0:
            raise EvidenceError("累计读取量超过上限")
        return text, info


def wire_string(data):
    return len(data).to_bytes(4, "big") + data


def fingerprint(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def md5_fingerprint(blob):
    return "MD5:" + ":".join("%02x" % byte for byte in hashlib.md5(blob).digest())


def signature_plain(name):
    """签名算法名称对应的裸公钥名称；rsa-sha2-* 与 ssh-rsa 同指 ssh-rsa，其余与自身相同。"""
    return {"rsa-sha2-256": "ssh-rsa", "rsa-sha2-512": "ssh-rsa"}.get(name, name)


def algorithm_acceptance(algorithms, key_type, is_cert=False):
    """算法列表对某密钥类型的适用性：yes / weak（仅 SHA-1 或 DSA 名称）/ no / unknown。"""
    if algorithms is None:
        return "unknown"
    outcome = "no"
    for token in algorithms:
        if is_cert:
            plain = CERT_PLAIN.get(token)
        elif token in CERT_PLAIN:
            continue
        else:
            plain = signature_plain(token)
            if plain not in KNOWN_KEY_NAMES:
                plain = None
        if plain is None:
            # 通配符、+/-/^ 修饰或未知算法可能仍然适用，不能据此断言拒绝。
            outcome = "unknown" if outcome == "no" else outcome
        elif plain == key_type:
            if token not in WEAK_SIGNATURES:
                return "yes"
            outcome = "weak" if outcome == "no" else outcome
    return outcome


def decode_public_fields(reader, name):
    """解析裸公钥字段；返回 (摘要, 规范裸公钥编码)。"""
    start = reader.pos
    info = {"type": name, "bits": None, "grade": KEY_UNKNOWN, "curve": None, "sk": False, "reason": None}
    if name == ED25519_NAME:
        if len(reader.string()) != 32:
            raise KeyFormatError("Ed25519 公钥长度异常")
        info.update(bits=256, grade=KEY_STRONG)
    elif name == "sk-ssh-ed25519@openssh.com":
        if len(reader.string()) != 32:
            raise KeyFormatError("Ed25519 公钥长度异常")
        reader.string()
        info.update(bits=256, grade=KEY_STRONG, sk=True)
    elif name in ECDSA_NAMES or name in SECURITY_KEY_NAMES[1:]:
        curve = reader.text()
        wanted = "nistp256" if name in SECURITY_KEY_NAMES else name[len("ecdsa-sha2-"):]
        if curve != wanted:
            raise KeyFormatError("ECDSA 曲线名称不一致")
        bits, size = ECDSA_SIZES[wanted]
        point = reader.string()
        if not point or point[0] not in (2, 3, 4, 6, 7):
            raise KeyFormatError("ECDSA 点编码非法")
        if len(point) != 1 + (size if point[0] in (2, 3) else 2 * size):
            raise KeyFormatError("ECDSA 点长度异常")
        info.update(bits=bits, grade=KEY_STRONG, curve=wanted)
        if name in SECURITY_KEY_NAMES:
            reader.string()
            info["sk"] = True
    elif name == "ssh-rsa":
        exponent, modulus = reader.mpint(), reader.mpint()
        if exponent < 3 or exponent % 2 == 0 or modulus <= 1 or modulus % 2 == 0:
            info["reason"] = "RSA 公开指数或模数非法"
        else:
            bits = modulus.bit_length()
            grade = KEY_CRITICAL if bits < RSA_LEGACY_FLOOR else KEY_LEGACY if bits < RSA_STRONG_FLOOR else KEY_STRONG
            info.update(bits=bits, grade=grade)
    elif name == "ssh-dss":
        prime, order, generator, public = (reader.mpint() for _ in range(4))
        if prime <= 1 or order <= 1 or generator <= 1 or public <= 1 or order >= prime:
            info["reason"] = "DSA 参数非法"
        else:
            info.update(bits=prime.bit_length(), grade=KEY_CRITICAL)
    elif name in MLDSA_NAMES:
        if len(reader.string()) != MLDSA_PUBLIC_BYTES:
            raise KeyFormatError("ML-DSA 公钥长度异常")
        info.update(bits=MLDSA_PUBLIC_BYTES * 8, grade=KEY_STRONG)
    else:
        raise KeyFormatError("不支持的密钥类型")
    return info, wire_string(name.encode()) + reader.data[start:reader.pos]


def decode_certificate(reader, depth):
    """解析证书字段；只返回计数与标志，不输出证书 ID、principals 等自由文本。"""
    serial, kind = reader.uint(8), reader.uint(4)
    reader.string()
    principals = KeyReader(reader.string())
    names = 0
    while principals.pos < len(principals.data):
        principals.string()
        names += 1
        if names > 256:
            raise KeyFormatError("principals 数量超过上限")
    valid_after, valid_before = reader.uint(8), reader.uint(8)

    def section(data):
        items = KeyReader(data)
        names = []
        while items.pos < len(items.data):
            names.append(items.text())
            items.string()
        return names

    critical, extensions = section(reader.string()), section(reader.string())
    reader.string()
    signer = decode_public_key(reader.string(), depth + 1)
    if signer["cert"] is not None:
        raise KeyFormatError("签发者不能是证书")
    signature = KeyReader(reader.string())
    signature_type = signature.text()
    signature.string()
    signature.finished()
    if signature_plain(signature_type) != signer["type"] or kind not in (CERT_USER, CERT_HOST):
        raise KeyFormatError("证书签名算法或证书类型非法")
    return {"kind": kind, "serial": serial, "principals": names, "valid_after": valid_after,
            "valid_before": valid_before, "signature_type": signature_type,
            "sha1_signature": signature_type in ("ssh-rsa", "ssh-dss"),
            "force_command": "force-command" in critical, "source_address": "source-address" in critical,
            "permit_pty": "permit-pty" in extensions,
            "unknown_critical": any(item not in CERT_CRITICAL_NAMES for item in critical),
            "ca": {key: signer[key] for key in ("type", "bits", "grade", "fingerprint", "reason")}}


def decode_public_key(blob, depth=0):
    """严格校验并解析 OpenSSH 公钥或证书编码；返回仅含摘要字段的字典。"""
    if depth > 2:
        raise KeyFormatError("证书嵌套过深")
    reader = KeyReader(blob)
    outer = reader.text()
    if outer in CERT_PLAIN:
        # 证书编码为「外层类型、nonce、底层公钥字段」，底层字段直接沿用裸密钥结构。
        reader.string()
        inner = CERT_PLAIN[outer]
    elif outer in KNOWN_KEY_NAMES:
        inner = outer
    else:
        raise KeyFormatError("未知密钥类型")
    info, plain_blob = decode_public_fields(reader, inner)
    result = {"type": outer, "bits": info["bits"], "grade": info["grade"], "curve": info["curve"],
              "sk": info["sk"], "reason": info["reason"], "fingerprint": fingerprint(plain_blob),
              "fingerprint_md5": md5_fingerprint(plain_blob), "cert": None, "cert_digest": None}
    if outer in CERT_PLAIN:
        result["cert"] = decode_certificate(reader, depth)
        result["cert_digest"] = fingerprint(blob)
    reader.finished()
    return result


def parse_openssh_pubkey(text):
    """纯 Python 解析 `类型 base64` 形式的 OpenSSH 公钥行；畸形或未知输入记 unknown，绝不抛出。

    不调用 ssh-keygen。返回值只含类型、位数、等级、指纹、证书摘要与原因，不含公钥编码或注释。
    """
    result = {"type": None, "declared_type": None, "bits": None, "grade": KEY_UNKNOWN, "curve": None,
              "sk": False, "reason": None, "fingerprint": None, "fingerprint_md5": None, "cert": None,
              "cert_digest": None}
    fields = str(text or "").split()
    if not fields:
        result["reason"] = "缺少公钥"
        return result
    if fields[0] in KNOWN_KEY_NAMES or fields[0] in CERT_PLAIN:
        if len(fields) < 2:
            result["reason"] = "缺少 base64 编码"
            return result
        declared, encoded = fields[0], fields[1]
    else:
        declared, encoded = None, fields[0]
    result["declared_type"] = declared
    try:
        blob = base64.b64decode(encoded.encode("ascii"), validate=True)
        if base64.b64encode(blob) != encoded.encode("ascii"):
            raise KeyFormatError("base64 不是规范编码")
    except (ValueError, UnicodeEncodeError):
        result["reason"] = "base64 非法"
        return result
    try:
        parsed = decode_public_key(blob)
    except (KeyFormatError, IndexError, ValueError, TypeError):
        result["reason"] = "公钥编码畸形或类型未知"
        return result
    if declared is not None and parsed["type"] != declared:
        result["reason"] = "行内类型与编码类型不一致"
        return result
    result.update(parsed)
    return result


def sshkey_advance_past_options(text):
    """按 sshkey_advance_past_options 语义：选项到首个未加引号的空白为止；引号不成对即报错。"""
    quoted, index = False, 0
    while index < len(text) and (quoted or text[index] not in " \t"):
        if text[index] == "\\" and index + 1 < len(text) and text[index + 1] == '"':
            index += 2
            continue
        if text[index] == '"':
            quoted = not quoted
        index += 1
    if quoted:
        raise KeyFormatError("选项引号不成对")
    return text[:index], text[index:]


def parse_expiry_time(value):
    """解析 expiry-time 的绝对时间（parse_absolute_time：年月、年月日、到秒，可带 Z 后缀按 UTC）；非法格式返回 None。"""
    body = value[:-1] if value[-1:] in ("Z", "z") else value
    if len(body) not in (4, 6, 8, 10, 12, 14) or not body.isdigit():
        return None
    moment = (int(body[:4]), int(body[4:6]) if len(body) >= 6 else 1,
              int(body[6:8]) if len(body) >= 8 else 1, int(body[8:10]) if len(body) >= 10 else 0,
              int(body[10:12]) if len(body) >= 12 else 0, int(body[12:14]) if len(body) >= 14 else 0)
    try:
        stamp = calendar.timegm(time.struct_time(moment + (0, 1, -1))) if body != value else time.mktime(
            time.struct_time(moment + (0, 1, -1)))
        check = time.gmtime(stamp) if body != value else time.localtime(stamp)
    except (ValueError, OverflowError):
        return None
    if stamp <= 0 or check[:6] != moment:
        return None
    return int(stamp)


def dequote_option_value(value):
    """opt_dequote：取值必须是双引号串，反斜杠只转义其后的双引号。"""
    if not value.startswith('"'):
        return None
    result, index = [], 1
    while index < len(value) and value[index] != '"':
        if value[index] == "\\" and index + 1 < len(value) and value[index + 1] == '"':
            index += 1
        result.append(value[index])
        index += 1
    if value[index:] != '"':
        return None
    return "".join(result)


def parse_auth_options(text):
    """解析 authorized_keys 选项（sshauthopt_parse 语义）；非法或未知选项把 invalid 置位，sshd 对这类行拒绝授权。

    标志区分大小写地匹配 no- 前缀取反；取值选项必须带双引号；选项之间只能用逗号分隔。
    """
    flags = {"restrict": False, "cert_authority": False, "no_port_forwarding": False, "no_agent_forwarding": False,
             "no_x11_forwarding": False, "no_touch_required": False, "no_pty": False, "no_user_rc": False,
             "verify_required": False, "principals": 0, "from": False, "expiry": None, "command": False, "invalid": None}
    options = (text or "").strip()
    if not options:
        return flags

    def split(options):
        """按不在引号内且未被转义的逗号切分选项。"""
        items, current, quoted, index = [], [], False, 0
        while index < len(options):
            char = options[index]
            if char == "\\" and index + 1 < len(options) and options[index + 1] == '"':
                current.append(options[index:index + 2])
                index += 2
                continue
            if char == '"':
                quoted = not quoted
            if char == "," and not quoted:
                items.append("".join(current))
                current = []
            else:
                current.append(char)
            index += 1
        if quoted:
            return None
        items.append("".join(current))
        return items

    tokens = split(options)
    if tokens is None:
        flags["invalid"] = "选项引号不成对"
        return flags
    for number, token in enumerate(tokens):
        lowered = token.lower()
        if not token:
            # 首尾多余的逗号：unexpected end-of-options。
            flags["invalid"] = "空的选项列表"
            break
        name, sep, value = lowered.partition("=")
        if name in AUTH_FLAGS and not sep:
            flags[AUTH_FLAGS[name][0]] = AUTH_FLAGS[name][1]
            continue
        if name in AUTH_FLAGS and sep:
            flags["invalid"] = "标志选项不接受赋值"
            break
        if not sep or token.partition("=")[0].lower() not in AUTH_VALUES:
            flags["invalid"] = "未知选项"
            break
        inner = dequote_option_value(value)
        if inner is None:
            flags["invalid"] = "选项取值必须是双引号串"
            break
        key = AUTH_VALUES[token.partition("=")[0].lower()]
        if key == "principals":
            flags["principals"] = len([item for item in inner.split(",") if item])
        elif key == "expiry":
            flags["expiry"] = parse_expiry_time(inner)
            if flags["expiry"] is None:
                flags["invalid"] = "expiry-time 格式非法"
        else:
            flags[key] = True
    flags["restricted"] = bool(flags["command"] or flags["restrict"] or flags["no_pty"])
    return flags


def authorized_key_entry(line, number, oversize=False):
    """按 sshd 的 authorized_keys 词法解析单行；返回脱敏条目，空行与注释行返回 None。

    只跳过首个非空字符为 # 的整行。保留引号内字符，首字段不是密钥类型时解析前导选项。
    """
    body = line.strip(" \t\r")
    if not body or body.startswith("#"):
        return None
    fields = body.split(None, 2)
    options, rest, invalid = None, body, None
    if fields[0] not in KNOWN_KEY_NAMES and fields[0] not in CERT_PLAIN:
        try:
            options, rest = sshkey_advance_past_options(body)
            rest = rest.lstrip(" \t")
        except KeyFormatError as exc:
            invalid = str(exc)
    entry = parse_openssh_pubkey(rest)
    entry["options"] = parse_auth_options(options)
    if invalid:
        entry["options"]["invalid"] = invalid
    entry.update(line=number, oversize=oversize)
    return entry


def authorized_key_entries(text, first_line=1):
    """把公钥文件文本解析为脱敏条目；返回 (条目列表, 说明列表)，超限行保留严重度但标记 oversize。"""
    entries, notes = [], []
    for offset, line in enumerate(text.split("\n")):
        if len(entries) >= KEY_ENTRY_LIMIT:
            notes.append("条目数超过 %d，后续条目未核验" % KEY_ENTRY_LIMIT)
            break
        oversize = len(line) > KEY_LINE_LIMIT
        if oversize:
            line = line[:KEY_LINE_LIMIT]
            notes.append("第 %d 行超过 %d 字符，仅按前缀核验" % (first_line + offset, KEY_LINE_LIMIT))
        try:
            entry = authorized_key_entry(line, first_line + offset, oversize)
        except (KeyFormatError, ValueError, IndexError, TypeError):
            entry = {"line": first_line + offset, "type": None, "declared_type": None, "bits": None,
                     "grade": KEY_UNKNOWN, "curve": None, "sk": False, "reason": "行无法解析",
                     "fingerprint": None, "fingerprint_md5": None, "cert": None, "cert_digest": None,
                     "options": parse_auth_options(None), "oversize": oversize}
        if entry:
            entries.append(entry)
    return entries, notes


def analyze_authorized_keys(system, path, budget=None):
    """有界读取并解析一个 authorized_keys 文件；返回 (脱敏条目列表, 说明列表)。"""
    text, _ = (budget or ReadBudget()).read(system, path)
    return authorized_key_entries(text)


def entry_role(entry):
    """条目用途：ca 为 cert-authority 信任行，cert 为误入的证书条目，其余为 user。"""
    if entry["options"].get("cert_authority"):
        return "ca"
    return "cert" if entry["cert"] else "user"


def revoked_keys(text):
    """文本 RevokedKeys 的可求值部分；KRL 无法静态求值时返回 None。"""
    if text.startswith(KRL_MAGIC):
        return None
    result = {"keys": set(), "certs": set(), "digests": set(), "invalid": 0, "unknown": False}
    for entry in authorized_key_entries(text)[0]:
        if entry["fingerprint"] is None:
            result["invalid"] += 1
            continue
        result["keys"].add(entry["fingerprint"])
        if entry["cert"]:
            result["digests"].add(entry["cert_digest"])
            result["certs"].add((entry["cert"]["ca"]["fingerprint"], entry["cert"]["serial"]))
    return result


def revocation_view(revoked):
    """把可序列化的撤销记录还原为集合视图，供成员判断使用。"""
    if not revoked:
        return None
    view = dict(revoked)
    view["keys"], view["digests"] = set(revoked["keys"]), set(revoked["digests"])
    view["certs"] = {tuple(item) for item in revoked["certs"]}
    return view


def revocation_json(revoked):
    """撤销记录的 JSON 形态：集合转为排序列表。"""
    if not revoked:
        return None
    view = dict(revoked)
    view["keys"], view["digests"], view["certs"] = sorted(revoked["keys"]), sorted(revoked["digests"]), sorted(revoked["certs"])
    return view


def entry_is_revoked(entry, revoked):
    if not revoked or entry["fingerprint"] is None:
        return False
    if entry["fingerprint"] in revoked["keys"]:
        return True
    cert = entry["cert"]
    return bool(cert and (entry["cert_digest"] in revoked["digests"]
                          or (cert["ca"]["fingerprint"], cert["serial"]) in revoked["certs"]))


def entry_status(entry, policy, revoked=None, now=None):
    """在密钥自身等级之外，按当前上下文给出 accepted / rejected / pending / unknown 与原因。"""
    now = time.time() if now is None else now
    options = entry["options"]
    role = entry_role(entry)
    if role == "cert":
        return "rejected", ["证书条目不能直接登记在 authorized_keys"]
    if options.get("invalid"):
        return "rejected", ["选项无效：" + options["invalid"]]
    if options.get("expiry") is not None and options["expiry"] <= now:
        return "rejected", ["expiry-time 已过期"]
    if entry_is_revoked(entry, revoked):
        return "rejected", ["已被 RevokedKeys 撤销"]
    if entry["reason"] or entry["grade"] == KEY_UNKNOWN:
        return "unknown", [entry["reason"] or "密钥无法解析"]
    blocked, unclear = [], []
    if revoked and revoked.get("unknown"):
        unclear.append("撤销状态无法求值")
    if entry["oversize"]:
        unclear.append("条目超过单行上限")
    if role != "ca":
        if policy.get("pubkey_enabled") is False:
            blocked.append("PubkeyAuthentication 已关闭")
        elif policy.get("pubkey_enabled") is None:
            unclear.append("PubkeyAuthentication 未采集")
        if entry["type"] == "ssh-rsa":
            floor = policy.get("rsa_floor")
            if entry["bits"] < RSA_MINIMUM_BITS:
                blocked.append("RSA 低于 OpenSSH 最低 %d 位" % RSA_MINIMUM_BITS)
            elif floor is None:
                unclear.append("RequiredRSASize 未采集")
            elif entry["bits"] < floor:
                blocked.append("RSA 低于 RequiredRSASize %d" % floor)
        if policy.get("dsa_removed") and entry["type"] == "ssh-dss":
            blocked.append("目标构建已移除 DSA")
        acceptance = algorithm_acceptance(policy.get("algorithms"), entry["type"])
        if acceptance == "no" and not blocked:
            blocked.append("PubkeyAcceptedAlgorithms 不接受该密钥类型")
        elif acceptance == "unknown":
            unclear.append("PubkeyAcceptedAlgorithms 未采集或含无法解释的名称")
    if blocked:
        return "rejected", unclear + blocked
    if unclear:
        return "unknown", unclear
    if options.get("from"):
        return "pending", ["from= 来源限制未核实"]
    return "accepted", []


def key_summary(sources, policy, now=None):
    """汇总认证来源：等级计数、覆盖完整性、无限制管理候选计数与逐条状态。"""
    now = time.time() if now is None else now
    revoked = revocation_view(sources.get("revoked"))
    # strong/legacy/critical/unknown 是等级计数；accepted/rejected/pending/status_unknown 是上下文状态计数。
    summary = {"total": 0, "strong": 0, "legacy": 0, "critical": 0, "unknown": 0, "accepted": 0, "rejected": 0,
               "pending": 0, "status_unknown": 0, "restricted": 0, "ca": 0, "sha1_only": 0, "management_candidates": 0,
               "candidates_verified": 0, "ca_paths": 0,
               "has_critical_keys": False, "has_legacy_keys": False, "has_unknown_keys": False,
               "coverage_complete": bool(sources.get("coverage_complete")), "gaps": list(sources.get("gaps", [])),
               "entries": []}
    groups = [(item, "file") for item in sources.get("files", [])]
    if sources.get("ca"):
        groups.append((sources["ca"], "ca"))
    for item, origin in groups:
        if item.get("state") != "read":
            continue
        for base in item["entries"]:
            entry = dict(base)
            if origin == "ca":
                # TrustedUserCAKeys 文件里的每一行都是 CA 信任行。
                entry["options"] = dict(entry["options"], cert_authority=True)
            status, reasons = entry_status(entry, policy, revoked, now)
            if sources.get("pubkey_refused") and status != "rejected":
                status, reasons = "rejected", ["RevokedKeys 文件不可读，sshd 拒绝全部公钥认证"]
            if item.get("blocked") and status != "rejected":
                status, reasons = "rejected", [item["blocked"]]
            role = entry_role(entry)
            sha1_only = (role == "user" and status == "accepted"
                         and algorithm_acceptance(policy.get("algorithms"), entry["type"]) == "weak")
            entry.update(status=status, reasons=reasons, source=origin, role=role, sha1_only=sha1_only)
            summary["sha1_only"] += sha1_only
            summary["entries"].append(entry)
            summary["total"] += 1
            summary[entry["grade"]] += 1
            summary["has_critical_keys"] |= entry["grade"] == KEY_CRITICAL
            summary["has_legacy_keys"] |= entry["grade"] == KEY_LEGACY
            summary["has_unknown_keys"] |= entry["grade"] == KEY_UNKNOWN
            if role == "ca":
                summary["ca"] += 1
                summary["ca_paths"] += status == "accepted" and entry["grade"] != KEY_CRITICAL
            summary[status if status in ("accepted", "rejected", "pending") else "status_unknown"] += 1
            if (role == "user" and status == "accepted" and not sha1_only and not entry["oversize"]
                    and entry["grade"] in (KEY_STRONG, KEY_LEGACY)):
                if entry["options"].get("restricted"):
                    summary["restricted"] += 1
                else:
                    summary["management_candidates"] += 1
                    access = item.get("access") or {}
                    summary["candidates_verified"] += access.get("readable") is True and access.get("strict_modes_ok") is not False
    return summary


def path_access(system, path, uid, gids, strict_modes):
    """按目标用户模拟 DAC，并同时核对原路径与符号链接解析后路径的权限链。"""
    try:
        resolved = system.realpath(path)
    except EvidenceError as exc:
        return {"readable": None, "strict_modes_ok": None, "detail": str(exc)}
    readable, safe = True, True
    for candidate in dict.fromkeys((path, resolved)):
        parts = [part for part in candidate.split("/") if part and part != "."]
        chain = ["/"] + ["/" + "/".join(parts[:index]) for index in range(1, len(parts) + 1)]
        for position, component in enumerate(chain):
            try:
                attrs = system.stat(component)
            except EvidenceError as exc:
                return {"readable": None, "strict_modes_ok": None, "detail": str(exc)}
            last = position == len(chain) - 1
            needed, shift = (4 if last else 1), (6 if attrs.st_uid == uid else 3 if attrs.st_gid in gids else 0)
            readable = readable and bool(attrs.st_mode >> shift & needed)
            if strict_modes:
                safe = safe and attrs.st_uid in (0, uid) and not attrs.st_mode & 0o022
    return {"readable": readable, "strict_modes_ok": safe, "detail": None}


def expand_config_path(raw, home, user, uid):
    """展开 AuthorizedKeysFile 等指令支持的 %%、%h、%U、%u；相对路径以目标用户家目录为基准。"""
    home = home.rstrip("/")
    path = raw.replace("%%", "\x00").replace("%h", home).replace("%U", str(uid)).replace("%u", user)
    return path.replace("\x00", "%") if path.startswith("/") else home + "/" + path.replace("\x00", "%")


def resolve_auth_paths(system, raw, home, user, uid, version):
    """展开 AuthorizedKeysFile/AuthorizedPrincipalsFile 路径；通配符仅在确认支持 glob 的版本求值。"""
    paths = [expand_config_path(item, home, user, uid) for item in raw.split()]
    if not any(any(ch in path for ch in "*?[") for path in paths):
        return paths, None
    if version is None:
        return [], "通配符支持取决于 OpenSSH 版本（10.0 起），服务端版本未知"
    if version < (10, 0):
        return paths, None
    resolved = []
    for path in paths:
        resolved.extend(sshd_include_paths(system, path) if any(ch in path for ch in "*?[") else [path])
    return resolved, None


def pubkey_policy(effective, version=None):
    """从有效配置提取用户公钥的接受策略；转储缺失的关键项保持 None，不作乐观假设。"""
    if not effective:
        return {"pubkey_enabled": None, "algorithms": None, "rsa_floor": None, "dsa_removed": None}
    raw = first_value(effective, "pubkeyacceptedalgorithms") or first_value(effective, "pubkeyacceptedkeytypes")
    size = first_value(effective, "requiredrsasize")
    return {"pubkey_enabled": {"yes": True, "no": False}.get(first_value(effective, "pubkeyauthentication")),
            "algorithms": algorithm_tokens(raw),
            "rsa_floor": int(size) if size is not None and size.isdigit() else None if size is not None else RSA_MINIMUM_BITS,
            "dsa_removed": True if version and version >= (10, 0) else None}


def auth_source_facts(system, account, effective, version=None):
    """目标用户的认证来源取证：AuthorizedKeysFile、目标用户 DAC 可读性与 StrictModes、CA、principals、撤销状态。"""
    facts = {"files": [], "ca": None, "command": None, "principals": None, "revoked": None, "policy": None,
             "coverage_complete": True, "pubkey_refused": False, "gaps": []}
    if not effective:
        facts.update(coverage_complete=False, gaps=["sshd 有效配置未采集，认证来源未知"])
        return facts
    policy = pubkey_policy(effective, version)
    facts["policy"] = {key: value for key, value in policy.items() if key != "algorithms"}
    home, user, uid = account.get("home"), account["user"], account["uid"]
    if not home:
        facts.update(coverage_complete=False, gaps=["家目录未知，无法展开认证来源路径"])
        return facts
    budget = ReadBudget()
    gids = account.get("gids") or []
    strict = first_value(effective, "strictmodes") == "yes"

    def read_text(path):
        """有界读取一个来源文件；返回 (状态, 文本, 说明)，明确不存在与拒读分开记录。"""
        try:
            if not system.exists(path):
                return "missing", "", []
            text, _ = budget.read(system, path)
        except EvidenceError as exc:
            return "unreadable", "", [str(exc)]
        return "read", text, []

    def record(source):
        """登记一个来源：解析条目、核对访问权限，并在证据不完整时标记覆盖缺口。"""
        state, text, notes = read_text(source["path"])
        source.update(state=state, notes=notes)
        if state == "read":
            source["entries"], extra = authorized_key_entries(text)
            source["notes"] = source["notes"] + extra
            if source.get("user_readable"):
                source["access"] = path_access(system, source["path"], uid, gids, strict)
                if source["access"]["readable"] is False:
                    source["blocked"] = "目标用户对该文件无读取权限，sshd 无法采用"
                elif source["access"]["strict_modes_ok"] is False:
                    source["blocked"] = "属主或权限不满足 StrictModes，sshd 拒绝采用"
        # 明确不存在的文件与按服务身份读取的 CA 文件没有目标用户访问结论，不算缺口。
        access = source.get("access")
        if (state not in ("read", "missing") or source["notes"]
                or access is not None and None in (access["readable"], access["strict_modes_ok"])):
            facts["coverage_complete"] = False
        if state == "unreadable":
            facts["gaps"].append("无法读取 %s：%s" % (source["path"], "; ".join(notes) or "拒读"))
        return text

    raw_files = first_value(effective, "authorizedkeysfile")
    if raw_files is None:
        facts.update(coverage_complete=False)
        facts["gaps"].append("有效配置缺少 authorizedkeysfile，按上游默认双文件取证")
        raw_files = " ".join(DEFAULT_AUTHORIZED_KEYS_FILES)
    paths, gap = ([], None) if raw_files == "none" else resolve_auth_paths(
        system, raw_files, home, user, uid, version)
    if gap:
        facts.update(coverage_complete=False)
        facts["gaps"].append(gap)
    for path in paths:
        source = {"path": path, "entries": [], "notes": [], "access": None, "blocked": None, "user_readable": True}
        record(source)
        facts["files"].append(source)

    raw_ca = first_value(effective, "trustedusercakeys")
    if raw_ca and raw_ca != "none":
        source = {"path": expand_config_path(raw_ca, home, user, uid), "entries": [], "notes": [], "access": None,
                  "blocked": None, "user_readable": False}
        record(source)
        facts["ca"] = source

    raw_revoked = first_value(effective, "revokedkeys")
    if raw_revoked and raw_revoked != "none":
        revoked = {"raw": raw_revoked, "files": [], "keys": set(), "certs": set(), "digests": set(),
                   "invalid": 0, "unknown": False}
        for item in raw_revoked.split():
            path = expand_config_path(item, home, user, uid)
            state, text, notes = read_text(path)
            entry_file = {"path": path, "state": state}
            if state == "read":
                parsed = revoked_keys(text)
                if parsed is None:
                    # KRL 无法静态求值。
                    entry_file["state"] = "krl"
                    facts["gaps"].append("RevokedKeys 是 KRL，无法静态求值：%s" % path)
                else:
                    for name in ("keys", "certs", "digests"):
                        revoked[name] |= parsed[name]
                    revoked["invalid"] += parsed["invalid"]
            elif state == "missing":
                # 手册：撤销文件不可读时 sshd 对全部用户拒绝公钥认证。
                entry_file["state"] = "missing"
                facts["gaps"].append("已配置的 RevokedKeys 不存在，sshd 将拒绝全部公钥认证：%s" % path)
            else:
                facts["gaps"].append("无法读取 RevokedKeys %s：%s" % (path, "; ".join(notes) or "拒读"))
            if entry_file["state"] != "read":
                facts["coverage_complete"] = False
            revoked["unknown"] |= entry_file["state"] != "read"
            revoked["files"].append(entry_file)
        if revoked["invalid"]:
            revoked["unknown"] = True
            facts["gaps"].append("RevokedKeys 含 %d 条无法解析的记录" % revoked["invalid"])
        facts["pubkey_refused"] = any(item["state"] == "missing" for item in revoked["files"])
        facts["revoked"] = revocation_json(revoked)

    facts["principals"] = {"file": None, "command": None}
    raw_principals = first_value(effective, "authorizedprincipalsfile")
    if raw_principals and raw_principals != "none":
        paths, gap = resolve_auth_paths(system, raw_principals, home, user, uid, version)
        if gap:
            facts.update(coverage_complete=False)
            facts["gaps"].append(gap)
        files = []
        for path in paths:
            state, text, notes = read_text(path)
            item = {"path": path, "state": state, "count": None, "readable": None}
            if state == "read":
                item["count"] = sum(1 for line in text.split("\n") if line.split("#", 1)[0].strip())
                item["readable"] = path_access(system, path, uid, gids, strict)["readable"]
            if state != "missing" and (state != "read" or item["readable"] is not True):
                facts["coverage_complete"] = False
                facts["gaps"].append("AuthorizedPrincipalsFile 对目标用户不可读：%s" % path)
            files.append(item)
        facts["principals"]["file"] = {"raw": raw_principals, "files": files}
    command = first_value(effective, "authorizedprincipalscommand")
    if command and command != "none":
        facts["principals"]["command"] = {"user": first_value(effective, "authorizedprincipalscommanduser")}
        facts["coverage_complete"] = False
        facts["gaps"].append("已配置 AuthorizedPrincipalsCommand，仅采集配置，证书 principals 无法静态核对")
    command = first_value(effective, "authorizedkeyscommand")
    if command and command != "none":
        facts["command"] = {"user": first_value(effective, "authorizedkeyscommanduser")}
        facts["coverage_complete"] = False
        facts["gaps"].append("已配置 AuthorizedKeysCommand，仅采集配置；它可能提供静态文件之外的密钥")
    return facts


def account_facts(system, user, effective=None, version=None, now=None):
    """账户、默认 authorized_keys 的旧行数口径与权限，加上生效认证来源的结构化密钥摘要。"""
    facts = {"user": user, "authorized_keys_readable": False}
    try:
        facts["uid"] = int(system.run("id", "-u", user).strip())
    except (EvidenceError, ValueError) as exc:
        facts.update(exists=False, detail=str(exc))
        return facts
    facts["exists"] = True
    try:
        facts["groups"] = system.run("id", "-nG", user).split()
    except EvidenceError:
        facts["groups"] = []
    try:
        facts["gids"] = sorted({int(gid) for gid in system.run("id", "-G", user).split()})
    except (EvidenceError, ValueError):
        facts["gids"] = []
    try:
        home = system.run("getent", "passwd", user).split(":")[5]
    except (EvidenceError, IndexError):
        home = None
    facts["sudo"] = "sudo" in facts.get("groups", []) and facts["uid"] != 0
    facts["home"] = home
    if home:
        keyfile = home.rstrip("/") + "/.ssh/authorized_keys"
        facts["authorized_keys_path"] = keyfile
        try:
            content = system.read_bounded(keyfile)[0]
            facts["authorized_keys_readable"] = True
            # 旧行数口径：默认文件中非空、非注释行的数量，畸形条目同样计入。
            facts["authorized_keys_count"] = sum(bool(line.strip()) and not line.lstrip().startswith("#")
                                                  for line in content.splitlines())
            attrs = [("home", home), ("ssh_dir", home.rstrip("/") + "/.ssh"), ("authorized_keys", keyfile)]
            for label, path in attrs:
                st = system.stat(path)
                facts[label + "_mode"] = oct(st.st_mode & 0o777)
                # OpenSSH 以目标用户身份读取 .ssh 与 authorized_keys；root 属主会导致公钥登录失败。
                if label == "home":
                    facts[label + "_owner_ok"] = st.st_uid in (0, facts["uid"])
                else:
                    facts[label + "_owner_ok"] = st.st_uid == facts["uid"]
            facts["permissions_safe"] = all(
                facts[label + "_owner_ok"] and not (int(facts[label + "_mode"], 8) & 0o022)
                for label, _ in attrs)
        except EvidenceError as exc:
            facts["permissions_safe"] = False
            facts["detail"] = str(exc)
    facts["auth_sources"] = auth_source_facts(system, facts, effective, version)
    facts["keys"] = key_summary(facts["auth_sources"], pubkey_policy(effective, version), now)
    return facts


def first_value(options, name, default=None):
    values = (options or {}).get(name)
    return values[0] if values else default


def algorithm_tokens(raw):
    """逗号分隔的算法列表；缺失返回 None，名称保持原样不做大小写改写。"""
    if raw is None:
        return None
    return [token.strip() for token in raw.split(",") if token.strip()]


def unevaluated_tokens(tokens):
    """sshd -T 输出里不应出现配置修饰符或通配符；出现即视为未经求值的原始配置文本。"""
    return any(token[:1] in "+-^" or "*" in token or "?" in token for token in tokens or [])


def signature_policy(algorithms, key_type, is_cert=False):
    """签名策略对某密钥类型的结论：weak/strong 分别是弱名称与非弱名称的适用性；列表缺失返回 None。"""
    if algorithms is None or unevaluated_tokens(algorithms):
        return None
    weak = [token for token in algorithms if token in WEAK_SIGNATURES]
    return {"weak": algorithm_acceptance(weak, key_type, is_cert),
            "strong": algorithm_acceptance([token for token in algorithms if token not in WEAK_SIGNATURES],
                                           key_type, is_cert),
            "unknown": algorithm_acceptance(algorithms, key_type, is_cert) == "unknown"}


def sshd_effective(system, config, context=None, extra_options=()):
    """`sshd -T` 的归一化求值：指令名统一小写，多值指令按出现顺序聚合为列表，值保持原样。"""
    args = ["sshd", "-T", "-f", config]
    for option in list(extra_options):
        args += ["-o", option]
    if context:
        args += ["-C", context]
    validate_sshd_query(tuple(args[1:]))
    options = {}
    for line in system.run(*args).splitlines():
        key, sep, value = line.partition(" ")
        if sep:
            if key != key.lower():
                system.sshd_dump_mixed_case = True
            options.setdefault(key.lower(), []).append(value.strip())
    if "kbdinteractiveauthentication" not in options and "challengeresponseauthentication" in options:
        # 兼容只转储旧字段的构建；存在两个字段时保留原始值供策略分别核对。
        options["kbdinteractiveauthentication"] = list(options["challengeresponseauthentication"])
    return options


def openssh_version(system, effective=None):
    """服务端 OpenSSH 版本：依次取包元数据与二进制内的版本串，并记录 `sshd -T` 可证实的能力。"""
    facts = {"version": None, "tuple": None, "source": None, "capabilities": []}
    try:
        status = system.read_bounded("/var/lib/dpkg/status", 16777216)[0]
    except EvidenceError:
        status = ""
    match = re.search(r"^Package: openssh-server\n(?:[^\n]+\n)*?Version: (?:\d+:)?(\d+)\.(\d+)p(\d+)",
                      status, re.M)
    source = "dpkg"
    if not match:
        source = "binary"
        for path in ("/usr/sbin/sshd", "/usr/local/sbin/sshd"):
            try:
                binary = system.read_bounded(path, 67108864)[0]
            except EvidenceError:
                continue
            match = re.search(r"OpenSSH_(\d+)\.(\d+)p(\d+)", binary)
            if match:
                break
    if match:
        numbers = tuple(int(part) for part in match.groups())
        facts.update(version="%d.%dp%d" % numbers, tuple=numbers[:2], source=source)
    if effective:
        if "requiredrsasize" in effective:
            facts["capabilities"].append("requiredrsasize（9.1 起）")
        if "pubkeyacceptedalgorithms" in effective:
            facts["capabilities"].append("pubkeyacceptedalgorithms（8.5 起）")
    if getattr(system, "sshd_dump_mixed_case", False):
        facts["capabilities"].append("转储指令名使用原大小写（10.4 起）")
    return facts


def boot_identity(system):
    """(btime 秒, boot_id)；任一项不可读即为 None。"""
    btime, boot_id = None, None
    try:
        btime = int(re.search(r"^btime (\d+)$", system.read("/proc/stat"), re.M)[1])
    except (EvidenceError, AttributeError, ValueError):
        pass
    try:
        boot_id = system.read("/proc/sys/kernel/random/boot_id").strip()
    except EvidenceError:
        pass
    return btime, boot_id


def boot_id_key(value):
    """journal 的 _BOOT_ID 没有连字符，内核导出的 UUID 有连字符。"""
    return value.replace("-", "").lower() if isinstance(value, str) else None


def clock_ticks():
    try:
        return os.sysconf("SC_CLK_TCK") or 100
    except (ValueError, OSError, AttributeError):
        return 100


def process_identity(system, marker):
    status = system.read("/proc/%s/status" % marker)
    stat = system.read("/proc/%s/stat" % marker)
    fields = stat.rpartition(")")[2].split()
    return {"pid": int(stat.split(" ", 1)[0]), "ppid": int(re.search(r"^PPid:\s*(\d+)$", status, re.M)[1]),
            "name": re.search(r"^Name:\s*(\S+)$", status, re.M)[1], "start_ticks": int(fields[19])}


def process_chain(system):
    """从 /proc/self 逐级上溯的进程链 [{pid, name, ppid, start_ticks}]；读取失败即截断并返回 False。"""
    chain, marker, seen, complete = [], "self", set(), False
    for _ in range(64):
        try:
            entry = process_identity(system, marker)
        except (EvidenceError, AttributeError, IndexError, ValueError, TypeError):
            break
        chain.append(entry)
        if entry["ppid"] <= 1 or entry["ppid"] in seen:
            complete = True
            break
        seen.add(entry["pid"])
        marker = str(entry["ppid"])
    return chain, complete


def read_argv(system, pid):
    try:
        return [item for item in system.read("/proc/%d/cmdline" % pid).split("\0") if item]
    except (EvidenceError, AttributeError):
        return None


def instance_argv(argv):
    """sshd 实例的启动 argv：原样 argv，或把监听者的标题还原成的 argv；返回 (argv, 是否来自标题)。

    标题由 argv 以空格拼接，含空白的单个参数无法还原，会表现为裸词并被 parse_sshd_argv 判为不可重放；
    其它被重写的标题（例如 `sshd: user [priv]`）无法还原，返回 (None, True)。
    """
    if argv and not any(char.isspace() for char in argv[0]):
        return argv, False
    if argv and len(argv) == 1:
        match = LISTENER_TITLE_PATTERN.match(argv[0])
        if match:
            return match.group("args").split(), True
    return None, True


def parse_sshd_argv(argv):
    """解析 sshd 启动参数：返回 (配置文件, -o 选项, 影响主机密钥的标志, 其余标志)。"""
    config, options, host_flags, others = None, [], [], []
    value_flags = ("-f", "-o", "-h", "-c", "-p", "-u", "-E", "-C", "-g")
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg in value_flags:
            if index + 1 >= len(argv):
                others.append(arg)
                index += 1
                continue
            value = argv[index + 1]
            index += 2
            flag = arg
        elif len(arg) > 2 and arg[:2] in value_flags:
            flag, value = arg[:2], arg[2:]
            index += 1
        else:
            others.append(arg)
            index += 1
            continue
        if flag == "-f":
            config = value
        elif flag == "-o":
            options.append(value)
        elif flag in ("-h", "-c"):
            host_flags.append(flag)
        else:
            others.append(flag)
    return config, options, host_flags, others


def sshd_runtime_facts(system, chain, monitor_pid=None):
    """识别当前会话所属的 sshd 实例：启动参数、可重放性与进程启动时间。

    认证记录的 _PID 指向 monitor；其上方同属进程链的 sshd 为监听者（传统服务），
    没有则为逐连接实例（ssh.socket Accept=yes 或 inetd），后者每个连接重新读取配置。
    启动参数只重放 -f 与白名单 -o，其余非良性标志与主机密钥覆盖均标不可重放。
    """
    facts = {"mode": None, "monitor": None, "listener": None, "config": None, "options": [], "replayable": False,
             "host_key_override": False, "detail": None, "process_start": None, "other_flags": [],
             "title_rewritten": False}
    lineage = [entry for entry in chain if entry["name"] in ("sshd", "sshd-session")]
    if not lineage:
        facts["detail"] = "进程链中没有 sshd 会话进程"
        return facts
    btime, _ = boot_identity(system)
    if btime is None:
        facts["detail"] = "系统启动时间不可读"
        return facts
    ticks = clock_ticks()
    top = lineage[-1]
    if monitor_pid is not None and any(entry["pid"] == monitor_pid for entry in lineage):
        monitor = next(entry for entry in lineage if entry["pid"] == monitor_pid)
    elif (len(lineage) >= 2 and top["name"] == "sshd" and top["ppid"] == 1
          and "-i" not in (instance_argv(read_argv(system, top["pid"]) or ["-i"])[0] or ["-i"])):
        # 没有认证记录可用于定位 monitor：父进程为 1 且非 -i 的 sshd 是监听者。
        monitor = lineage[-2]
    else:
        monitor = top
    index = lineage.index(monitor)
    listener = lineage[index + 1] if (index + 1 < len(lineage)
                                      and lineage[index + 1]["pid"] == monitor["ppid"]) else None
    facts["monitor"] = {"pid": monitor["pid"], "start": btime + monitor["start_ticks"] / ticks}
    facts["mode"] = "daemon" if listener else "per-connection"
    instance = listener or monitor
    if listener:
        facts["listener"] = {"pid": listener["pid"], "start": btime + listener["start_ticks"] / ticks}
    facts["process_start"] = btime + instance["start_ticks"] / ticks
    raw_argv = read_argv(system, instance["pid"])
    if raw_argv is None:
        facts["detail"] = "无法读取 sshd 实例的启动参数"
        return facts
    argv, facts["title_rewritten"] = instance_argv(raw_argv)
    if argv is None:
        facts["detail"] = "sshd 进程标题已被重写且不是可还原的监听者标题，无法证明完整启动 argv"
        return facts
    config, options, host_flags, others = parse_sshd_argv(argv)
    host_override = bool(host_flags) or any(
        option.partition("=")[0].strip().lower() in ("hostkey", "hostcertificate", "hostkeyagent") for option in options)
    facts.update(config=config, options=list(options), host_key_override=host_override, other_flags=others)
    if host_flags:
        facts["detail"] = "启动参数含主机密钥/证书覆盖标志，不能安全重放：" + " ".join(host_flags)
        return facts
    unsupported = [flag for flag in others if flag not in BENIGN_SSHD_FLAGS]
    if unsupported:
        facts["detail"] = "启动参数含无法安全重放的标志：" + " ".join(unsupported)
        return facts
    query = ["-T"] + (["-f", config] if config else [])
    for option in options:
        query += ["-o", option]
    try:
        validate_sshd_query(tuple(query + ["-C", "user=x"]))
        facts["replayable"] = True
    except EvidenceError as exc:
        facts["detail"] = "启动参数不能安全重放：" + str(exc)
    return facts


def listener_reload_generations(journal, listener_pid, boot_id=None, not_after=None):
    """截至连接出生的重载代次 [(时间, 已确认成功)]，监听成功记录也须在截止前。"""
    boot_key = boot_id_key(boot_id)
    records = sorted((record for record in (journal or {}).get("records", [])
                      if record["pid"] == listener_pid
                      and (boot_key is None or boot_id_key(record.get("boot_id")) == boot_key)
                      and (not_after is None or record["time"] <= not_after)),
                     key=lambda record: record["time"])
    generations = []
    for record in records:
        message = record["message"].strip()
        if message.endswith("Received SIGHUP; restarting."):
            generations.append([record["time"], False])
        elif generations and not generations[-1][1] and message.startswith("Server listening on"):
            generations[-1][1] = True
    return [tuple(item) for item in generations]


def instance_load_time(system, runtime, journal=None, not_after=None, boot_id=None):
    """连接进程出生时（not_after）生效的配置加载时间；此后的重载不属于该连接，未确认成功的最近重载返回 None。"""
    if not runtime or not runtime.get("process_start"):
        return None
    load_time = runtime["process_start"]
    if runtime.get("mode") == "daemon":
        if journal is None or not runtime.get("listener"):
            return None
        earlier = listener_reload_generations(journal, runtime["listener"]["pid"], boot_id, not_after)
        if earlier:
            if not earlier[-1][1]:
                return None
            load_time = max(load_time, earlier[-1][0])
    return load_time


def instance_non_drift(system, runtime, journal, config_files, session_time=None, boot_id=None):
    """运行态未漂移判据：启动参数可重放，且连接进程出生时生效的成功加载晚于全部配置文件修改。

    sshd 的每个连接沿用其出生时监听者内存里的配置，所以以连接进程的启动时间而非认证时间取加载代次；
    出生之后的重载、配置修改或认证完成时间都不能反向证明旧连接适用的策略。
    """
    if not runtime or not runtime.get("replayable") or not config_files:
        return False
    cutoffs = [value for value in ((runtime.get("monitor") or {}).get("start"), session_time) if value is not None]
    if not cutoffs:
        return False
    cutoff = min(cutoffs)
    load_time = instance_load_time(system, runtime, journal, cutoff, boot_id)
    if load_time is None or load_time > cutoff:
        return False
    for path in config_files:
        mtime = system.mtime(path)
        if mtime is None or mtime >= load_time:
            return False
    return True


def auth_journal(system):
    """本 boot 的 sshd 认证日志（JSON 行）；优先服务端过滤，不支持 -g 时回退到条数封顶的形式。"""
    if hasattr(system, "auth_journal"):
        return system.auth_journal
    journal = {"records": [], "invalid": 0, "error": None, "capped": False}
    output = ""
    try:
        output = system.run("journalctl", *JOURNAL_FILTERED)
    except EvidenceError:
        try:
            output = system.run("journalctl", *JOURNAL_CAPPED)
            journal["capped"] = True
        except EvidenceError as exc:
            journal["error"] = str(exc)
    for line in output.splitlines():
        try:
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError("not an object")
            message = item["MESSAGE"]
            if isinstance(message, list):
                message = "".join(chr(int(part)) if str(part).isdigit() else str(part) for part in message)
            record = {"time": int(item["__REALTIME_TIMESTAMP"]) / 1e6, "pid": int(item["_PID"]),
                      "boot_id": item.get("_BOOT_ID"), "identifier": item.get("SYSLOG_IDENTIFIER"), "comm": item.get("_COMM"),
                      "message": str(message)}
        except (ValueError, KeyError, TypeError):
            journal["invalid"] += 1
            continue
        journal["records"].append(record)
    if journal["capped"] and len(journal["records"]) >= 50000:
        journal["invalid"] += 1
    journal["records"].sort(key=lambda record: record["time"])
    system.auth_journal = journal
    return journal


def parse_auth_detail(detail):
    """认证日志 `ssh2:` 之后的部分：密钥类型标签与指纹，证书另含签发者指纹与序列号。"""
    match = AUTH_DETAIL_PATTERN.match(detail or "")
    if not match:
        return None
    serial = match.group("serial")
    return {"type": match.group("type"), "fingerprint": match.group("fp"), "cert": match.group("cafp") is not None,
            "ca_fingerprint": match.group("cafp"), "serial": int(serial) if serial is not None else None}


def auth_process_bound(system, record, session_processes, child_spawns, btime, ticks):
    """返回认证记录所属的会话进程；子进程须由出生时刻或同一启动的 monitor 创建记录证明。"""
    pid, stamp = record["pid"], record["time"]
    monitor = session_processes.get(pid)
    if monitor is not None:
        return monitor if stamp >= btime + monitor["start_ticks"] / ticks - 1 else None
    try:
        child = process_identity(system, pid)
    except (EvidenceError, AttributeError, IndexError, ValueError, TypeError):
        child = None
    if child and btime + child["start_ticks"] / ticks - 1 <= stamp:
        monitor = session_processes.get(child["ppid"])
        return monitor if (child["name"] == "sshd-auth" and monitor
                           and child["start_ticks"] >= monitor["start_ticks"]) else None
    if record.get("comm") not in (None, "sshd", "sshd-auth") or not (
            record.get("comm") == "sshd-auth" or record.get("identifier") == "sshd-auth"):
        return None
    parents = {parent for created, parent in child_spawns.get(pid, ()) if created <= stamp}
    return session_processes[next(iter(parents))] if len(parents) == 1 else None


def logged_signature(records, attempt, fingerprint, ca_fingerprint=None):
    """DEBUG3 日志里绑定到本次认证的签名算法：`have <算法> signature for <类型> <指纹>`。"""
    found = None
    for record in records:
        match = SIGNATURE_LOG_PATTERN.search(record["message"])
        if (match and match.group(3) == fingerprint and record["pid"] == attempt["pid"]
                and (ca_fingerprint is None or match.group(4) is None or match.group(4) == ca_fingerprint)
                and attempt["time"] - 5 <= record["time"] <= attempt["time"] + 0.001):
            found = match.group(1)
    return found


def session_evidence(system, connection, user, effective=None, extra=None):
    """当前 SSH 会话的取证结论：关联本次启动、对端、目标账户、会话进程和完整认证组合。

    旧记录、错误进程、配置漂移、模糊的 RSA 签名或残缺的多因素都不能通过；证据不足保持 unknown。
    """
    extra = extra or {}
    now = time.time()
    result = {"status": C_UNKNOWN, "detail": None, "method": None, "complete": False, "factors": [],
              "rsa_sha2": None, "signature": None, "instance": None, "hints": [], "combinations": None,
              "non_drift": None}
    if not connection or not user:
        result["detail"] = "未检测到 SSH 会话或目标账户"
        return result

    def stop(detail):
        result.update(detail=detail)
        return result

    journal = auth_journal(system)
    if journal["error"]:
        return stop("journal 认证日志不可读：" + journal["error"])
    if journal["invalid"]:
        return stop("journal 记录不完整或存在无法解析的条目")
    chain, _ = process_chain(system)
    lineage = [entry for entry in chain if entry["name"] in ("sshd", "sshd-session")]
    if not lineage:
        return stop("进程链中没有 sshd 会话进程：请从目标端口的全新 SSH 会话运行，控制台或 tmux 不能代替")
    btime, boot_id = boot_identity(system)
    if not boot_id or btime is None:
        return stop("boot_id 或启动时间不可读，无法绑定当前启动")

    ticks = clock_ticks()
    runtime = sshd_runtime_facts(system, chain)
    listener_pid = (runtime.get("listener") or {}).get("pid")
    session_processes = {entry["pid"]: entry for entry in lineage if entry["pid"] != listener_pid}
    boot_key = boot_id_key(boot_id)
    records = [record for record in journal["records"] if boot_id_key(record.get("boot_id")) == boot_key]
    child_spawns = {}
    for record in records:
        parent = session_processes.get(record["pid"])
        if not parent or record.get("identifier") != "sshd-session":
            continue
        match = re.fullmatch(r"(?:debug2: )?(?:privsep_preauth: )?Network child is on pid ([1-9][0-9]*)",
                             record["message"].strip())
        if match and record["time"] >= btime + parent["start_ticks"] / ticks:
            child_spawns.setdefault(int(match[1]), []).append((record["time"], parent["pid"]))
    scoped = []
    for record in records:
        match = AUTH_LOG_PATTERN.match(record["message"].strip())
        if (not match or match[3] != user or match[4] != connection["source"] or int(match[5]) != connection["source_port"]
                or record.get("identifier") not in (None, "sshd", "sshd-session", "sshd-auth") or record["time"] > now + 5):
            continue
        monitor = auth_process_bound(system, record, session_processes, child_spawns, btime, ticks)
        if monitor:
            scoped.append(dict(record, state=match[1], method=match[2], detail=match[6] or "", monitor=monitor))
    accepted = [item for item in scoped if item["state"] == "Accepted"]
    if not accepted:
        return stop("本次启动的 journal 中没有与当前账户、对端和会话进程匹配的 Accepted 记录；请核对端口复用、日志及认证子进程归属")
    final = accepted[-1]
    result["method"] = final["method"]
    monitor = final["monitor"]
    runtime = sshd_runtime_facts(system, chain, monitor["pid"])
    result["instance"] = runtime
    if not effective:
        return stop("sshd 有效配置未采集，无法核对认证组合与签名策略")

    methods_value = first_value(effective, "authenticationmethods")
    log_level = (first_value(effective, "loglevel") or "").upper()
    partial_visible = log_level in ("VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3")
    partials = [item for item in scoped if item["state"] == "Partial" and item["monitor"] == monitor
                and item["time"] <= final["time"]]
    attempts = partials + [final]
    observed = [item["method"] for item in attempts]
    foreign = sorted({item["method"] for item in attempts if item["method"] != "publickey"})
    if foreign:
        # 密码或键盘交互登录的会话不能证明公钥路径可用。
        result.update(status=C_FAIL, detail="本次会话使用了非公钥认证因素：" + "、".join(foreign))
        return result
    if methods_value in (None, "any"):
        combinations = [[final["method"]]]
    else:
        alternatives = [item.split(",") for item in methods_value.split()]
        matching = [item for item in alternatives if item == observed]
        if len(matching) != 1:
            hint = ("当前日志级别已足够；核对 journal 是否留存每个已完成因素的 Partial 记录，再用新连接复验"
                    if partial_visible else
                    "单条 Accepted 记录不能证明多因素组合；把 LogLevel 临时调到 VERBOSE 后重新建立连接并核对 Partial 记录")
            result["hints"].append(hint)
            return stop("无法证明完整的认证组合：AuthenticationMethods=%s，日志可见因素=%s"
                        % (methods_value, ",".join(observed)))
        combinations = matching
    if len(attempts) > 1:
        identities = [parse_auth_detail(item["detail"]) for item in attempts]
        known = [info["fingerprint"] for info in identities if info]
        if len(known) != len(set(known)):
            # sshd 拒绝在同一会话里重复使用同一把密钥，这样的记录不能证明多因素。
            return stop("多因素记录重复出现同一把密钥，无法证明使用了不同的密钥")
    result["combinations"] = combinations

    earliest_time = min(item["time"] for item in attempts)
    non_drift = instance_non_drift(system, runtime, journal, extra.get("config_files"), earliest_time, boot_id)
    result["non_drift"] = non_drift
    policy = pubkey_policy(effective, extra.get("version"))
    ca_policy_tokens = algorithm_tokens(first_value(effective, "casignaturealgorithms"))
    hash_name = (first_value(effective, "fingerprinthash") or "sha256").lower()
    entries = (extra.get("account") or {}).get("keys", {}).get("entries", [])
    factors, problems, unknowns = [], [], []
    for attempt in attempts:
        if attempt["method"] != "publickey":
            problems.append("认证组合含 %s 因素" % attempt["method"])
            continue
        factor = {"method": "publickey", "type": None, "fingerprint": None, "cert": False, "grade": None,
                  "signature": None, "rsa_sha2": None}
        factors.append(factor)
        info = parse_auth_detail(attempt["detail"])
        if info is None:
            unknowns.append("日志只有泛化的 publickey 记录，无法确认本次使用的密钥")
            continue
        factor.update(type=info["type"], fingerprint=info["fingerprint"], cert=info["cert"])
        if hash_name not in ("sha256", "md5"):
            unknowns.append("日志指纹算法 %s 无法可靠对照" % hash_name)
            continue
        field = "fingerprint" if hash_name == "sha256" else "fingerprint_md5"
        issuer = None
        if info["cert"]:
            issuer = next((entry for entry in entries if entry["role"] == "ca"
                           and entry[field] == info["ca_fingerprint"]), None)
            if issuer is None:
                unknowns.append("证书签发者不在已核验的受信 CA 中")
                continue
            factor["ca_type"] = issuer["type"]
            if issuer["status"] == "rejected":
                problems.append("证书签发者当前不可用：" + "; ".join(issuer["reasons"]))
            elif issuer["status"] == "unknown":
                unknowns.append("证书签发者的可用状态未知")
            elif issuer["status"] == "pending":
                unknowns.append("证书签发者的来源或限制条件未核实")
            elif issuer["grade"] == KEY_CRITICAL:
                problems.append("证书由弱 CA 签发（%s %d 位）" % (issuer["type"], issuer["bits"]))
            elif issuer["grade"] == KEY_UNKNOWN:
                unknowns.append("证书签发者密钥等级未知")
            elif issuer["grade"] == KEY_LEGACY:
                factor["grade"] = KEY_LEGACY
            else:
                factor["grade"] = KEY_STRONG
            # 证书自身编码不在静态来源里，底层 RSA 位数只能由认证当时的 RequiredRSASize 下界推断。
            family = {"RSA": "ssh-rsa", "RSA-CERT": "ssh-rsa", "DSA": "ssh-dss", "DSA-CERT": "ssh-dss"}.get(info["type"])
            if family == "ssh-dss":
                problems.append("本次登录使用了 DSA 证书")
            proofs = []
            if family == "ssh-rsa":
                floor = policy.get("rsa_floor") if non_drift else None
                if floor is None or floor < RSA_LEGACY_FLOOR:
                    factor["grade"] = KEY_UNKNOWN
                    unknowns.append("RSA 用户证书的底层位数只有不足 2048 位的下界或运行态证据，不能证明强度")
                elif floor < RSA_STRONG_FLOOR:
                    factor["grade"] = KEY_LEGACY
                elif factor["grade"] != KEY_LEGACY:
                    factor["grade"] = KEY_STRONG
                signature = logged_signature(records, attempt, info["fingerprint"], info["ca_fingerprint"])
                if signature:
                    factor.update(signature=signature)
                    result["signature"] = signature
                    proofs.append(signature not in ("ssh-rsa", SHA1_RSA_CERT))
                else:
                    usable = signature_policy(policy.get("algorithms"), "ssh-rsa", True)
                    proven = bool(non_drift and usable and usable["strong"] == "yes"
                                  and usable["weak"] == "no" and not usable["unknown"])
                    proofs.append(True if proven else None)
                    if not proven:
                        unknowns.append("RSA 用户证书缺少本次认证的 RSA-SHA2 用户签名证据")
            if issuer["type"] == "ssh-rsa":
                ca_signature = signature_policy(ca_policy_tokens, issuer["type"])
                ca_proven = bool(non_drift and ca_signature and ca_signature["weak"] == "no"
                                 and ca_signature["strong"] == "yes" and not ca_signature["unknown"])
                proofs.append(True if ca_proven else None)
                if not ca_proven:
                    unknowns.append("无法确认证书的 CA 签名为 RSA-SHA2")
            if proofs:
                factor["rsa_sha2"] = (False if False in proofs else True if all(proofs) else None)
            continue
        entry = next((entry for entry in entries if entry["role"] == "user" and entry[field] == info["fingerprint"]
                      and entry["status"] != "rejected"), None)
        if entry is None:
            unknowns.append("本次登录使用的密钥不在当前可用的认证来源中")
            continue
        factor["grade"] = entry["grade"]
        if entry["grade"] == KEY_CRITICAL:
            problems.append("本次登录使用了弱密钥（%s %d 位）" % (entry["type"], entry["bits"]))
        if entry["type"] == "ssh-rsa":
            signature = logged_signature(records, attempt, info["fingerprint"])
            if signature:
                factor.update(signature=signature, rsa_sha2=signature != "ssh-rsa")
                result["signature"] = signature
            else:
                usable = signature_policy(policy.get("algorithms"), "ssh-rsa")
                proven = bool(non_drift and usable and usable["strong"] == "yes" and usable["weak"] == "no"
                              and not usable["unknown"])
                factor["rsa_sha2"] = True if proven else None
                if not proven:
                    unknowns.append("RSA 身份缺少本次认证的 RSA-SHA2 签名证据")
                    result["hints"].append(
                        "优先改用 Ed25519 密钥从目标端口重新登录后复验；确需以 RSA 过渡时，先在保留救援通道与旧会话的前提下"
                        "从 sshd 配置的 PubkeyAcceptedAlgorithms 中剔除 ssh-rsa 与 ssh-rsa-cert-v01@openssh.com，"
                        "经 sshd -t 通过后 reload（或临时开启 LogLevel DEBUG3 产出签名日志），再新建连接复验")
        elif entry["type"] == "ssh-dss":
            problems.append("本次登录使用了 DSA 密钥")
    result["factors"] = factors
    rsa_factors = [factor for factor in factors if factor["type"] in ("RSA", "RSA-CERT") or factor.get("ca_type") == "ssh-rsa"]
    if any(factor["rsa_sha2"] is False for factor in rsa_factors):
        problems.append("RSA 身份本次使用了 SHA-1 签名")
    result["rsa_sha2"] = (False if any(factor["rsa_sha2"] is False for factor in rsa_factors)
                          else None if any(factor["rsa_sha2"] is None for factor in rsa_factors)
                          else True if rsa_factors else None)
    if problems:
        result.update(status=C_FAIL, detail="；".join(problems))
        return result
    if unknowns:
        return stop("；".join(dict.fromkeys(unknowns)))
    legacy = any(factor["grade"] == KEY_LEGACY for factor in factors)
    notes = [note for note in ("RSA 2048–3071 位过渡密钥已确认 RSA-SHA2，建议迁移 Ed25519" if legacy else None,
                               "认证组合与密钥身份已绑定本次会话") if note]
    result.update(status=C_WARN if legacy else C_PASS, complete=True, detail="；".join(notes))
    return result


def session_auth(system, connection, user, effective=None):
    """当前连接在 journal 中绑定到会话进程链的认证方式；证据不足返回 None。"""
    return session_evidence(system, connection, user, effective)["method"]


def host_key_facts(system, effective, version=None, runtime=None):
    """采集 HostKey/HostCertificate/HostKeyAgent；实际加载与 agent 可用性不作乐观推断。"""
    facts = {"explicit": bool(effective and effective.get("hostkey")), "keys": [], "agent": False,
             "override": bool((runtime or {}).get("host_key_override")), "notes": [],
             "coverage_complete": True, "certificate_paths": [], "certificates": []}
    if effective is None:
        facts["notes"].append("sshd 有效配置未采集，主机密钥候选未知")
        facts["coverage_complete"] = False
        return facts
    configured = list(effective.get("hostkey") or [])
    paths = configured if configured else list(DEFAULT_HOST_KEY_FILES)
    if not configured and version and version >= (10, 4):
        paths.append("/etc/ssh/ssh_host_mldsa44_ed25519_key")
    certificates = list(effective.get("hostcertificate") or [])
    facts["certificate_paths"] = list(certificates)
    size = first_value(effective, "requiredrsasize")
    floor = int(size) if size is not None and size.isdigit() else RSA_MINIMUM_BITS
    facts["agent"] = first_value(effective, "hostkeyagent") not in (None, "none")
    budget = ReadBudget(paths=64)
    parsed_certs = []
    for certificate_path in certificates:
        record = {"path": certificate_path, "exists": False, "parsed": None, "matched": False, "note": None}
        parsed_certs.append(record)
        try:
            if not system.exists(certificate_path):
                record["note"] = "HostCertificate 不存在或不可读：" + certificate_path
                facts["notes"].append(record["note"])
                facts["coverage_complete"] = False
                continue
            record["exists"] = True
            parsed = parse_openssh_pubkey(budget.read(system, certificate_path)[0].strip())
            record["parsed"] = parsed
            if not parsed["cert"] or parsed["cert"]["kind"] != CERT_HOST:
                record["note"] = "HostCertificate 格式无效或非主机证书：" + certificate_path
                facts["notes"].append(record["note"])
                facts["coverage_complete"] = False
        except EvidenceError as exc:
            record["note"] = "HostCertificate 不可读：" + certificate_path + "（" + str(exc) + "）"
            facts["notes"].append(record["note"])
            facts["coverage_complete"] = False
    for path in paths:
        public_path = path if path.endswith(".pub") else path + ".pub"
        item = {"path": path, "public_path": public_path, "public": False, "private": False,
                "private_attrs_ok": None, "type": None, "bits": None, "grade": None, "fingerprint": None,
                "certificate": None, "cert_matches": None, "excluded_by_rsa_size": False,
                "evidence_unknown": False, "note": None}
        facts["keys"].append(item)
        try:
            if not path.endswith(".pub"):
                item["private"] = system.exists(path)
                if item["private"]:
                    attrs = system.stat(path)
                    parent = system.stat(path.rsplit("/", 1)[0])
                    item["private_attrs_ok"] = (attrs.st_uid == 0 and not attrs.st_mode & 0o077
                                                and parent.st_uid == 0 and not parent.st_mode & 0o022)
            if system.exists(public_path):
                parsed = parse_openssh_pubkey(budget.read(system, public_path)[0].strip())
                for name in ("type", "bits", "grade", "fingerprint"):
                    item[name] = parsed[name]
                item["public"] = True
                if parsed["grade"] == KEY_UNKNOWN:
                    item["evidence_unknown"] = True
            if (configured or item["private"] or item["public"]) and not item["public"]:
                item["evidence_unknown"] = True
                item["note"] = "缺少可解析的 .pub，公钥类型和位数未知"
            if item["public"] and not item["private"] and not path.endswith(".pub"):
                item["evidence_unknown"] = True
                item["note"] = "只有公钥候选，私钥或 agent 实际可用性未知"
            if path.endswith(".pub") and not facts["agent"]:
                # HostKey 指向公钥文件而没有 HostKeyAgent：sshd 没有私钥，不能用它签名。
                item["evidence_unknown"] = True
                item["note"] = "HostKey 指向公钥文件 %s 且没有可用的 HostKeyAgent；OpenSSH 需要对应私钥或代理才能签名" % path
                facts["notes"].append(item["note"])
            if item["private_attrs_ok"] is not True and item["private"]:
                item["evidence_unknown"] = True
            matches = [cert for cert in parsed_certs
                       if cert["parsed"] and cert["parsed"]["cert"]
                       and item["fingerprint"] and cert["parsed"]["fingerprint"] == item["fingerprint"]]
            if len(matches) == 1:
                matches[0]["matched"] = True
                parsed = matches[0]["parsed"]
                item["certificate"] = {
                    "path": matches[0]["path"], "type": parsed["type"], "fingerprint": parsed["fingerprint"],
                    "serial": parsed["cert"]["serial"], "principals": parsed["cert"]["principals"],
                    "valid_after": parsed["cert"]["valid_after"], "valid_before": parsed["cert"]["valid_before"],
                    "signature_type": parsed["cert"]["signature_type"], "sha1_signature": parsed["cert"]["sha1_signature"],
                    "ca_type": parsed["cert"]["ca"]["type"], "ca_grade": parsed["cert"]["ca"]["grade"],
                    "ca_fingerprint": parsed["cert"]["ca"]["fingerprint"]}
                item["cert_matches"] = parsed["cert"]["kind"] == CERT_HOST
                if not item["cert_matches"] or parsed["cert"]["ca"]["grade"] in (KEY_CRITICAL, KEY_UNKNOWN) or parsed["cert"]["sha1_signature"]:
                    item["evidence_unknown"] = True
            elif len(matches) > 1:
                for cert in matches:
                    cert["matched"] = True
                item["cert_matches"] = None
                item["evidence_unknown"] = True
                item["note"] = "多张 HostCertificate 对应同一底层公钥，具体证书无法区分"
            if item["type"] == "ssh-rsa" and item["bits"] is not None and item["bits"] < floor:
                item["excluded_by_rsa_size"] = True
        except EvidenceError as exc:
            item["note"] = str(exc)
            item["evidence_unknown"] = True
        facts["coverage_complete"] &= not item["evidence_unknown"]
    for cert in parsed_certs:
        summary_cert = {"path": cert["path"], "exists": cert["exists"], "matched": cert["matched"], "note": cert["note"]}
        if cert["parsed"] and cert["parsed"]["cert"]:
            summary_cert.update(fingerprint=cert["parsed"]["fingerprint"],
                                sha1_signature=cert["parsed"]["cert"]["sha1_signature"],
                                ca_grade=cert["parsed"]["cert"]["ca"]["grade"])
        facts["certificates"].append(summary_cert)
        if cert["exists"] and not cert["matched"]:
            facts["coverage_complete"] = False
            facts["notes"].append("HostCertificate 未匹配到对应公钥指纹的 HostKey：" + cert["path"])
            stem = cert["path"][:-9] if cert["path"].endswith("-cert.pub") else None
            if stem:
                for item in facts["keys"]:
                    if item["certificate"] is None and item["path"] == stem:
                        item["cert_matches"] = False
                        item["evidence_unknown"] = True
    if not any(item["public"] and item["grade"] not in (None, KEY_UNKNOWN) for item in facts["keys"]):
        facts["coverage_complete"] = False
        facts["notes"].append("未核验到任何有效主机公钥文件，主机密钥覆盖不足")
        for item in facts["keys"]:
            item["evidence_unknown"] = True
    if facts["agent"]:
        facts["coverage_complete"] = False
        facts["notes"].append("配置了 HostKeyAgent，代理内主机密钥的算法与位数无法静态核对")
        for item in facts["keys"]:
            item["evidence_unknown"] = True
    if facts["override"]:
        facts["coverage_complete"] = False
        facts["notes"].append("运行中 sshd 命令行覆盖了主机密钥或证书参数，磁盘候选覆盖不完整")
        for item in facts["keys"]:
            item["evidence_unknown"] = True
    return facts


def assess_crypto_policy(effective, summary=None, host_keys=None, version=None, hostbased=False):
    """按第 4.3 节给密钥与算法策略分级；明确不适用的检查记 na，供调用方跳过。"""
    checks = []

    def check(item, status, detail):
        checks.append({"item": item, "status": status, "detail": detail})

    names = ("弱密钥", "RequiredRSASize", "签名算法", "KEX", "Ciphers", "MACs")
    if effective is None:
        for item in names:
            check(item, C_UNKNOWN, "sshd 有效配置未采集")
        return checks
    summary = summary or {}
    if isinstance(host_keys, dict):
        host_list = host_keys.get("keys") or []
        host_incomplete = not host_keys.get("coverage_complete", True)
        host_notes = list(host_keys.get("notes") or [])
        host_certs = list(host_keys.get("certificates") or [])
    else:
        host_list = host_keys or []
        host_incomplete = False
        host_notes = []
        host_certs = []
    entries = summary.get("entries", [])
    live = [entry for entry in entries if entry["status"] in ("accepted", "pending")]
    weak_live = [entry for entry in live if entry["grade"] == KEY_CRITICAL]
    weak_rejected = [entry for entry in entries if entry["status"] == "rejected" and entry["grade"] == KEY_CRITICAL]
    weak_unknown = [entry for entry in entries if entry["status"] == "unknown" and entry["grade"] != KEY_STRONG]
    legacy_live = [entry for entry in live if entry["grade"] == KEY_LEGACY]
    weak_hosts = [key for key in host_list if key["grade"] == KEY_CRITICAL]
    legacy_hosts = [key for key in host_list if key["grade"] == KEY_LEGACY and not key.get("excluded_by_rsa_size")]
    host_unknown = [key for key in host_list if key.get("evidence_unknown")] or host_incomplete

    def describe(items, limit=3):
        return "；".join("%s %s位 %s" % (item["type"], item["bits"], item["fingerprint"]) for item in items[:limit])

    if weak_live:
        check("弱密钥", C_FAIL, "存在当前可接受或待确认的弱密钥（DSA 或 RSA<2048）：%s" % describe(weak_live))
    elif not summary.get("coverage_complete", True) or weak_unknown or host_unknown or weak_hosts:
        check("弱密钥", C_UNKNOWN, "；".join(filter(None, [
            "认证来源覆盖不完整，弱密钥状态无法确认" if not summary.get("coverage_complete", True) else None,
            "存在状态未知的非强密钥条目" if weak_unknown else None,
            "存在弱主机密钥候选，实际加载状态未知：%s" % describe(weak_hosts) if weak_hosts else None,
            ("主机密钥、证书或 agent 覆盖存在缺口：" + "；".join(dict.fromkeys(host_notes)) if host_notes
             else "主机密钥、证书或 agent 覆盖存在缺口") if host_unknown else None])))
    elif weak_rejected or legacy_live or legacy_hosts:
        check("弱密钥", C_WARN, "；".join(filter(None, [
            "已证实被撤销或被策略拒绝的残留弱条目，建议清理：%s" % describe(weak_rejected) if weak_rejected else None,
            "RSA 2048–3071 位过渡密钥 %d 条，建议迁移到 Ed25519 或 RSA≥3072" % len(legacy_live) if legacy_live else None,
            "RSA 2048–3071 位过渡主机密钥：%s，实际协商仍须新连接验证" % describe(legacy_hosts) if legacy_hosts else None])))
    else:
        check("弱密钥", C_PASS, "已覆盖的认证来源中未发现弱密钥")

    size = first_value(effective, "requiredrsasize")
    floor = int(size) if size is not None and size.isdigit() else None
    # sshd 加载主机密钥时静默跳过低于阈值的 RSA 密钥。
    excluded_hosts = [key for key in host_list if key.get("excluded_by_rsa_size") or (
        key.get("type") == "ssh-rsa" and key.get("bits") and floor is not None and key["bits"] < floor)]
    threshold_blocked = [entry for entry in entries if any("RequiredRSASize" in reason for reason in entry["reasons"])]
    candidates = [entry for entry in entries if entry["role"] == "user" and entry["status"] == "accepted"
                  and not entry.get("sha1_only") and not entry.get("oversize")
                  and entry["grade"] in (KEY_STRONG, KEY_LEGACY)
                  and not (entry.get("options") or {}).get("restricted")]
    has_rsa = (any(entry["type"] == "ssh-rsa" for entry in live)
               or any(key["type"] == "ssh-rsa" and not key["excluded_by_rsa_size"] for key in host_list))
    if floor is None:
        check("RequiredRSASize", C_NA if size is None else C_UNKNOWN,
              "目标构建没有 RequiredRSASize 指令，仅受 OpenSSH 的 1024 位硬下限约束" if size is None else "RequiredRSASize 取值无法解析")
    elif excluded_hosts:
        check("RequiredRSASize", C_FAIL, "阈值 %d 会筛除 RSA-%d 主机密钥 %s：sshd 加载时静默丢弃，依赖该主机密钥的客户端将无法连接"
              % (floor, excluded_hosts[0]["bits"], excluded_hosts[0]["path"]))
    elif host_unknown:
        check("RequiredRSASize", C_UNKNOWN, "主机密钥实际加载、证书或 agent 覆盖不足，无法判断阈值影响")
    elif threshold_blocked and not candidates:
        check("RequiredRSASize", C_FAIL, "阈值 %d 使全部 RSA 管理候选不可用且没有其它管理候选" % floor)
    elif not has_rsa and summary.get("coverage_complete", True):
        check("RequiredRSASize", C_NA, "全部相关来源已覆盖且没有 RSA，RequiredRSASize 不适用")
    elif floor < RSA_LEGACY_FLOOR and has_rsa:
        check("RequiredRSASize", C_WARN, "RequiredRSASize=%d 低于项目基线 2048：先核对要保留的用户认证与主机密钥，再按目标实例评估设为 2048" % floor)
    else:
        check("RequiredRSASize", C_PASS, "RequiredRSASize=%d，未筛除拟保留的主机密钥或必需的认证路径" % floor)

    problems, unclear, notes = [], [], []
    if version and version < (8, 8):
        notes.append("上游 8.8 起默认禁用 ssh-rsa 签名；当前版本更旧，默认列表仍含该名称，需显式收紧并保留 rsa-sha2-*")
    def signature_outlook(tokens):
        """签名列表对 RSA 身份的适用性；证书形式同样适用于 RSA 身份，两种形式合并判断。"""
        if tokens is None or unevaluated_tokens(tokens):
            return None
        plain, cert = signature_policy(tokens, "ssh-rsa"), signature_policy(tokens, "ssh-rsa", True)
        return {"weak": "weak" if "weak" in (plain["weak"], cert["weak"]) else "no",
                "strong": "yes" if "yes" in (plain["strong"], cert["strong"]) else "no",
                "unknown": plain["unknown"] and cert["unknown"]}

    pubkey_tokens = pubkey_policy(effective).get("algorithms")
    user_policy = signature_outlook(pubkey_tokens)
    rsa_users = [entry for entry in live if entry["role"] == "user" and entry["type"] == "ssh-rsa"]
    dsa_users = [entry for entry in live if entry["role"] == "user" and entry["type"] == "ssh-dss"]
    if user_policy is None:
        unclear.append("PubkeyAcceptedAlgorithms 未采集或含无法解释的名称")
    else:
        if user_policy["weak"] == "weak":
            (problems if rsa_users else notes).append(
                "PubkeyAcceptedAlgorithms 仍允许 SHA-1 的 ssh-rsa 签名" + ("，适用于现有 RSA 用户密钥" if rsa_users else "，但当前没有适用的 RSA 密钥"))
        if user_policy["unknown"]:
            unclear.append("PubkeyAcceptedAlgorithms 含无法解释的名称")
        if algorithm_acceptance(pubkey_tokens, "ssh-dss") in ("yes", "weak"):
            (problems if dsa_users else notes).append("PubkeyAcceptedAlgorithms 仍列出 ssh-dss" + ("，适用于现有 DSA 密钥" if dsa_users else "，目标构建通常已不采用"))
    ca_policy = signature_outlook(algorithm_tokens(first_value(effective, "casignaturealgorithms")))
    rsa_cas = [entry for entry in live if entry["role"] == "ca" and entry["type"] == "ssh-rsa"]
    if ca_policy is None and rsa_cas:
        unclear.append("存在 RSA CA，但 CASignatureAlgorithms 未采集或含无法解释的名称")
    elif ca_policy is not None and ca_policy["weak"] == "weak":
        (problems if rsa_cas else notes).append("CASignatureAlgorithms 仍允许 SHA-1 的 ssh-rsa 签名" + ("，适用于现有 RSA CA" if rsa_cas else "，但当前没有 RSA CA"))
    host_policy = signature_outlook(algorithm_tokens(first_value(effective, "hostkeyalgorithms")))
    rsa_hosts = [key for key in host_list if key["type"] == "ssh-rsa" and not key["excluded_by_rsa_size"]]
    if host_policy is None and rsa_hosts:
        unclear.append("存在 RSA 主机密钥候选，但 HostKeyAlgorithms 未采集或含无法解释的名称")
    elif host_policy is not None and host_policy["weak"] == "weak":
        (problems if rsa_hosts else notes).append("HostKeyAlgorithms 仍允许 SHA-1 的 ssh-rsa 签名" + ("，适用于现有 RSA 主机密钥" if rsa_hosts else "，但当前没有 RSA 主机密钥候选"))
    if any(cert.get("sha1_signature") for cert in host_certs) or any(
            (key.get("certificate") or {}).get("sha1_signature") for key in host_list):
        problems.append("HostCertificate 使用了 SHA-1 签名")
    if hostbased:
        hostbased_tokens = algorithm_tokens(first_value(effective, "hostbasedacceptedalgorithms")) or []
        if any(token in WEAK_SIGNATURES for token in hostbased_tokens):
            problems.append("HostbasedAcceptedAlgorithms 含 SHA-1 或 DSA 名称")
        unclear.append("已启用 host-based 认证，其信任来源未评估")
    if problems:
        check("签名算法", C_FAIL, "；".join(problems + notes))
    elif unclear:
        check("签名算法", C_UNKNOWN, "；".join(unclear + notes))
    else:
        check("签名算法", C_WARN if notes else C_PASS, "；".join(notes) or "签名策略已排除 SHA-1 RSA 与 DSA")

    kex = algorithm_tokens(first_value(effective, "kexalgorithms"))
    if kex is None or unevaluated_tokens(kex):
        check("KEX", C_UNKNOWN, "KexAlgorithms 未采集或含未经求值的名称")
    elif any(token in STRICT_KEX_SHA1 for token in kex):
        check("KEX", C_FAIL, "KexAlgorithms 仍允许 %s" % ", ".join(token for token in kex if token in STRICT_KEX_SHA1))
    else:
        mixed = [token for token in kex if token in PQ_KEX]
        group14 = "diffie-hellman-group14-sha1" in kex
        if mixed:
            detail = "已启用混合 PQ KEX：" + ", ".join(mixed)
        elif version and version < (8, 5):
            detail = "目标版本不支持混合 PQ KEX（迁移信息），未启用 SHA-1 KEX"
        else:
            detail = None
        if detail is None:
            check("KEX", C_WARN, "未启用混合 PQ KEX；目标支持时建议优先 mlkem768x25519-sha256 或 sntrup761x25519-sha512"
                  + ("，并移除 diffie-hellman-group14-sha1" if group14 else ""))
        else:
            check("KEX", C_WARN if group14 else C_PASS,
                  detail + ("；diffie-hellman-group14-sha1 仍允许，建议迁移" if group14 else ""))

    ciphers = algorithm_tokens(first_value(effective, "ciphers"))
    if ciphers is None or unevaluated_tokens(ciphers):
        check("Ciphers", C_UNKNOWN, "Ciphers 未采集或含未经求值的名称")
    else:
        retired = [token for token in ciphers if token in RETIRED_CIPHERS]
        if retired:
            check("Ciphers", C_FAIL, "Ciphers 仍允许已淘汰套件：%s" % ", ".join(retired))
        else:
            check("Ciphers", C_WARN if any(token in CBC_CIPHERS for token in ciphers) else C_PASS,
                  "AES-CBC 仍允许，建议迁移到 AEAD" if any(token in CBC_CIPHERS for token in ciphers) else "未允许已淘汰套件")

    macs = algorithm_tokens(first_value(effective, "macs"))
    if macs is None or unevaluated_tokens(macs) or ciphers is None:
        check("MACs", C_UNKNOWN, "MACs 或 Ciphers 未采集，无法判断是否允许非 AEAD 回退")
    else:
        aead_only = all(token in AEAD_CIPHERS for token in ciphers)
        weak = [token for token in macs if token.startswith(WEAK_MACS_PREFIX)]
        if weak and not aead_only:
            check("MACs", C_FAIL, "允许非 AEAD 回退且 MACs 含 %s；本项目严格基线对 HMAC-SHA1/MD5 判失败，实际使用的算法只有新连接证据能说明"
                  % ", ".join(weak))
        elif weak:
            check("MACs", C_WARN, "已仅允许 AEAD，MACs 中的 %s 只作为配置告警" % ", ".join(weak))
        elif not aead_only and any(token.startswith(UMAC64_PREFIX) for token in macs):
            check("MACs", C_WARN, "允许非 AEAD 回退且 MACs 含 umac-64*，作为迁移提示")
        else:
            check("MACs", C_PASS, "已仅允许 AEAD，MACs 不参与协商" if aead_only else "非 AEAD 回退的 MAC 列表未含 hmac-md5*/hmac-sha1*")
    return checks


def aggregate_status(checks):
    """汇总顺序：FAIL → 必需证据 UNKNOWN → WARN → PASS；明确不适用的检查跳过。"""
    statuses = [item["status"] for item in checks if item["status"] != C_NA]
    for status in (C_FAIL, C_UNKNOWN, C_WARN):
        if status in statuses:
            return status
    return C_PASS if C_PASS in statuses else C_NA


def account_ready(account):
    """账户静态就绪：至少一条路径访问已确认的无限制管理候选公钥，或一条可用的受信 CA 路径。"""
    keys = account.get("keys") or {}
    return bool(account.get("exists") and account.get("sudo")
                and (keys.get("candidates_verified") or keys.get("ca_paths")))


def passwordless_methods(value):
    """仅接受显式、全公钥的认证链；每个逗号段都是必须完成的因素，空格分隔备选链。"""
    alternatives = (value or "").split()
    return bool(alternatives and value != "any" and all(
        alternative and all(factor == "publickey" for factor in alternative.split(","))
        for alternative in alternatives))


def scalar_effective(effective):
    """给旧调用方保留单值视图；完整多行值仍由 effective 保留。"""
    return {key: values[0] if values else None for key, values in (effective or {}).items()}
# ---------------------------------------------------------------- 共享取证实现结束


def entry_dir():
    return str(Path(os.environ.get("REINFORCE_SELF", SCRIPT)).resolve().parent)


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


# ---------------------------------------------------------------- 会话事实

def find_connection(system):
    """当前 SSH 连接四元组；sudo 会清掉环境，从祖先进程 environ 恢复。"""
    value = os.environ.get("SSH_CONNECTION")
    pid, seen = os.getpid(), set()
    while not value and pid > 1 and pid not in seen:
        seen.add(pid)
        try:
            for item in system.read("/proc/%d/environ" % pid).split("\0"):
                if item.startswith("SSH_CONNECTION="):
                    value = item.split("=", 1)[1]
                    break
            pid = int(re.search(r"^PPid:\s+(\d+)", system.read("/proc/%d/status" % pid), re.M)[1])
        except (EvidenceError, TypeError):
            break
    if not value:
        return None
    parts = value.split()
    if len(parts) != 4:
        raise EvidenceError("SSH_CONNECTION 格式异常：" + value)
    client, client_port, local, local_port = parts
    try:
        ipaddress.ip_address(client)
        ipaddress.ip_address(local)
        if not (1 <= int(client_port) <= 65535 and 1 <= int(local_port) <= 65535):
            raise ValueError("端口越界")
    except ValueError as exc:
        raise EvidenceError("SSH_CONNECTION 含非法地址或端口：" + value + "（" + str(exc) + "）")
    return {"source": client, "source_port": int(client_port), "local": local, "port": int(local_port)}


# ---------------------------------------------------------------- 监听与服务

def endpoint_port(text):
    value = text.rsplit(":", 1)[-1]
    if not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise ValueError("不是有效 TCP 端口：" + text)
    return int(value)


def sshd_listeners(system):
    """ss 中带 sshd 归属的 TCP 监听端口集合（(Stream)/进程列解析按 BUG-001 教训处理）。"""
    ports = set()
    for line in system.run("ss", "-tlnpH").splitlines():
        words = line.split()
        if len(words) >= 5 and re.search(r'"sshd(?:-session)?"', line):
            try:
                port = endpoint_port(words[3])
            except (ValueError, IndexError):
                continue
            if 1 <= port <= 65535:
                ports.add(port)
    return sorted(ports)


def socket_listen_ports(system):
    props = system.run("systemctl", "show", "ssh.socket", "-p", "Listen", "-p", "ActiveState", "-p", "LoadState")
    data = {}
    for line in props.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            data[key] = (data.get(key, "") + "\n" + value).strip() if key == "Listen" else value
    ports = set()
    for line in data.get("Listen", "").splitlines():
        if line.endswith(" (Stream)"):
            try:
                ports.add(endpoint_port(line.rsplit(" (Stream)", 1)[0]))
            except ValueError:
                continue
    return data.get("LoadState", "unknown"), data.get("ActiveState", "unknown"), sorted(ports)


def unit_state(system, unit):
    """is-active/is-enabled 对 inactive/disabled 返回非零退出但标准输出仍是有效答案。"""
    def probe(sub):
        try:
            result = system.run_allow_fail("systemctl", sub, unit)
        except EvidenceError:
            return "unknown"
        value = (result.stdout or "").strip().splitlines()
        return value[0] if value else "unknown"
    return probe("is-active"), probe("is-enabled")


# ---------------------------------------------------------------- sshd 配置

def openssh_include_patterns(raw):
    """按 OpenSSH argv_split 语义切分 Include：仅双引号特殊，单引号是合法文件名字符。"""
    text = raw.split("#", 1)[0].strip()
    patterns, current, in_quote = [], [], False
    for ch in text:
        if in_quote:
            if ch == '"':
                in_quote = False
            else:
                current.append(ch)
        elif ch == '"':
            in_quote = True
        elif ch.isspace():
            if current:
                patterns.append("".join(current))
                current = []
        else:
            current.append(ch)
    if current:
        patterns.append("".join(current))
    return patterns


def sshd_include_paths(system, pattern):
    if not pattern.startswith("/"):
        pattern = "/etc/ssh/" + pattern
    if not any(ch in pattern for ch in "*?["):
        try:
            return [pattern] if system.exists(pattern) else []
        except EvidenceError:
            return []
    segments = [part for part in pattern.split("/") if part != ""]
    currents = ["/"]
    for index, segment in enumerate(segments):
        nxt, last = [], index == len(segments) - 1
        wild = any(ch in segment for ch in "*?[")
        for cur in currents:
            parent = cur if cur != "/" else "/"
            if wild:
                try:
                    names = system.list_dir(parent)
                except EvidenceError:
                    continue
                for name in names:
                    if not fnmatch.fnmatch(name, segment):
                        continue
                    child = parent.rstrip("/") + "/" + name
                    if last:
                        nxt.append(child)
                    else:
                        try:
                            if system.is_dir(child):
                                nxt.append(child)
                        except EvidenceError:
                            continue
            else:
                child = parent.rstrip("/") + "/" + segment
                nxt.append(child)
        currents = nxt
        if not currents:
            return []
    found = []
    for path in currents:
        try:
            if system.exists(path):
                found.append(path)
        except EvidenceError:
            continue
    return found

def sshd_config_files(system, root_config=SSHD_CONFIG):
    files = [root_config]
    seen = {root_config}
    if root_config == SSHD_CONFIG:
        try:
            for name in system.list_dir(SSHD_CONFIG_D):
                if name.endswith(".conf"):
                    path = SSHD_CONFIG_D + "/" + name
                    if path not in seen:
                        files.append(path)
                        seen.add(path)
        except EvidenceError:
            pass
    queue = list(files)
    depth = {path: 0 for path in files}
    while queue:
        current = queue.pop(0)
        if depth[current] >= 16:
            continue
        try:
            text = system.read(current)
        except EvidenceError:
            continue
        for line in text.splitlines():
            match = re.match(r"\s*Include(?:\s+|\s*=\s*)(.+)$", line, re.I)
            if not match:
                continue
            for pattern in openssh_include_patterns(match.group(1)):
                for path in sshd_include_paths(system, pattern):
                    if path not in seen:
                        seen.add(path)
                        files.append(path)
                        depth[path] = depth[current] + 1
                        queue.append(path)
    return files


def match_blocks(system):
    found = []
    for path in sshd_config_files(system):
        try:
            for number, line in enumerate(system.read(path).splitlines(), 1):
                if re.match(r"\s*Match(?:\s+|\s*=\s*)", line, re.I):
                    found.append("%s:%d %s" % (path, number, line.strip()))
        except EvidenceError:
            found.append(path + "（无法读取）")
    return found


def disk_port_directives(system, source="all"):
    """source: all|sshd|socket。socket 激活时只认 ListenStream；传统模式只认 sshd Port。"""
    ports = {}
    if source in ("all", "sshd"):
        for path in sshd_config_files(system):
            try:
                for number, line in enumerate(system.read(path).splitlines(), 1):
                    m = re.match(r"\s*Port(?:\s+|\s*=\s*)(\d+)\s*(?:#.*)?$", line, re.I)
                    if m:
                        value = int(m.group(1))
                        if 1 <= value <= 65535:
                            ports.setdefault(value, []).append("%s:%d" % (path, number))
            except EvidenceError:
                continue
    if source in ("all", "socket"):
        active = {}
        try:
            for name in sorted(system.list_dir(SOCKET_DROPIN_DIR)):
                if not name.endswith(".conf"):
                    continue
                path = SOCKET_DROPIN_DIR + "/" + name
                try:
                    lines = system.read(path).splitlines()
                except EvidenceError:
                    continue
                for number, line in enumerate(lines, 1):
                    m = re.match(r"\s*ListenStream\s*=\s*(.*)$", line)
                    if not m:
                        continue
                    raw = m.group(1).split("#", 1)[0].strip()
                    if raw == "":
                        active.clear()
                        continue
                    try:
                        value = int(raw) if raw.isdigit() else endpoint_port(raw)
                    except ValueError:
                        continue
                    if not 1 <= value <= 65535:
                        continue
                    active.setdefault(value, []).append("%s:%d" % (path, number))
        except EvidenceError:
            pass
        for value, where in active.items():
            ports.setdefault(value, []).extend(where)
    return ports


# ---------------------------------------------------------------- 防火墙

def literal_values(value, addresses=False):
    """nft JSON 右值可能是标量、列表或 {"set": [...]}；统一为字面量列表。

    集合或列表中任一元素不可解析时整体返回空，避免丢弃端口区间或未知来源后误判（BUG-074）。
    """
    if isinstance(value, dict):
        if "prefix" in value:
            prefix = value["prefix"]
            return [str(prefix["addr"]) + "/" + str(prefix["len"])]
        if "range" in value:
            # nft 会把非对齐相邻网段合并为 {"range": [首, 末]}；仅来源地址场景展开为 CIDR，端口区间保持不可解释（BUG-066）。
            if not addresses:
                return []
            try:
                low, high = (ipaddress.ip_address(str(end)) for end in value["range"])
                return [str(net) for net in ipaddress.summarize_address_range(low, high)]
            except (ValueError, TypeError):
                return []
        if "set" in value:
            items = value["set"] if isinstance(value["set"], list) else [value["set"]]
            if not items:
                return []
            out = []
            for item in items:
                parts = literal_values(item, addresses)
                if not parts:
                    return []
                out.extend(parts)
            return out
        return []
    if isinstance(value, list):
        if not value:
            return []
        out = []
        for item in value:
            parts = literal_values(item, addresses)
            if not parts:
                return []
            out.extend(parts)
        return out
    if value is None:
        return []
    return [value]


def rule_digest(rule):
    """保留匹配约束；未知表达式不能被消去后冒充无条件规则。"""
    verdict = None
    dports, saddrs, ct_state, iifs = set(), set(), set(), set()
    protocols, versions = {"tcp", "udp", "other"}, {4, 6}
    supported, iif_negated, iif_unknown, has_jump = True, False, False, False
    port_supported, seen_payloads = True, set()
    for expr in rule.get("expr", []):
        if any(key in expr for key in ("accept", "drop", "reject")):
            verdict = next(key for key in ("accept", "drop", "reject") if key in expr)
            continue
        if "counter" in expr or "log" in expr:
            continue
        if "jump" in expr or "goto" in expr:
            has_jump = True
            supported = False
            continue
        if "match" not in expr:
            supported = False
            continue
        node = expr["match"]
        left, right, op = node.get("left", {}), node.get("right"), node.get("op", "==")
        values = literal_values(right)
        positive = op in ("==", "in") and bool(values)
        if not isinstance(left, dict):
            supported = False
            continue
        if "payload" in left:
            payload = left["payload"]
            field, proto = payload.get("field"), payload.get("protocol")
            if (proto, field) in seen_payloads:
                supported = False
            seen_payloads.add((proto, field))
            if field == "dport" and proto in ("tcp", "udp"):
                protocols &= {proto}
                dports.update(str(v) for v in values)
                port_supported &= positive and all(str(v).isdigit() and 1 <= int(v) <= 65535 for v in values)
                supported &= port_supported
            elif field == "saddr" and proto in ("ip", "ip6"):
                versions &= {4 if proto == "ip" else 6}
                addr_values = literal_values(right, addresses=True)
                saddrs.update(str(v) for v in addr_values)
                supported &= op in ("==", "in") and bool(addr_values)
            else:
                supported = False
        elif "ct" in left and left["ct"].get("key") == "state":
            ct_state.update(str(v) for v in values)
            supported &= positive
        elif "meta" in left:
            key = left["meta"].get("key")
            if key in ("iifname", "iif"):
                if (key == "iifname" and values and all(isinstance(v, str) and not v.startswith("@") for v in values)
                        and op in ("==", "in", "!=")):
                    iifs.update(v.strip('"') for v in values)
                else:
                    iif_unknown = True
                    iifs.add("unresolved:" + json.dumps(left["meta"]) + ":" + json.dumps(right))
                iif_negated |= op == "!="
            elif key == "nfproto" and positive and all(v in ("ipv4", "ipv6") for v in values):
                versions &= {4 if v == "ipv4" else 6 for v in values}
            elif key == "l4proto" and positive and all(v in ("tcp", "udp", 6, 17) for v in values):
                protocols &= {"tcp" if v in ("tcp", 6) else "udp" for v in values}
            else:
                supported = False
        else:
            supported = False
    return {"verdict": verdict, "dports": sorted(dports), "saddrs": sorted(saddrs),
            "ct_state": sorted(ct_state), "iifs": sorted(iifs), "iif_negated": iif_negated,
            "iif_unknown": iif_unknown, "has_jump": bool(has_jump), "loopback": "lo" in iifs,
            "protocols": sorted(protocols), "versions": sorted(versions),
            "conditions_supported": bool(supported), "port_supported": bool(port_supported)}


def nft_ruleset_summary(system):
    summary = {"tables": [], "input_policy": [], "rules": [], "chains": [], "raw_rule_count": 0}
    js = json.loads(system.run("nft", "-j", "list", "ruleset"))
    for item in js.get("nftables", []):
        if "table" in item:
            summary["tables"].append(item["table"].get("family", "?") + " " + item["table"].get("name", "?"))
        if "chain" in item:
            chain = item["chain"]
            summary["chains"].append(chain)
            if chain.get("hook") == "input":
                summary["input_policy"].append("%s %s chain %s policy=%s" % (
                    chain.get("family"), chain.get("table"), chain.get("name"), chain.get("policy", "?")))
        if "rule" in item:
            rule = item["rule"]
            summary["raw_rule_count"] += 1
            summary["rules"].append({
                "location": "%s %s chain %s" % (rule.get("family"), rule.get("table"), rule.get("chain")),
                "identity": [rule.get(key) for key in ("family", "table", "chain")],
                "handle": rule.get("handle"), "comment": rule.get("comment"), **rule_digest(rule)})
    return summary


def nft_allowlist_assessment(summary, port, allows, tailnet=False, skip_uninterpretable=False):
    """只证明受支持的 input 基链；不遍历 jump/goto，不跨链拼接放行与拒绝。"""
    # nft 会合并相邻/重叠集合元素，声明网段同样折叠后再比较（BUG-066）。
    networks = [net for version in (4, 6) for net in ipaddress.collapse_addresses(
        ipaddress.ip_network(item) for item in allows if ipaddress.ip_network(item).version == version)]
    proven, blocked, notes = set(), set(), []
    saw_rules = False
    for chain in summary.get("chains", []):
        family = chain.get("family")
        if (chain.get("hook") != "input" or family not in ("ip", "ip6", "inet")
                or chain.get("type", "filter") != "filter" or chain.get("dev")):
            continue
        identity = [family, chain.get("table"), chain.get("name")]
        rules = [rule for rule in summary.get("rules", []) if rule.get("identity") == identity]
        for version in ({4, 6} if family == "inet" else {4 if family == "ip" else 6}):
            accepted, tn_accept, closed, issues = [], False, False, []
            skipped_uninterpretable, had_interpretable = False, False
            for rule in rules:
                if version not in rule.get("versions", []):
                    continue
                if "tcp" not in rule.get("protocols", []):
                    continue
                if rule["dports"] and str(port) not in rule["dports"] and rule.get("port_supported"):
                    continue
                if not rule.get("conditions_supported") or rule.get("iif_unknown"):
                    # UFW 路径仅对 iptables-nft 的 ip/ip6 jump/goto 透明；inet 原生链即使含 jump 也要判定（BUG-096）。
                    if (skip_uninterpretable and family in ("ip", "ip6")
                            and rule.get("has_jump") and not rule.get("iif_unknown")):
                        skipped_uninterpretable = True
                        continue
                    saw_rules = True
                    issues.append("存在无法可靠解释的匹配/控制流条件")
                    continue
                states = set(rule["ct_state"])
                if states and states <= {"established", "related"}:
                    continue  # 已建立会话不是新连接的放行或拒绝证据。
                if rule["iifs"] == ["lo"] and not rule["iif_negated"]:
                    continue
                saw_rules = True
                had_interpretable = True
                if states:
                    issues.append("连接状态限制需人工复核")
                    continue
                if rule["verdict"] == "accept":
                    if rule["iifs"] == ["tailscale0"] and not rule["iif_negated"] and not rule["saddrs"] and tailnet:
                        tn_accept = True
                        continue
                    if rule["iifs"]:
                        issues.append("未证实全部声明来源：接口限定或否定条件")
                        continue
                    if not rule["saddrs"]:
                        issues.append("accept 无来源限制")
                    for literal in rule["saddrs"]:
                        try:
                            net = ipaddress.ip_network(literal)
                        except ValueError:
                            issues.append("无法解析来源 " + literal)
                            continue
                        if net.version != version:
                            continue
                        if any(net.version == declared.version and net.subnet_of(declared) for declared in networks):
                            accepted.append(net)
                        else:
                            issues.append("来源 " + literal + " 超出声明白名单")
                elif rule["verdict"] in ("drop", "reject"):
                    interface_ok = not rule["iifs"] or (rule["iifs"] == ["tailscale0"]
                        and rule["iif_negated"] and tailnet and tn_accept)
                    if not rule["saddrs"] and interface_ok:
                        closed = True
                        break  # 此链后续规则不能让已被拒绝的新连接重新放行。
                    issues.append("受限拒绝不能证明默认拒绝或后续来源可达")
                else:
                    issues.append("未知判决或链跳转需人工复核")
            if skip_uninterpretable and skipped_uninterpretable and not had_interpretable:
                continue
            closed |= chain.get("policy") == "drop"
            required = [net for net in networks if net.version == version]
            merged = list(ipaddress.collapse_addresses(accepted))
            missing = [str(net) for net in required if not any(net.subnet_of(item) for item in merged)]
            if tailnet and not tn_accept:
                missing.append("tailscale0")
            if not issues and closed and not missing:
                proven.add(version)
            elif not issues and not closed and not accepted and not tn_accept:
                continue  # 与目标端口无关且默认放行的基链：不构成拦截，也不构成证明。
            else:
                # 数据包须通过全部 input 基链：任何一条无法证实的链都可能拦截或放行过宽（BUG-065）。
                blocked.add(version)
                if missing:
                    issues.append("未证实全部声明来源放行（含规则顺序）：" + ", ".join(missing))
                if not closed:
                    issues.append("未发现默认拒绝/drop")
                notes.extend("IPv%d %s：%s" % (version, chain.get("name"), detail) for detail in issues)
    if proven == {4, 6} and not blocked:
        return {"status": PASS, "detail": ("tailscale0 放行；" if tailnet else "")
                + "TCP IPv4/IPv6 均有 input 基链内的完整白名单与默认拒绝证据；新连接仍须外部验证"}
    # blocked 非空说明已有链会拦截目标端口；不能退化成“未发现证据”的 unknown（BUG-081）。
    if not saw_rules and not proven and not blocked:
        return {"status": UNKNOWN, "detail": "未发现涉及目标端口的有效 input 基链证据；无法证实白名单"}
    missing_versions = ", ".join("IPv%d" % version for version in sorted(({4, 6} - proven) | blocked))
    return {"status": FAIL, "detail": "未证实 " + missing_versions + " 白名单（数据包须通过全部 input 基链）：" + "；".join(notes[:6])}


def ufw_status(system):
    try:
        text = system.run("ufw", "status", "verbose")
    except EvidenceError as exc:
        return {"available": False, "detail": str(exc)}
    active = not re.search(r"Status:\s*inactive", text)
    return {"available": True, "active": active, "text": text.strip()}


UFW_VERDICTS = {"ALLOW": "allow", "LIMIT": "allow", "DENY": "deny", "REJECT": "deny"}


def ufw_rules(text, port):
    """按 ufw status 的行序解析入站规则。

    covers：True=规则覆盖目标端口（单端口、范围、列表、全端口均算）；False=与目标 TCP 端口无关；
    None=无法可靠判断（应用名、目的地址限定、来源端口等）；既不能证明关闭，也不能忽略其遮挡后续放行的风险。
    """
    def spec_covers(spec):
        match = re.fullmatch(r"(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)(?:/(tcp|udp))?", spec)
        if not match:
            return None
        if match.group(2) == "udp":
            return False
        for item in match.group(1).split(","):
            low, _, high = item.partition(":")
            if int(low) <= port <= int(high or low):
                return True
        return False

    def is_address(value):
        try:
            ipaddress.ip_network(value, strict=False)
            return True
        except ValueError:
            return False

    rules = []
    for raw in text.splitlines():
        tokens = raw.split("#", 1)[0].split()
        index = next((i for i, token in enumerate(tokens) if token in UFW_VERDICTS), None)
        if index is None:
            continue
        left, right = tokens[:index], tokens[index + 1:]
        direction = right.pop(0) if right and right[0] in ("IN", "OUT", "FWD") else None
        if direction in ("OUT", "FWD") or "(out)" in right:
            continue
        family = 6 if "(v6)" in tokens else 4
        left = [item for item in left if item != "(v6)"]
        right = [item for item in right if item not in ("(v6)", "(log)", "(log-all)")]
        iface, malformed = None, False
        if "on" in left:
            at = left.index("on")
            malformed = at + 1 >= len(left)
            iface = None if malformed else left[at + 1]
            left = left[:at] + left[at + 2:]
        source = right[0] if right else None
        if source and ":" in source:
            family = 6
        if len(left) == 1 and re.fullmatch(r"Anywhere(?:/(?:tcp|udp))?", left[0]):
            covers = left[0] != "Anywhere/udp"
        elif len(left) == 1:
            covers = spec_covers(left[0])
        elif len(left) == 2 and is_address(left[0]):
            covers = False if spec_covers(left[1]) is False else None
        else:
            covers = None
        if malformed:
            covers = None
        rules.append({"covers": covers, "verdict": UFW_VERDICTS[tokens[index]], "iface": iface,
                      "family": family, "source": source, "extra": source is None or len(right) > 1,
                      "line": " ".join(tokens)})
    return rules


def allowlist_assessment(nft_summary, ufw, port, allows, tailnet=False):
    """核对全部声明来源与默认拒绝；复杂条件和拒绝后的放行不作为可达证据。"""
    if not allows and not tailnet:
        return {"status": UNKNOWN, "detail": "未声明 --allow，不判定白名单合规"}
    if not ufw.get("active"):
        return nft_allowlist_assessment(nft_summary, port, allows, tailnet)
    networks = [ipaddress.ip_network(item) for item in allows]
    port_s = str(port)
    offenders, saw_accept = [], False
    accepted, closed, stopped, tailnet_accepted = [], set(), set(), set()
    for rule in ufw_rules(ufw.get("text", ""), port):
        if rule["covers"] is False:
            continue
        version, iface, literal = rule["family"], rule["iface"], rule["source"]
        # 未知拒绝也可能先匹配，不能消去后把后续 allow 当成可达证据（BUG-063）。
        # 保守处理所有可能涉及目标端口的未知规则，明确无关的规则已在上方排除。
        if rule["covers"] is None or rule["extra"]:
            action = "放行" if rule["verdict"] == "allow" else "拒绝"
            offenders.append("ufw：无法可靠解释涉及目标端口 " + port_s + " 的" + action
                             + "规则「" + rule["line"] + "」，需人工核对规则顺序与声明来源可达性")
            continue
        if rule["verdict"] == "allow":
            saw_accept = True
            if tailnet and iface == "tailscale0":
                # 每族须有无来源限制的接口放行；受限来源不能代表整个 tailnet（BUG-064）。
                unrestricted = literal in ("Anywhere", "0.0.0.0/0" if version == 4 else "::/0")
                if unrestricted and version not in stopped:
                    tailnet_accepted.add(version)
                continue
            if literal in ("Anywhere", "::/0", "0.0.0.0/0"):
                offenders.append("ufw：规则「" + rule["line"] + "」放行目标端口 " + port_s + " 且无来源限制")
            else:
                try:
                    net = ipaddress.ip_network(literal)
                    if not any(net.version == d.version and net.subnet_of(d) for d in networks):
                        offenders.append("ufw：来源 " + literal + " 超出声明白名单")
                    elif not iface and version not in stopped:
                        accepted.append(net)
                except ValueError:
                    offenders.append("ufw：无法解析来源 " + literal)
        else:
            if not iface and literal in ("Anywhere", "::/0", "0.0.0.0/0"):
                closed.add(version)
            stopped.add(version)
    if offenders:
        return {"status": FAIL, "detail": "；".join(offenders[:4])}
    if saw_accept:
        missing = []
        for declared in networks:
            merged = ipaddress.collapse_addresses(net for net in accepted if net.version == declared.version)
            if not any(declared.subnet_of(net) for net in merged):
                missing.append(str(declared))
        if tailnet:
            missing.extend("tailscale0 IPv%d 完整接口放行" % version
                           for version in sorted({4, 6} - tailnet_accepted))
        if missing:
            return {"status": FAIL, "detail": "未证实全部声明来源放行（含规则顺序）：" + ", ".join(missing)}
    if saw_accept and {4, 6} <= closed:
        if tailnet:
            result = {"status": PASS, "detail": "tailscale0 IPv4/IPv6 完整接口放行，全部声明 CIDR 放行 + IPv4/IPv6 均有拒绝规则；仍须通过 tailnet 地址验证系统 OpenSSH 新连接"}
        else:
            result = {"status": PASS, "detail": "运行规则按行序逐条比较（含端口范围/列表）：目标端口仅对声明白名单放行，且 IPv4/IPv6 均有拒绝规则；新连接仍须外部验证"}
        nft = nft_allowlist_assessment(nft_summary, port, allows, tailnet, skip_uninterpretable=True)
        if nft["status"] == FAIL:
            return {"status": FAIL, "detail": result["detail"] + "；同时存在可解释的 nft input 基链未通过：" + nft["detail"]}
        return result
    if saw_accept:
        absent = ", ".join("IPv%d" % version for version in sorted({4, 6} - closed))
        return {"status": FAIL, "detail": "存在放行规则但未发现 " + absent + " 的默认拒绝/drop 证据（UFW 需 IPV6=yes 才会同时写入 v6 规则），白名单不成立"}
    return {"status": UNKNOWN, "detail": "未发现涉及目标端口的放行规则；无法证实白名单"}


# ---------------------------------------------------------------- 旧版痕迹

def legacy_facts(system):
    facts = {"state": None, "managed_files": [], "traces": [], "recovery_timers": [], "blocking": None}
    state_path = LEGACY_STATE_ROOT + "/state.conf"
    if system.exists(state_path):
        state = {}
        for line in system.read(state_path).splitlines():
            key, sep, value = line.partition("=")
            if sep:
                state[key.strip()] = value.strip()
        facts["state"] = state
        if state.get("STAGE", "").endswith("-pending"):
            facts["blocking"] = ("旧版事务处于待确认状态（STAGE=%s TX=%s）：可能仍有自动恢复定时器武装。"
                                 "先按 legacy/README.md 与事故记录处置，不要在其上叠加新指导流程。" % (state.get("STAGE"), state.get("TX")))
    for path in LEGACY_MANAGED + LEGACY_SCHEME_TRACES:
        if system.exists(path):
            facts["managed_files"].append(path)
    try:
        for name in system.list_dir("/etc/systemd/system"):
            if name.startswith("reinforce-my-ssh-") and name.endswith(".timer"):
                active, enabled = unit_state(system, name)
                facts["recovery_timers"].append({"unit": name, "active": active, "enabled": enabled})
    except EvidenceError:
        pass
    dangerous = [item for item in facts["recovery_timers"]
                 if item["active"] not in ("inactive", "failed") or item["enabled"] not in ("disabled", "masked")]
    if dangerous:
        facts["blocking"] = ((facts["blocking"] + " " if facts["blocking"] else "")
                             + "发现旧版自动恢复定时器残留：%s。它会无人值守改写 SSH/防火墙，必须先人工核对并清理。"
                             % ", ".join(item["unit"] + "(" + item["active"] + ")" for item in dangerous))
    return facts


# ---------------------------------------------------------------- Tailscale 拓扑

def tailnet_facts(system):
    """tailscale0 存在且 IFF_UP，说明 tailscaled 已启动；只看只读属性，不调用 tailscale CLI。

    TUN 接口的 operstate 常见为 unknown，因此以 /sys/class/net/<if>/flags 的 IFF_UP 位为准；
    该位只说明接口已启用，不能证明节点仍处于登录状态。
    """
    facts = {"interface": TAILSCALE_IFACE, "present": False, "state": None, "flags": None, "up": False}
    if not system.exists(TAILSCALE_IFACE):
        return facts
    facts["present"] = True
    try:
        facts["state"] = system.read(TAILSCALE_IFACE + "/operstate").strip()
    except EvidenceError:
        pass
    try:
        facts["flags"] = int(system.read(TAILSCALE_IFACE + "/flags").strip(), 16)
    except (EvidenceError, ValueError):
        pass
    if facts["flags"] is not None:
        facts["up"] = bool(facts["flags"] & 0x1)
    else:
        facts["up"] = facts["state"] in ("up", "unknown")
    return facts


def is_tailnet_address(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address in CGNAT or address in TAILSCALE_V6


# ---------------------------------------------------------------- 备份与重启证据

def backup_facts(system, backup_root):
    facts = {"root": backup_root, "latest": None, "has_sshd_config": False, "complete": False}
    if not system.is_dir(backup_root):
        return facts
    names = [name for name in system.list_dir(backup_root)
             if re.fullmatch(r"[0-9]{8}-[0-9]{6}(?:-[0-9]+)?", name)
             and system.is_dir(backup_root.rstrip("/") + "/" + name)]
    if not names:
        return facts
    latest = backup_root.rstrip("/") + "/" + names[-1]
    facts["latest"] = latest
    required = ["sshd_config", "units.txt", "backup-complete", "ssh.socket.active", "nftables.enabled"]
    missing = [name for name in required if not system.exists(latest + "/" + name)]
    for name in ("sshd_config.d", "ssh.socket.d", "nftables.d", "ufw"):
        if not (system.is_dir(latest + "/" + name) or system.exists(latest + "/" + name + ".absent")):
            missing.append(name)
    if not (system.is_dir(latest + "/ssh-host-keys") or system.exists(latest + "/ssh-host-keys.absent")):
        missing.append("ssh-host-keys")
    for name in ("nftables.conf",):
        if not (system.exists(latest + "/" + name) or system.exists(latest + "/" + name + ".absent")):
            missing.append(name)
    for name in ("nft-ruleset.nft", "ufw-status.txt"):
        if not (system.exists(latest + "/" + name) or system.exists(latest + "/" + name + ".unavailable")):
            missing.append(name)
    if system.exists(latest + "/nft-ruleset.nft"):
        if not system.exists(latest + "/nft-ruleset.json"):
            missing.append("nft-ruleset.json")
        if not (system.exists(latest + "/sshguard.nft") or system.exists(latest + "/sshguard.nft.absent")):
            missing.append("sshguard.nft")
    facts["has_sshd_config"] = system.exists(latest + "/sshd_config")
    for item in ("ssh-allowlist.service", "ssh-allowlist.service.d"):
        if not (system.exists(latest + "/" + item) or system.is_dir(latest + "/" + item)
                or system.exists(latest + "/" + item + ".absent")):
            missing.append(item)
    for item in ("ssh-allowlist.active", "ssh-allowlist.enabled"):
        if not system.exists(latest + "/" + item):
            missing.append(item)
    facts["missing"] = missing
    facts["complete"] = not missing
    return facts


def reboot_facts(system, extra_paths=()):
    facts = {"evidence_scope": "仅比较磁盘文件；不能检测启动后的纯运行态变更，须实际冷启动及外部验收"}
    try:
        facts["btime"] = int(re.search(r"^btime (\d+)$", system.read("/proc/stat"), re.M)[1])
        facts["boot_time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(facts["btime"]))
        try:
            facts["boot_id"] = system.read("/proc/sys/kernel/random/boot_id").strip()
        except EvidenceError:
            pass
        hardened = set(sshd_config_files(system)) | set(extra_paths)
        for path in ("/etc/nftables.conf", "/etc/systemd/system/ssh-allowlist.service",
                     "/etc/default/ufw"):
            if system.exists(path):
                hardened.add(path)
        for directory in (SSHD_CONFIG_D, SOCKET_DROPIN_DIR, "/etc/nftables.d",
                          "/etc/systemd/system/ssh-allowlist.service.d", "/etc/ufw"):
            if system.is_dir(directory):
                for name in system.list_dir(directory):
                    path = directory + "/" + name
                    if not system.is_dir(path):
                        hardened.add(path)
        mtimes = [(system.mtime(path), path) for path in sorted(hardened)]
        if not mtimes or any(m is None for m, _ in mtimes):
            facts["detail"] = "加固文件时间采集不完整，不能证实文件早于启动"
            return facts
        latest = max(mtimes)
        facts["hardened_latest_mtime"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(latest[0]))
        facts["hardened_latest_file"] = latest[1]
        facts["booted_after_hardening"] = facts["btime"] > latest[0]
    except (EvidenceError, AttributeError, TypeError, ValueError):
        facts.pop("booted_after_hardening", None)
    return facts


# ---------------------------------------------------------------- 目标与定位

def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog=SCRIPT,
        description="只读检查 SSH 加固现状并定位所处步骤；不修改系统、不代执行。",
        epilog="退出码：0=未声明目标且采集完成，或已声明目标全部达成；1=阻断性异常（旧版待确认事务/恢复定时器、sshd 配置损坏）；2=步骤未完成、需要 sudo，或必要采集失败。")
    parser.add_argument("--port", type=int, help="目标 SSH 端口（加固后唯一保留的端口）")
    parser.add_argument("--user", help="目标非 root 管理账户")
    parser.add_argument("--allow", action="append", default=[], help="允许来源 CIDR，可重复；声明后才判定白名单")
    parser.add_argument("--closed-port", action="append", type=int, default=[], help="必须关闭的端口（通常是旧端口），可重复")
    parser.add_argument("--host", help="客户端连接地址或 SSH 别名，仅用于生成提示命令")
    parser.add_argument("--tailnet", action="store_true",
                        help="管理通路经 Tailscale tailnet；白名单判定承认 iifname tailscale0 放行")
    parser.add_argument("--backup-dir", default=BACKUP_ROOT, help="备份约定目录（默认 " + BACKUP_ROOT + "）")
    parser.add_argument("--tailnet-session-confirmed", action="store_true", help="已核实当前 SSH 会话确经 tailscale0 到 sshd；地址段不能代替入口证据")
    parser.add_argument("--reboot-confirmed", action="store_true", help="本次冷启动后已验证全部允许来源和拒绝来源的新连接；任何运行态变更后须重新验收")
    parser.add_argument("--rescue-confirmed", action="store_true", help="已实际演练救援控制台；仅传递操作者真实声明")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    options = parser.parse_args(argv)
    if options.tailnet_session_confirmed and not options.tailnet:
        parser.error("--tailnet-session-confirmed 必须与 --tailnet 同用，且只声明本次实际入口")
    if options.port is not None and not 1 <= options.port <= 65535:
        parser.error("--port 超出范围")
    if any(not 1 <= port <= 65535 for port in options.closed_port):
        parser.error("--closed-port 超出范围")
    if options.port in options.closed_port:
        parser.error("目标端口不能同时声明为关闭")
    if options.user is not None and not re.fullmatch(r"[a-z_][a-z0-9_-]*\$?", options.user):
        parser.error("--user 必须是合法账户名")
    try:
        options.allow = sorted(str(net) for version in (4, 6) for net in ipaddress.collapse_addresses(
            net for net in {ipaddress.ip_network(item, strict=True) for item in options.allow} if net.version == version))
    except ValueError as exc:
        parser.error(str(exc))
    if options.host and not re.fullmatch(r"[A-Za-z0-9_.:\[\]-]+", options.host):
        parser.error("--host 含不支持的字符")
    if (not options.backup_dir.startswith("/") or options.backup_dir.startswith("//")
            or options.backup_dir.rstrip("/") == "" or any(part in (".", "..") for part in options.backup_dir.split("/"))
            or any(ord(c) < 32 or ord(c) == 127 for c in options.backup_dir)):
        parser.error("--backup-dir 必须是非根目录的绝对路径，不含 .、.. 或控制字符")
    options.backup_dir = options.backup_dir.rstrip("/")
    return options


def assess(facts, options):
    """目标比较；只在声明了对应目标时判定。返回 (assessments, position, next_step)。"""
    items = []

    def add(name, status, detail):
        items.append({"item": name, "status": status, "detail": detail})

    goals_user = options.user or facts["session"].get("sudo_user")
    goals_port = options.port

    if goals_user:
        account = facts.get("account", {})
        if not account.get("exists"):
            add("sudo 账户与公钥", FAIL if is_root() else UNKNOWN, "账户 %s 不存在或无法读取" % goals_user)
        elif not account.get("sudo"):
            add("sudo 账户与公钥", FAIL, "账户 %s 不在 sudo 组" % goals_user)
        elif account_ready(account):
            keys = account.get("keys") or {}
            add("sudo 账户与公钥", PASS, "%s 在 sudo 组；已核实管理候选=%d，可用 CA 路径=%d；strong=%d legacy=%d critical=%d unknown=%d" % (
                goals_user, keys.get("candidates_verified", 0), keys.get("ca_paths", 0),
                keys.get("strong", 0), keys.get("legacy", 0), keys.get("critical", 0), keys.get("unknown", 0)))
        else:
            keys = account.get("keys") or {}
            sources = account.get("auth_sources") or {}
            status = (UNKNOWN if not facts.get("session", {}).get("running_as_root")
                           or not sources.get("coverage_complete", False) else FAIL)
            add("sudo 账户与公钥", status,
                "没有路径权限已核实、未过期、未被拒绝且无交互限制的管理公钥或可用 CA 路径；候选=%d，缺口=%s" % (
                    keys.get("management_candidates", 0), "；".join(sources.get("gaps", [])[:3]) or "无"))

    listeners = facts.get("listeners", {}).get("sshd_ports", [])
    if goals_port is not None:
        if goals_port in listeners:
            add("新端口监听", PASS, "端口 %d 正在监听" % goals_port)
        elif not facts.get("listeners", {}).get("complete", False):
            add("新端口监听", UNKNOWN, "监听归属不可完整读取；请用 sudo 复查")
        else:
            add("新端口监听", FAIL, "端口 %d 未在监听（当前 sshd 监听：%s）" % (goals_port, listeners or "无"))
    for port in options.closed_port:
        if port in listeners:
            add("旧端口 %d 已关闭" % port, FAIL, "端口 %d 仍在监听" % port)
        elif not facts.get("listeners", {}).get("complete", False):
            add("旧端口 %d 已关闭" % port, UNKNOWN, "未看到该端口不等于已关闭；请用 sudo 复查")
        else:
            add("旧端口 %d 已关闭" % port, PASS, "端口 %d 未监听" % port)

    effective = facts.get("effective", {}).get("user_context", {})
    root_context = facts.get("effective", {}).get("root_context", {})
    if effective or root_context:
        def first(options_dict, key):
            values = options_dict.get(key)
            return values[0] if values else None
        permit_root = first(root_context or effective, "permitrootlogin")
        if permit_root is None:
            add("禁止 root 登录", UNKNOWN, "无法读取有效配置（需要 sudo）")
        elif permit_root == "no":
            add("禁止 root 登录", PASS, "PermitRootLogin no")
        else:
            add("禁止 root 登录", FAIL, "PermitRootLogin " + permit_root)
        password = first(effective, "passwordauthentication")
        kbd = first(effective, "kbdinteractiveauthentication")
        if first(effective, "challengeresponseauthentication") == "yes":
            kbd = "yes"
        if password is None:
            add("禁止密码/键盘交互登录", UNKNOWN, "无法读取有效配置（需要 sudo）")
        elif password == "no" and kbd in (None, "no"):
            add("禁止密码/键盘交互登录", PASS, "PasswordAuthentication no，KbdInteractive %s" % (kbd or "no"))
        else:
            add("禁止密码/键盘交互登录", FAIL, "PasswordAuthentication=%s KbdInteractiveAuthentication=%s" % (password, kbd))
        methods = first(effective, "authenticationmethods")
        pubkey = first(effective, "pubkeyauthentication")
        if pubkey == "yes" and passwordless_methods(methods):
            add("公钥认证可用", PASS, "PubkeyAuthentication yes，AuthenticationMethods %s" % (methods or "any"))
        elif pubkey is None:
            add("公钥认证可用", UNKNOWN, "无法读取有效配置（需要 sudo）")
        else:
            add("公钥认证可用", FAIL, "PubkeyAuthentication=%s AuthenticationMethods=%s" % (pubkey, methods))

    if not effective and not root_context:
        for label in ("禁止 root 登录", "禁止密码/键盘交互登录", "公钥认证可用"):
            add(label, UNKNOWN, "有效配置未采集；请用 sudo 复查")

    if goals_user:
        evidence = facts.get("session", {}).get("evidence") or {}
        session_ok = bool(evidence.get("complete") and facts["session"].get("connection")
                          and (goals_port is None or facts["session"]["connection"]["port"] == goals_port))
        add("当前会话认证证据", PASS if session_ok else (FAIL if evidence.get("status") == FAIL else UNKNOWN),
            evidence.get("detail") or "须从目标端口的全新 SSH 会话重跑，控制台或旧记录不能代替")
        for item in facts.get("crypto_checks", []):
            if item["status"] != C_NA:
                add("密钥/算法：" + item["item"], item["status"], item["detail"])
    else:
        session_ok = False

    if options.allow or options.tailnet:
        wl = facts.get("allowlist", {})
        add("来源白名单", wl.get("status", UNKNOWN),
            wl.get("detail", "未声明 --port，无法评估指定端口白名单" if options.port is None else "未评估"))

    tailnet = facts.get("tailnet", {})
    if options.tailnet:
        if tailnet.get("up"):
            add("Tailscale 接入", PASS, "tailscale0 已 up：经 tailnet 的管理通路可用")
        elif tailnet.get("present"):
            add("Tailscale 接入", FAIL, "tailscale0 存在但状态为 %s：tailscaled 未就绪" % (tailnet.get("state") or "不可读"))
        else:
            add("Tailscale 接入", FAIL, "未发现 tailscale0：本机尚未加入 tailnet")

    backup = facts.get("backup", {})
    if backup.get("complete"):
        add("手工备份", PASS, "备份目录 %s 含完整配置与防火墙快照" % backup.get("latest"))
    elif backup.get("latest"):
        add("手工备份", WARN, "备份目录 %s 不完整；请重做 stage1 备份" % backup.get("latest"))
    else:
        add("手工备份", FAIL, "未发现 %s 下的备份" % backup.get("root"))

    statuses = {item["item"]: item["status"] for item in items}

    def ok(name):
        return statuses.get(name) == PASS

    user_ok = ok("sudo 账户与公钥") if "sudo 账户与公钥" in statuses else None
    port_ok = ok("新端口监听") if "新端口监听" in statuses else None
    old_ok = all(ok("旧端口 %d 已关闭" % port) for port in options.closed_port) if options.closed_port else None
    auth_ok = None
    auth_names = ("禁止 root 登录", "禁止密码/键盘交互登录", "公钥认证可用")
    if any(name in statuses for name in auth_names):
        auth_ok = all(ok(name) for name in auth_names)
    allow_ok = ok("来源白名单") if "来源白名单" in statuses else None

    def not_failed(value):
        return value is not False

    tailnet_ok = ok("Tailscale 接入") if "Tailscale 接入" in statuses else None
    backup_ok = ok("手工备份")
    declared = bool(options.port or options.user or options.allow or options.closed_port or options.tailnet)
    match_blocks_found = list(facts.get("match_blocks") or [])
    if match_blocks_found and declared:
        add("Match 块", WARN, "存在 Match 块，有效配置随上下文变化，须逐块人工复核后才能宣告完成：" + "; ".join(match_blocks_found[:3]))
    match_ok = not match_blocks_found
    # Tailscale 接入与手工备份是 stage1 的成果；缺失时不能报告 stage1 已完成或已验证（BUG-069）。
    stage1_done = (user_ok is True and not_failed(port_ok) and not_failed(old_ok)
                   and not_failed(tailnet_ok) and backup_ok and session_ok)
    auth_allow_done = stage1_done and auth_ok is True and not_failed(allow_ok)
    hardened_done = (auth_allow_done and match_ok
                     and facts.get("crypto_status") in (PASS, WARN))

    reboot = facts.get("reboot", {})
    reboot_ok = False
    if hardened_done:
        reboot_ok = reboot.get("booted_after_hardening") is True and options.reboot_confirmed
        if reboot_ok:
            add("跨重启持久化", PASS, "本次启动（%s）晚于全部加固文件修改，且运行态达标" % reboot.get("boot_time"))
        else:
            add("跨重启持久化", FAIL, "运行态达标，但尚未跨过一次真实重启验证（或无法证实）")

    if facts.get("legacy", {}).get("blocking"):
        position = "legacy-blocking"
    elif goals_port is None or not goals_user or goals_user == "root":
        position = "goals-undeclared"
    elif hardened_done and reboot_ok:
        position = "verified"
    elif hardened_done:
        position = "hardened"
    elif auth_allow_done:
        position = "match-review"
    elif stage1_done:
        position = "stage1-done"
    elif user_ok is not None or port_ok is not None:
        position = "stage1-progress"
    else:
        position = "stage0"

    host = options.host or "SERVER"
    stage1_cmd = "sudo bash %s --port %s --user %s" % (
        shlex.quote(entry_dir() + "/" + STAGE1),
        goals_port if goals_port is not None else "NEW_PORT",
        goals_user or "deploy")
    stage1_cmd += " --backup-dir " + shlex.quote(options.backup_dir)
    for cidr in options.allow:
        stage1_cmd += " --allow " + shlex.quote(cidr)
    if options.host:
        stage1_cmd += " --host " + shlex.quote(options.host)
    if options.tailnet:
        stage1_cmd += " --tailnet"
    for flag in ("rescue_confirmed", "tailnet_session_confirmed", "reboot_confirmed"):
        if getattr(options, flag):
            stage1_cmd += " --" + flag.replace("_", "-")
    stage2_cmd = "sudo bash %s --port %s --user %s" % (
        shlex.quote(entry_dir() + "/" + STAGE2),
        goals_port if goals_port is not None else "NEW_PORT",
        goals_user or "deploy")
    stage2_cmd += " --backup-dir " + shlex.quote(options.backup_dir)
    for cidr in options.allow:
        stage2_cmd += " --allow " + shlex.quote(cidr)
    if options.tailnet:
        stage2_cmd += " --tailnet"
    if options.host:
        stage2_cmd += " --host " + shlex.quote(options.host)

    for flag in ("rescue_confirmed", "tailnet_session_confirmed", "reboot_confirmed"):
        if getattr(options, flag):
            stage2_cmd += " --" + flag.replace("_", "-")
    if not options.allow and not options.tailnet:
        stage2_cmd = "# " + stage2_cmd + " --allow REPLACE_WITH_TRUSTED_CIDR"
    if not options.rescue_confirmed:
        stage2_cmd = "# 先真实演练救援控制台，再添加 --rescue-confirmed；不要直接复制成已演练声明。\n" + stage2_cmd

    if position == "legacy-blocking":
        next_step = {"summary": "先处置旧版残留，再开始新流程", "commands": []}
    elif position == "goals-undeclared":
        example = "sudo bash %s --port %s --user %s" % (
            shlex.quote(entry_dir() + "/" + SCRIPT),
            goals_port if goals_port is not None else "2222",
            shlex.quote(goals_user) if (goals_user and goals_user != "root") else "deploy")
        if options.allow:
            example += "".join(" --allow " + shlex.quote(cidr) for cidr in options.allow)
        elif not options.tailnet:
            example += " --allow 203.0.113.0/24"
        if options.closed_port:
            example += "".join(" --closed-port %d" % port for port in options.closed_port)
        elif goals_port is None:
            example += " --closed-port 22"
        if options.tailnet:
            example += " --tailnet"
        if options.host:
            example += " --host " + shlex.quote(options.host)
        if options.backup_dir != BACKUP_ROOT:
            example += " --backup-dir " + shlex.quote(options.backup_dir)
        next_step = {"summary": "声明完整目标（必须含 --port 与非 root --user）后重新检查以定位进度，例如：",
                     "commands": [example]}
    elif position in ("stage0", "stage1-progress"):
        next_step = {"summary": "运行 stage1 指导（切端口、装公钥、验证 sudo 用户）：", "commands": [stage1_cmd]}
    elif position == "stage1-done":
        next_step = {"summary": "stage1 目标已达成；运行 stage2 指导（nft 白名单、禁 root、禁密码、最终确认）：", "commands": [stage2_cmd]}
    elif position == "match-review":
        next_step = {"summary": "配置已达标，但存在 Match 块使有效配置随上下文变化；先逐块人工复核（sshd -T -C 指定各上下文），再运行 stage2 做最终确认：",
                     "commands": [stage2_cmd]}
    elif position == "hardened":
        next_step = {"summary": "配置已达标但尚未跨重启验证；运行 stage2 指导完成第 4 步（重启复验）：", "commands": [stage2_cmd]}
    else:
        next_step = {"summary": "加固完成且已跨重启验证；日常可重跑本脚本做只读体检", "commands": []}
    return items, position, next_step


POSITION_TEXT = {
    "legacy-blocking": "旧版残留待处置（阻断）",
    "goals-undeclared": "未声明目标，仅报告现状",
    "stage0": "尚未开始加固",
    "stage1-progress": "stage1 进行中（账户/端口未完全就绪）",
    "stage1-done": "stage1 目标已达成（认证尚未收紧）",
    "hardened": "stage2 配置已达标（待跨重启验证）",
    "match-review": "配置已达标，但存在 Match 块（待人工复核）",
    "verified": "已完成并通过跨重启验证",
}


# ---------------------------------------------------------------- 采集与输出

def collect(system, options):
    facts = {"collected": [], "failed": []}

    def attempt(name, callback):
        try:
            callback()
            facts["collected"].append(name)
        except (EvidenceError, OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
            facts["failed"].append({"name": name, "detail": str(exc)})

    facts["session"] = {}

    def session():
        connection = find_connection(system)
        facts["session"]["connection"] = connection
        facts["session"]["sudo_user"] = os.environ.get("SUDO_USER") or (None if is_root() else os.environ.get("USER"))
        facts["session"]["running_as_root"] = is_root()
        if connection:
            facts["session"]["tailnet"] = bool(options.tailnet and options.tailnet_session_confirmed)
    attempt("会话采集", session)

    def services():
        load, active, listen = socket_listen_ports(system)
        facts["socket"] = {"load": load, "active": active, "listen_ports": listen}
        facts["ssh_service"] = dict(zip(("active", "enabled"), unit_state(system, "ssh.service")))
        ports = set(sshd_listeners(system))
        if active == "active":
            # socket 激活时监听由 systemd 持有，ss 里没有 sshd 进程归属
            ports.update(listen)
        facts["listeners"] = {"sshd_ports": sorted(ports), "complete": is_root()}
    attempt("监听采集", services)

    def config():
        facts["sshd_config_valid"] = None
        if is_root():
            try:
                system.run("sshd", "-t", "-f", SSHD_CONFIG)
                facts["sshd_config_valid"] = True
            except EvidenceError as exc:
                facts["sshd_config_valid"] = False
                facts["sshd_config_error"] = str(exc)
        else:
            facts["sshd_config_error"] = "需要 sudo 检查配置及 host keys；未执行 sshd -t"
        socket_on = (facts.get("socket") or {}).get("active") == "active"
        facts["disk_ports"] = {str(port): where for port, where in disk_port_directives(
            system, source="socket" if socket_on else "sshd").items()}
        facts["match_blocks"] = match_blocks(system)
        if is_root():
            connection = facts["session"].get("connection")
            addr = connection["source"] if connection else "192.0.2.1"
            laddr = connection["local"] if connection else ("127.0.0.1" if ipaddress.ip_address(addr).version == 4 else "::1")
            lport = connection["port"] if connection else (options.port or 22)
            runtime = sshd_runtime_facts(system, process_chain(system)[0]) if connection else None
            facts["runtime"] = runtime
            if runtime and not runtime.get("replayable"):
                raise EvidenceError("运行中 sshd 启动参数不能安全重放：" + (runtime.get("detail") or "未知参数"))
            query_config = (runtime or {}).get("config") or SSHD_CONFIG
            extra = (runtime or {}).get("options") or ()
            base_context = "user=%s,host=stage0.invalid,addr=%s,laddr=%s,lport=%d" % (
                options.user or facts["session"].get("sudo_user") or "root", addr, laddr, lport)
            root_context = "user=root,host=stage0.invalid,addr=%s,laddr=%s,lport=%d" % (addr, laddr, lport)
            facts["effective"] = {"user_context": sshd_effective(system, query_config, base_context, extra),
                                  "root_context": sshd_effective(system, query_config, root_context, extra)}
            facts["config_files"] = sorted(set(sshd_config_files(system, query_config)))
            facts["openssh_version"] = openssh_version(system, facts["effective"]["user_context"])
            facts["host_keys"] = host_key_facts(
                system, facts["effective"]["user_context"], facts["openssh_version"].get("tuple"), runtime)
    attempt("认证采集", config)

    def account():
        user = options.user or facts["session"].get("sudo_user")
        if user:
            effective = (facts.get("effective") or {}).get("user_context")
            version = (facts.get("openssh_version") or {}).get("tuple")
            facts["account"] = account_facts(system, user, effective, version)
            host_keys = facts.get("host_keys")
            hostbased = first_value(effective, "hostbasedauthentication") == "yes"
            facts["crypto_checks"] = assess_crypto_policy(
                effective, facts["account"].get("keys"), host_keys, version, hostbased)
            facts["crypto_status"] = aggregate_status(facts["crypto_checks"])
    attempt("账户采集", account)

    def session_review():
        connection = facts["session"].get("connection")
        if connection:
            user = options.user or facts["session"].get("sudo_user") or "root"
            evidence = session_evidence(
                system, connection, user, (facts.get("effective") or {}).get("user_context"), {
                    "account": facts.get("account"),
                    "config_files": facts.get("config_files") or [SSHD_CONFIG],
                    "version": (facts.get("openssh_version") or {}).get("tuple")})
            facts["session"]["evidence"] = evidence
            facts["session"]["auth"] = evidence.get("method")
    attempt("会话认证复核", session_review)

    def firewall():
        nft_error = None
        try:
            facts["nft"] = nft_ruleset_summary(system)
        except (EvidenceError, ValueError) as exc:
            # 缺少 nft 或非 root 时不能中止后续 UFW 采集与评估（BUG-068）。
            nft_error = str(exc)
            facts["nft"] = {"tables": [], "input_policy": [], "rules": [], "chains": [], "raw_rule_count": 0,
                            "error": nft_error}
        facts["ufw"] = ufw_status(system)
        if (options.allow or options.tailnet) and options.port is not None:
            facts["allowlist"] = allowlist_assessment(
                facts["nft"], facts["ufw"], options.port, options.allow, tailnet=options.tailnet)
        if nft_error and not facts["ufw"].get("active"):
            # 无 active UFW 时 nft 才是唯一证据来源，采集缺口必须如实报告。
            raise EvidenceError("nft 规则集不可采集：" + nft_error)
    attempt("防火墙采集", firewall)

    def tailnet():
        facts["tailnet"] = tailnet_facts(system)
    attempt("Tailscale 采集", tailnet)

    def backup():
        facts["backup"] = backup_facts(system, options.backup_dir)
    attempt("备份采集", backup)

    def legacy():
        facts["legacy"] = legacy_facts(system)
    attempt("旧版痕迹采集", legacy)

    def reboot():
        tracked = {item["path"] for item in (facts.get("host_keys") or {}).get("keys", []) if system.exists(item["path"])}
        tracked.update(item["public_path"] for item in (facts.get("host_keys") or {}).get("keys", [])
                       if system.exists(item["public_path"]))
        tracked.update(path for path in (facts.get("host_keys") or {}).get("certificate_paths", []) if system.exists(path))
        sources = (facts.get("account") or {}).get("auth_sources") or {}
        tracked.update(item["path"] for item in sources.get("files", []) if item.get("state") == "read")
        if sources.get("ca") and sources["ca"].get("state") == "read":
            tracked.add(sources["ca"]["path"])
        tracked.update(item["path"] for item in (sources.get("revoked") or {}).get("files", [])
                       if item.get("state") in ("read", "krl"))
        facts["reboot"] = reboot_facts(system, sorted(tracked))
    attempt("重启证据采集", reboot)

    return facts


def render_text(facts, options, items, position, next_step):
    print("SSH 加固只读检查（stage0-check.sh）—— 本脚本不修改任何配置、不代执行任何命令")
    print("检查时间：" + time.strftime("%Y-%m-%d %H:%M:%S") + "（本地时区）")
    if not is_root():
        print("当前非 root：sshd 有效配置、journal 认证证据等无法采集。请运行：")
        print("  sudo bash " + shlex.quote(os.environ.get("REINFORCE_SELF", SCRIPT)))
    session = facts.get("session", {})
    connection = session.get("connection")
    print("\n-- 当前会话 --")
    if connection:
        print("连接：%s:%d -> 本机 %s:%d%s" % (connection["source"], connection["source_port"], connection["local"],
                                          connection["port"], "（经 tailnet）" if session.get("tailnet") else ""))
    else:
        print("连接：未检测到 SSH 会话（本机终端或环境不可读）")
    print("sudo 用户：%s；认证方式：%s" % (session.get("sudo_user") or "未识别", session.get("auth") or "未证实"))
    print("\n-- 监听与服务 --")
    listeners = facts.get("listeners", {})
    print("sshd 监听端口：%s" % (listeners.get("sshd_ports") or "未采集"))
    socket = facts.get("socket", {})
    if socket:
        print("ssh.socket：%s/%s，Listen 端口：%s" % (socket.get("load"), socket.get("active"), socket.get("listen_ports")))
    service = facts.get("ssh_service", {})
    if service:
        print("ssh.service：%s/%s" % (service.get("active"), service.get("enabled")))
    if facts.get("sshd_config_valid") is False:
        print("[阻断] sshd -t 失败：" + facts.get("sshd_config_error"))
    elif facts.get("sshd_config_valid"):
        print("sshd 配置有效性（sshd -t）：通过")
    disk_ports = facts.get("disk_ports") or {}
    if disk_ports:
        print("磁盘配置声明的端口：" + ", ".join("%s（%s）" % (port, ", ".join(where)) for port, where in sorted(disk_ports.items(), key=lambda kv: int(kv[0]))))
    print("\n-- 认证（有效配置）--")
    effective = facts.get("effective", {})
    if effective:
        for label, context in (("目标用户上下文", "user_context"), ("root 上下文", "root_context")):
            values = effective.get(context, {})
            print(label + "：" + "，".join("%s=%s" % (key, ",".join(value)) for key, value in sorted(values.items()) if key != "authorizedkeysfile") or "未采集")
    else:
        print("未采集（需要 sudo）")
    if facts.get("match_blocks"):
        print("[注意] 存在 Match 块，有效配置随上下文变化，需人工复核：" + "; ".join(facts["match_blocks"][:6]))
    account = facts.get("account")
    if account:
        print("\n-- 账户与公钥 --")
        if not account.get("exists"):
            print("账户 %s：不存在（%s）" % (account.get("user"), account.get("detail", "")))
        else:
            print("账户 %s：uid=%s，sudo 组=%s，authorized_keys=%d 个公钥（目录 %s / 文件 %s）" % (
                account["user"], account["uid"], "是" if account.get("sudo") else "否",
                account.get("authorized_keys_count", 0), account.get("ssh_dir_mode", "?"), account.get("authorized_keys_mode", "?")))
    print("\n-- 防火墙 --")
    nft = facts.get("nft", {})
    print("nft 表：%s" % (", ".join(nft.get("tables", [])) or "无"))
    for policy in nft.get("input_policy", []):
        print("input 链策略：" + policy)
    relevant = [rule for rule in nft.get("rules", []) if rule.get("dports") or rule.get("verdict") in ("drop", "reject")]
    for rule in relevant[:10]:
        print("  规则：%s verdict=%s dport=%s saddr=%s ct=%s" % (
            rule["location"], rule.get("verdict"), ",".join(rule.get("dports", [])) or "-",
            ",".join(rule.get("saddrs", [])) or "-", ",".join(rule.get("ct_state", [])) or "-"))
    ufw = facts.get("ufw", {})
    if ufw.get("available"):
        print("UFW：%s" % ("active" if ufw.get("active") else "inactive"))
    print("\n-- Tailscale（只读检测）--")
    tailnet = facts.get("tailnet", {})
    if tailnet.get("present"):
        state = tailnet.get("state") or "状态不可读"
        if tailnet.get("flags") is not None:
            state = ("up" if tailnet.get("up") else "未启用") + "（接口标志；operstate=" + state + "）"
        print("tailscale0：%s" % state)
    else:
        print("tailscale0：未发现（本机未加入 tailnet）")
    print("说明：Tailscale 提供私有网络连接；请通过本机 Tailscale 地址与配置的端口验证系统 OpenSSH。")
    print("\n-- 备份 / 旧版痕迹 / 重启 --")
    backup = facts.get("backup", {})
    if backup.get("latest"):
        print("备份：%s%s" % (backup.get("latest"), "（完整备份）" if backup.get("complete") else "（备份不完整）"))
    else:
        print("备份：%s 下未发现备份" % backup.get("root", options.backup_dir))
    legacy = facts.get("legacy", {})
    if legacy.get("state"):
        print("旧版受管状态：STAGE=%s TX=%s（%s/state.conf）" % (legacy["state"].get("STAGE"), legacy["state"].get("TX"), LEGACY_STATE_ROOT))
    if legacy.get("managed_files"):
        print("旧版/ legacy 方案文件：" + ", ".join(legacy["managed_files"]))
    if legacy.get("recovery_timers"):
        print("[阻断] 旧版自动恢复定时器残留：" + ", ".join(item["unit"] for item in legacy["recovery_timers"]))
    if not legacy.get("state") and not legacy.get("managed_files") and not legacy.get("traces"):
        print("旧版受管状态：无")
    reboot = facts.get("reboot", {})
    if reboot.get("btime"):
        print("本次启动：%s；boot_id=%s" % (reboot.get("boot_time"), (reboot.get("boot_id") or "?")[:8]))
        if reboot.get("hardened_latest_mtime"):
            print("最近修改的 SSH 相关配置文件：%s（%s）；本次启动晚于该修改：%s（仅是信息性比较，只有在加固已完成时才作为持久化证据）" % (
                reboot["hardened_latest_mtime"], reboot.get("hardened_latest_file"),
                {True: "是", False: "否"}.get(reboot.get("booted_after_hardening"), "未知")))
    for failure in facts.get("failed", []):
        print("[采集缺口] %s：%s" % (failure["name"], failure["detail"]))
    if items:
        print("\n-- 目标比较 --")
        for item in items:
            print("[%s] %s：%s" % (LABELS[item["status"]], item["item"], item["detail"]))
    print("\n当前位置：" + POSITION_TEXT.get(position, position))
    print("下一步：" + next_step["summary"])
    for command in next_step.get("commands", []):
        print("  " + command)
    print("\n常备提醒：")
    print("- 云安全组/云防火墙在本地不可检测：改动端口前后都要在云控制台核对放行规则。")
    print("- 执行任何变更前保留当前会话，并确认 VNC/串口等救援通道真实可用（不是假设可用）。")
    if legacy.get("blocking"):
        print("\n[阻断] " + legacy["blocking"])


def main(argv=None):
    options = parse_args(argv if argv is not None else sys.argv[1:])
    system = System()
    facts = collect(system, options)
    items, position, next_step = assess(facts, options)
    blocking = bool(facts.get("legacy", {}).get("blocking")) or facts.get("sshd_config_valid") is False
    report = {
        "schema": 1,
        "script": SCRIPT,
        "read_only": True,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "running_as_root": is_root(),
        "goals": {"port": options.port, "user": options.user, "allow": options.allow,
                  "closed_port": options.closed_port, "host": options.host, "tailnet": options.tailnet},
        "facts": facts,
        "assessment": items,
        "position": position,
        "position_text": POSITION_TEXT.get(position, position),
        "next_step": next_step,
    }
    if options.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
    else:
        render_text(facts, options, items, position, next_step)
    if not is_root():
        return 2
    if blocking:
        return 1
    if facts.get("failed") or not facts.get("collected"):
        return 2
    declared = bool(options.port or options.user or options.allow or options.closed_port or options.tailnet)
    goals_user = options.user or facts["session"].get("sudo_user")
    if declared and position != "verified":
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已中断；本脚本只读，系统未发生任何变更。", file=sys.stderr)
        sys.exit(130)
REINFORCE_STAGE0_PY
