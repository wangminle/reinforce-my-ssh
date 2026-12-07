#!/usr/bin/env bash
# stage1-port-key.sh —— SSH 加固三步指导体系：第 1 步，切端口 / 切密钥 / 验证 sudo 用户
#
# 本脚本【纯只读】：不修改 SSH/防火墙/systemd 配置，不写状态文件，不安装定时器，
# 不代执行任何命令，也没有任何形式的自动回滚。它按内置的只读步骤方案：
#   0. 救援通道演练确认（--rescue-confirmed，硬门槛）
#   1. 手工全量备份（约定目录 /var/backups/ssh-hardening/）
#   2. 建立/确认 sudo 组非 root 账户与公钥
#   2b. 按 --tailnet 声明指导接入 Tailscale（可选，不代替 sshd 公钥会话验证）
#   3. 开启新端口（旧端口原样保留）
#   4. 从新端口外部公钥会话验证（硬门槛：必须从新端口会话重跑本脚本才解锁第 5 步）
#   5. 关闭旧端口（需第 4 步已证实 + 救援通道已确认）
# 默认聚焦当前步骤；--verbose 展开完整原因与手工恢复，JSON 始终保留全部步骤。
# 所有命令由操作员本人（或其监督下的智能体）手工执行；重跑本脚本只读核对进度。
#
# 退出码：0=stage1 目标全部达成；1=阻断性异常（旧版残留、sshd 配置损坏）；
#         2=参数非法、步骤未全部完成或需要 sudo。
# 设计文档：plans/DESIGN-v2.md。旧版自动执行体系已废弃，见 legacy/README.md。

set -uo pipefail
umask 077

if ! command -v python3 >/dev/null 2>&1; then
  echo "缺少 python3；请先安装：sudo apt-get install python3" >&2
  exit 2
fi

SELF_PATH=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/$(basename -- "${BASH_SOURCE[0]}")
export REINFORCE_SELF="$SELF_PATH"

exec python3 - "$@" <<'REINFORCE_STAGE1_PY'
"""stage1-port-key.sh：切端口/装公钥/验证 sudo 用户的只读分步指导；绝不修改系统。"""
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

SCRIPT = "stage1-port-key.sh"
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
SSHD_CONFIG = "/etc/ssh/sshd_config"
SSHD_CONFIG_D = "/etc/ssh/sshd_config.d"
SOCKET_DROPIN_DIR = "/etc/systemd/system/ssh.socket.d"
NEWPORT_DROPIN = SSHD_CONFIG_D + "/10-newport.conf"
NEWPORT_SOCKET_DROPIN = SOCKET_DROPIN_DIR + "/10-newport.conf"
TAILSCALE_IFACE = "/sys/class/net/tailscale0"
CGNAT = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")

DONE, TODO, BLOCKED, WARN, UNKNOWN = "done", "todo", "blocked", "warn", "unknown"
STATUS_LABEL = {DONE: "已完成", TODO: "未完成", BLOCKED: "被门槛阻塞", WARN: "需注意", UNKNOWN: "无法证实"}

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


# ---------------------------------------------------------------- 只读探测

def find_connection(system):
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


def endpoint_port(text):
    value = text.rsplit(":", 1)[-1]
    if not value.isdecimal() or not 1 <= int(value) <= 65535:
        raise ValueError("不是有效 TCP 端口：" + text)
    return int(value)


def sshd_listeners(system):
    ports = set()
    for line in system.run("ss", "-tlnpH").splitlines():
        words = line.split()
        if len(words) >= 5 and re.search(r'"sshd(?:-session)?"', line):
            try:
                ports.add(endpoint_port(words[3]))
            except (ValueError, IndexError):
                continue
    return sorted(p for p in ports if 1 <= p <= 65535)


def socket_state(system):
    props = system.run("systemctl", "show", "ssh.socket", "-p", "LoadState", "-p", "ActiveState",
                       "-p", "Accept", "-p", "Listen")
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
    return {"load": data.get("LoadState", "unknown"), "active": data.get("ActiveState", "unknown"),
            "accept": data.get("Accept", "unknown"), "listen_ports": sorted(ports)}


def unit_probe(system, unit, sub):
    try:
        result = system.run_allow_fail("systemctl", sub, unit)
    except EvidenceError:
        return "unknown"
    value = (result.stdout or "").strip().splitlines()
    return value[0] if value else "unknown"


def sshd_valid(system):
    try:
        system.run("sshd", "-t", "-f", SSHD_CONFIG)
        return True, None
    except EvidenceError as exc:
        return False, str(exc)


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


def legacy_blocking(system):
    """旧版自动执行体系残留检测；返回 (阻断原因, 信息性痕迹)。"""
    reasons, traces = [], []
    state_path = LEGACY_STATE_ROOT + "/state.conf"
    if system.exists(state_path):
        state = {}
        for line in system.read(state_path).splitlines():
            key, sep, value = line.partition("=")
            if sep:
                state[key.strip()] = value.strip()
        traces.append("旧版受管状态 STAGE=%s TX=%s" % (state.get("STAGE"), state.get("TX")))
        if state.get("STAGE", "").endswith("-pending"):
            reasons.append("旧版事务待确认（STAGE=%s TX=%s）" % (state.get("STAGE"), state.get("TX")))
    try:
        timers = [name for name in system.list_dir("/etc/systemd/system")
                  if name.startswith("reinforce-my-ssh-") and name.endswith(".timer")]
    except EvidenceError:
        timers = []
    for unit in timers:
        states = []
        for sub in ("is-active", "is-enabled"):
            try:
                result = system.run_allow_fail("systemctl", sub, unit)
                states.append((result.stdout or "").strip() or "unknown")
            except EvidenceError:
                states.append("unknown")
        active, enabled = states
        traces.append("旧版恢复定时器 %s（%s / %s）" % (unit, active, enabled))
        if active not in ("inactive", "failed") or enabled not in ("disabled", "masked"):
            reasons.append("旧版恢复定时器运行、已启用或状态未知，先人工核对：" + unit)
    for path in LEGACY_MANAGED:
        if system.exists(path):
            traces.append(path)
    return reasons, traces


def firewall_summary(system):
    summary = {"nft_input": [], "nft_tables": [], "ufw": {"available": False}}
    try:
        js = json.loads(system.run("nft", "-j", "list", "ruleset"))
        for item in js.get("nftables", []):
            if "table" in item:
                summary["nft_tables"].append(item["table"].get("family", "?") + " " + item["table"].get("name", "?"))
            if "chain" in item and item["chain"].get("hook") == "input":
                summary["nft_input"].append({"family": item["chain"].get("family"), "table": item["chain"].get("table"),
                                             "chain": item["chain"].get("name"), "policy": item["chain"].get("policy", "?")})
    except (EvidenceError, ValueError):
        pass
    try:
        text = system.run("ufw", "status", "verbose")
        summary["ufw"] = {"available": True, "active": not re.search(r"Status:\s*inactive", text), "text": text.strip()}
    except EvidenceError:
        pass
    return summary


# ---------------------------------------------------------------- 参数

def tailnet_facts(system):
    """tailscale0 存在且 IFF_UP；TUN 的 operstate 常为 unknown，故以 flags 位为准。"""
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


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog=SCRIPT,
        description="只读指导：切端口 / 装公钥 / 验证 sudo 用户；不修改系统、不代执行。",
        epilog="退出码：0=stage1 目标全部达成；1=阻断性异常；2=步骤未完成或需要 sudo。")
    parser.add_argument("--port", type=int, required=True, help="目标新端口（加固后唯一保留的端口）")
    parser.add_argument("--user", required=True, help="目标非 root 管理账户（需在 sudo 组）")
    parser.add_argument("--allow", action="append", default=[], help="传给 stage2 的可信来源 CIDR，可重复；不自动推定信任范围")
    parser.add_argument("--old-port", help="旧端口；默认从当前会话或现有监听推断；无旧端口用 none")
    parser.add_argument("--host", help="客户端连接地址或 SSH 别名，仅用于生成提示命令")
    parser.add_argument("--rescue-confirmed", action="store_true", help="已实际演练 VNC/串口救援登录（硬门槛）")
    parser.add_argument("--tailnet", action="store_true", help="管理通路经 Tailscale tailnet；增加接入与验证步骤")
    parser.add_argument("--backup-dir", default=BACKUP_ROOT, help="备份约定目录（默认 " + BACKUP_ROOT + "）")
    parser.add_argument("--tailnet-session-confirmed", action="store_true", help="已核实当前 SSH 会话确经 tailscale0 到 sshd；地址段不能代替入口证据")
    parser.add_argument("--reboot-confirmed", action="store_true", help="本次冷启动后已验证全部允许来源和拒绝来源的新连接；任何运行态变更后须重新验收")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--verbose", action="store_true", help="展开完整清单、原因和手工恢复命令；默认只显示当前步骤")
    options = parser.parse_args(argv)
    if options.tailnet_session_confirmed and not options.tailnet:
        parser.error("--tailnet-session-confirmed 必须与 --tailnet 同用，且只声明本次实际入口")
    if not 1 <= options.port <= 65535:
        parser.error("--port 超出范围")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*\$?", options.user) or options.user == "root":
        parser.error("--user 必须是非 root 的合法账户名")
    if options.old_port not in (None, "none"):
        if not re.fullmatch(r"\d+", options.old_port) or not 1 <= int(options.old_port) <= 65535:
            parser.error("--old-port 必须是端口号或 none")
        if int(options.old_port) == options.port:
            parser.error("旧端口不能等于目标端口")
    try:
        options.allow = sorted(str(net) for version in (4, 6) for net in ipaddress.collapse_addresses(
            net for net in {ipaddress.ip_network(value, strict=True) for value in options.allow} if net.version == version))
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


# ---------------------------------------------------------------- 步骤方案

def continuation_command(options, script=SCRIPT, old_port=None):
    args = ["sudo", "bash", entry_dir() + "/" + script, "--port", str(options.port),
            "--user", options.user, "--backup-dir", options.backup_dir]
    if script == SCRIPT and old_port is not None:
        args += ["--old-port", str(old_port)]
    for cidr in options.allow:
        args += ["--allow", cidr]
    if options.host:
        args += ["--host", options.host]
    if options.tailnet:
        args += ["--tailnet"]
    for flag in ("rescue_confirmed", "tailnet_session_confirmed", "reboot_confirmed"):
        if getattr(options, flag):
            args += ["--" + flag.replace("_", "-")]
    return shlex.join(args)


def backup_commands(backup_root):
    # 目录通过位置参数进入 root shell；任何复制/快照失败均停止，不写完成标记。
    body = '''umask 077
DIR="$1/$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p -- "$1"
mkdir -m 700 -- "$DIR"
cp -a -- /etc/ssh/sshd_config "$DIR/sshd_config"
host_keys=0
for src in /etc/ssh/ssh_host_*; do
    [ -e "$src" ] || continue
    if [ "$host_keys" -eq 0 ]; then mkdir -m 700 -- "$DIR/ssh-host-keys"; fi
    cp -a -- "$src" "$DIR/ssh-host-keys/"
    host_keys=1
done
if [ "$host_keys" -eq 0 ]; then : > "$DIR/ssh-host-keys.absent"; fi
for spec in /etc/ssh/sshd_config.d:sshd_config.d /etc/systemd/system/ssh.socket.d:ssh.socket.d /etc/nftables.conf:nftables.conf /etc/nftables.d:nftables.d /etc/ufw:ufw /etc/systemd/system/ssh-allowlist.service:ssh-allowlist.service /etc/systemd/system/ssh-allowlist.service.d:ssh-allowlist.service.d; do
    src=${spec%:*}; dst=${spec##*:}
    if [ -e "$src" ]; then cp -a -- "$src" "$DIR/$dst"; else : > "$DIR/$dst.absent"; fi
done
if command -v nft >/dev/null 2>&1; then
    nft list ruleset > "$DIR/nft-ruleset.nft"
    nft -j list ruleset > "$DIR/nft-ruleset.json"
    nft list tables > "$DIR/nft-tables.txt"
    if grep -Fxq 'table inet sshguard' "$DIR/nft-tables.txt"; then
        nft list table inet sshguard > "$DIR/sshguard.nft"
    else : > "$DIR/sshguard.nft.absent"; fi
else : > "$DIR/nft-ruleset.nft.unavailable"; fi
if command -v ufw >/dev/null 2>&1; then ufw status verbose > "$DIR/ufw-status.txt"; else : > "$DIR/ufw-status.txt.unavailable"; fi
systemctl show ssh.service ssh.socket > "$DIR/units.txt"
for spec in ssh.socket:is-active:ssh.socket.active nftables.service:is-enabled:nftables.enabled ssh-allowlist.service:is-active:ssh-allowlist.active ssh-allowlist.service:is-enabled:ssh-allowlist.enabled; do
    unit=${spec%%:*}; rest=${spec#*:}; sub=${rest%%:*}; dst=${rest#*:}
    load=$(systemctl show "$unit" -p LoadState --value)
    case "$load" in
        not-found) printf '%s\\n' not-found > "$DIR/$dst"; continue;;
        loaded|masked) :;;
        *) printf '无法确认单元加载状态: %s (%s)\\n' "$unit" "$load" >&2; exit 1;;
    esac
    result=0
    value=$(systemctl "$sub" "$unit") || result=$?
    case "$sub:$result:$value" in
        is-active:0:active|is-active:3:inactive|is-active:3:failed|is-enabled:0:enabled|is-enabled:0:enabled-runtime|is-enabled:0:static|is-enabled:1:disabled|is-enabled:1:masked) :;;
        *) printf '无法确认单元状态: %s (%s, %s)\\n' "$unit" "$result" "$value" >&2; exit 1;;
    esac
    printf '%s\\n' "$value" > "$DIR/$dst"
done
printf '%s\\n' complete > "$DIR/backup-complete"
printf '备份完成: %s\\n' "$DIR"
'''
    return ["sudo sh -eu -c " + shlex.quote(body) + " sh " + shlex.quote(backup_root)]


def ssh_service_program():
    # 仅生成手工命令文本，不在只读指导进程中执行。
    return r'''import json
import shlex
import subprocess

SSH_SERVICE = "ssh.service"
SSH_SOCKET = "ssh.socket"

def ssh_properties(unit, names):
    result = subprocess.run(["systemctl", "show", unit, "--all"] +
                            [arg for name in names for arg in ("-p", name)],
                            check=True, text=True, capture_output=True)
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if not all(name in values for name in names):
        raise SystemExit("服务状态采集不完整；保留现有会话，从控制台核对，未停止 SSH。")
    return values

def ssh_preflight(socket_active):
    service = ssh_properties(SSH_SERVICE, ("KillMode", "SendSIGHUP"))
    # systemctl show 即使 --all 也可能省略空的 ExecStop 数组；通过 D-Bus 获取明确的空数组。
    unit_path = "/org/freedesktop/systemd1/unit/" + "".join(
        c if c.isascii() and c.isalnum() else "_%02x" % ord(c) for c in SSH_SERVICE)
    hooks = []
    for name in ("ExecStop", "ExecStopPost"):
        result = subprocess.run(["busctl", "--json=short", "get-property", "org.freedesktop.systemd1",
                                 unit_path, "org.freedesktop.systemd1.Service", name],
                                check=True, text=True, capture_output=True)
        value = json.loads(result.stdout)
        if value.get("type") != "a(sasbttttuii)" or not isinstance(value.get("data"), list):
            raise SystemExit("停止钩子的 D-Bus 证据无效，未停止 SSH。")
        hooks.extend(value["data"])
    if (service["KillMode"] != "process" or service["SendSIGHUP"] != "no"
            or hooks):
        raise SystemExit("无法证明现有会话可保留：要求 KillMode=process、SendSIGHUP=no 且无 ExecStop/ExecStopPost；"
                         "未停止 SSH，不自动修改保护参数。请保持救援控制台并人工核对。")
    socket = ssh_properties(SSH_SOCKET, ("LoadState", "ActiveState"))
    if socket["LoadState"] not in ("loaded", "not-found") or socket["ActiveState"] not in ("active", "inactive", "failed"):
        raise SystemExit("socket 状态不明确，未停止 SSH；请从救援控制台核对。")
    if socket_active and socket["LoadState"] != "loaded":
        raise SystemExit("要求 socket 激活但单元不存在，未停止 SSH。")
    return socket["ActiveState"]

def switch_ssh(socket_active):
    start = ["systemctl", "start"] + ([SSH_SOCKET] if socket_active else []) + [SSH_SERVICE]
    try:
        subprocess.run(["sshd", "-t"], check=True)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        current = ssh_preflight(socket_active)
        coordinated = socket_active or current in ("active", "failed")
        if coordinated:
            # 同一 stop 事务禁止 socket 激活并停主进程；保护条件保留已建立会话的子进程。
            subprocess.run(["systemctl", "stop", SSH_SOCKET, SSH_SERVICE], check=True)
            subprocess.run(start, check=True)
        else:
            subprocess.run(["systemctl", "reload-or-restart", SSH_SERVICE], check=True)
        subprocess.run(["systemctl", "is-active", "--quiet", SSH_SERVICE], check=True)
        if socket_active:
            subprocess.run(["systemctl", "is-active", "--quiet", SSH_SOCKET], check=True)
    except (subprocess.CalledProcessError, OSError, ValueError, SystemExit) as error:
        # 失败即停止：这里只生成文本，不再执行查询、start、stop 或回滚命令。
        status = ["sudo", "systemctl", "status", SSH_SERVICE, SSH_SOCKET, "--no-pager"]
        journal = ["sudo", "journalctl", "-u", SSH_SERVICE, "-u", SSH_SOCKET, "-n", "50", "--no-pager"]
        raise SystemExit("SSH 切换未完成，已停止执行：%s\n"
                         "保持现有会话和救援控制台；故障后的服务状态尚未核实。\n"
                         "以下仅供手工执行，本程序没有执行这些建议：\n"
                         "1. 核对当前状态与日志：\n%s\n%s\n"
                         "2. 检查并修正配置：\nsudo sshd -t\n"
                         "3. 确认故障原因已处理、保护条件仍满足后，由操作员决定是否启动：\n%s\n"
                         "随后验证监听和新的公钥会话，未验证前不要继续下一步或重启主机。"
                         % (error, shlex.join(status), shlex.join(journal), shlex.join(["sudo"] + start)))
'''


def socket_switch_commands():
    return ["# 保持已验证的救援控制台；保护检查通过后才协调切换主进程/socket。",
            "sudo python3 - <<'SSH_SWITCH_PY'\n" + ssh_service_program()
            + "\nswitch_ssh(True)\nSSH_SWITCH_PY"]


def recovery_commands(backup_dir):
    # 只生成供操作员执行的恢复程序；指导脚本本身不会执行它。
    program = r'''import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path("/")
backup = Path(sys.argv[1])

def target(path):
    return ROOT / path.lstrip("/")

def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)

def require(condition, message):
    if not condition:
        raise SystemExit(message)

def remove_file(path):
    # 只删除精确列出的文件；目录异常直接失败，绝不递归删除配置树。
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        raise SystemExit("预期文件却发现目录，停止恢复：" + str(path))

def copy_file(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    remove_file(destination)
    run("cp", "-a", "--", str(source), str(destination))

domains = [
    ("sshd_config.d", "/etc/ssh/sshd_config.d", ["10-newport.conf", "20-hardening.conf"]),
    ("ssh.socket.d", "/etc/systemd/system/ssh.socket.d", ["10-newport.conf"]),
    ("nftables.d", "/etc/nftables.d", ["ssh-allowlist.nft"]),
    ("ufw", "/etc/ufw", []),
    ("ssh-allowlist.service.d", "/etc/systemd/system/ssh-allowlist.service.d", []),
]
for name in ("backup-complete", "sshd_config", "units.txt", "ssh.socket.active", "nftables.enabled"):
    require((backup / name).is_file(), "备份不完整，停止恢复：" + name)
require((backup / "backup-complete").read_text().strip() == "complete", "备份未成功完成")
for name, _, _ in domains:
    require((backup / name).is_dir() or (backup / (name + ".absent")).is_file(), "备份缺少目录状态：" + name)
require((backup / "ssh-host-keys").is_dir() or (backup / "ssh-host-keys.absent").is_file(), "备份缺少主机密钥状态")
require((backup / "nftables.conf").exists() or (backup / "nftables.conf.absent").is_file(), "备份缺少 nftables.conf 状态")
require((backup / "ssh-allowlist.service").is_file() or (backup / "ssh-allowlist.service.absent").is_file(), "缺少实际加载器备份")
loader_active = (backup / "ssh-allowlist.active").read_text().strip()
loader_enabled = (backup / "ssh-allowlist.enabled").read_text().strip()
require(loader_active in ("active", "inactive", "failed", "not-found"), "加载器活跃状态不明确")
require(loader_enabled in ("enabled", "enabled-runtime", "disabled", "masked", "static", "not-found"), "加载器启用状态不明确")
require(loader_enabled != "masked", "原加载器 masked，须人工核对掩码链接，停止自动还原")
socket_state = (backup / "ssh.socket.active").read_text().strip()
nft_enabled = (backup / "nftables.enabled").read_text().strip()
require(socket_state in ("active", "inactive", "failed", "not-found"), "备份中 ssh.socket 状态不明确")
require(nft_enabled in ("enabled", "enabled-runtime", "disabled", "masked", "static", "not-found"), "备份中 nftables 启用状态不明确")
snapshot = None
if (backup / "nft-ruleset.nft").is_file():
    require(shutil.which("nft"), "缺少 nft，不能恢复防火墙")
    snapshot = json.loads((backup / "nft-ruleset.json").read_text())
    require(isinstance(snapshot.get("nftables"), list), "nft JSON 快照无效")
    require((backup / "sshguard.nft").is_file() or (backup / "sshguard.nft.absent").is_file(), "缺少 sshguard 原始状态")
    had_table = any(x.get("table", {}).get("family") == "inet" and x.get("table", {}).get("name") == "sshguard"
                    for x in snapshot["nftables"])
    require(had_table == (backup / "sshguard.nft").is_file(), "sshguard 快照与规则清单矛盾")
else:
    require((backup / "nft-ruleset.nft.unavailable").is_file(), "缺少 nft 备份状态")
    require(not shutil.which("nft"), "备份时 nft 不可用，现在已安装；先人工核对防火墙，不能猜测原始规则")
ufw_active = False
if (backup / "ufw-status.txt").is_file():
    ufw_active = "Status: active" in (backup / "ufw-status.txt").read_text()
    require(not ufw_active or shutil.which("ufw"), "原 UFW 处于 active，当前缺少 ufw")
else:
    require((backup / "ufw-status.txt.unavailable").is_file(), "缺少 UFW 备份状态")

loader_dropins = target("/etc/systemd/system/ssh-allowlist.service.d")
saved_dropins = backup / "ssh-allowlist.service.d"
if loader_dropins.is_dir():
    saved_names = {p.name for p in saved_dropins.iterdir()} if saved_dropins.is_dir() else set()
    require(all(p.name in saved_names for p in loader_dropins.iterdir()), "实际加载器存在未备份的 drop-in，先人工协调，停止恢复")
# 先校验恢复表的语法，错误快照不得触发文件删除。
if snapshot is not None and (backup / "sshguard.nft").is_file():
    # 该表可能已存在，完整替换事务在执行前统一检查。
    require((backup / "sshguard.nft").stat().st_size > 0, "sshguard 快照为空")

def firewall_transaction():
    current = json.loads(run("nft", "-j", "list", "ruleset", capture_output=True).stdout)
    entries = current.get("nftables", [])
    commands = []
    if any(x.get("table", {}).get("family") == "inet" and x.get("table", {}).get("name") == "sshguard" for x in entries):
        commands.append("delete table inet sshguard")
    if (backup / "sshguard.nft").is_file():
        commands.append((backup / "sshguard.nft").read_text())
    def identity(rule):
        return tuple(rule.get(k) for k in ("family", "table", "chain", "handle"))
    original = {identity(x["rule"]) for x in snapshot["nftables"] if "rule" in x}
    for item in entries:
        rule = item.get("rule", {})
        if (rule.get("comment") != "stage1 new-port bridge" or identity(rule) in original
                or (rule.get("family") == "inet" and rule.get("table") == "sshguard")):
            continue
        require(rule.get("family") in ("ip", "ip6", "inet") and isinstance(rule.get("handle"), int), "过渡规则身份不明确")
        require(all(isinstance(rule.get(key), str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", rule[key])
                    for key in ("table", "chain")), "规则表/链名称需人工核对，停止恢复")
        commands.append("delete rule " + rule["family"] + " " + rule["table"]
                        + " " + rule["chain"] + " handle " + str(rule["handle"]))
    return "\n".join(commands) + "\n"

if snapshot is not None:
    run("nft", "-c", "-f", "-", input=firewall_transaction())

# 写入恢复文件前预检，daemon-reload 后再次检查保护条件。
ssh_preflight(socket_state == "active")
copy_file(backup / "sshd_config", target("/etc/ssh/sshd_config"))
host_backup = backup / "ssh-host-keys"
if host_backup.is_dir():
    for saved_key in host_backup.iterdir():
        require(saved_key.name.startswith("ssh_host_") and saved_key.is_file(), "主机密钥备份含未知条目，停止恢复")
        copy_file(saved_key, target("/etc/ssh/" + saved_key.name))
for name, destination, introduced in domains:
    saved = backup / name
    destination = target(destination)
    for filename in introduced:
        remove_file(destination / filename)
    if saved.is_dir():
        destination.mkdir(parents=True, exist_ok=True)
        run("cp", "-a", "--", str(saved) + "/.", str(destination) + "/")
if (backup / "nftables.conf").exists():
    copy_file(backup / "nftables.conf", target("/etc/nftables.conf"))
else:
    remove_file(target("/etc/nftables.conf"))
loader_path = target("/etc/systemd/system/ssh-allowlist.service")
if (backup / "ssh-allowlist.service").is_file():
    copy_file(backup / "ssh-allowlist.service", loader_path)
else:
    remove_file(loader_path)
# 先恢复磁盘与内核快照；加载器 active 状态仅在原配置可检查且不执行未知变更时恢复。
run("systemctl", "daemon-reload")
if loader_enabled in ("enabled", "enabled-runtime", "static"):
    # 清理本工具新旧安装目标的持久链接，再按备份单元重建；static 不应留下工具的开机启用。
    for wanted in ("multi-user.target", "sysinit.target"):
        remove_file(target("/etc/systemd/system/" + wanted + ".wants/ssh-allowlist.service"))
if loader_enabled in ("enabled", "enabled-runtime"):
    args = ["systemctl", "enable"]
    if loader_enabled == "enabled-runtime":
        args.append("--runtime")
    run(*args, "ssh-allowlist.service")
elif loader_enabled == "disabled":
    run("systemctl", "disable", "ssh-allowlist.service")
elif loader_enabled == "not-found":
    # 删除 unit 后只能精确清理本工具生成的链接，不能 disable 不存在的服务。
    for directory in ("/etc/systemd/system", "/run/systemd/system"):
        for wanted in ("multi-user.target", "sysinit.target"):
            remove_file(target(directory + "/" + wanted + ".wants/ssh-allowlist.service"))
if ufw_active:
    run("ufw", "reload")
if snapshot is not None:
    transaction = firewall_transaction()
    run("nft", "-c", "-f", "-", input=transaction)
    run("nft", "-f", "-", input=transaction)
# 不 stop nftables：其 ExecStop 可能 flush 全机规则。仅撤销本流程增加的开机启用。
if nft_enabled == "disabled":
    run("systemctl", "disable", "nftables.service")
if loader_active == "active":
    print("原专用加载器为 active：内核快照已还原；请核对原 unit/drop-in 后，另行手工恢复其 active 状态，避免未知 ExecStart 改写快照。")
switch_ssh(socket_state == "active")
if loader_active == "active":
    raise SystemExit("SSH 配置及内核快照已恢复，但原加载器 active 状态待操作员核实后另行恢复；本次不宣称完整恢复。")
print("备份中的配置与 SSH 防火墙域已恢复；保持救援会话，验证旧入口、新公钥会话及完整规则，再考虑重启。")
'''
    program = ssh_service_program() + "\n" + program
    return ["# 完整恢复到 stage1 备份，会同时撤销后续 SSH/防火墙更改；从已验证的救援通道执行，失败停止。",
            "sudo python3 - " + shlex.quote(backup_dir) + " <<'SSH_RECOVERY_PY'\n" + program + "SSH_RECOVERY_PY",
            "sudo ss -ltnp  # 核对旧入口恢复，再从客户端建立新的公钥 SSH 会话",
            "# 有 nft 时核对 sudo nft list ruleset；原有其它规则不应被清空。"]


def required_identity_count(effective):
    """目标上下文要求的不同公钥数：`publickey,publickey` 每条备选链按公钥因素个数计，取最大值（至少 1）。"""
    value = first_value(effective or {}, "authenticationmethods")
    if not value or value == "any":
        return 1
    return max([1] + [sum(1 for factor in chain.split(",") if factor.partition(":")[0] == "publickey")
                      for chain in value.split()])


def identity_arguments(count):
    """客户端验证命令的身份参数；双公钥必须依次提供不同的私钥，且只使用指定身份。"""
    if count <= 1:
        return "-i ~/.ssh/<你的私钥>"
    return " ".join("-i ~/.ssh/<第%d把私钥>" % number for number in range(1, count + 1))


def identity_notes(count):
    if count <= 1:
        return []
    return ["# AuthenticationMethods 要求 %d 次不同的公钥：客户端须依次提供 %d 把互不相同的私钥（-i 重复指定，"
            "配合 IdentitiesOnly=yes）；同一把密钥重复使用会被 sshd 拒绝。" % (count, count),
            "# 如需让 journal 留下每个因素的 Partial 记录，先临时把 LogLevel 调到 VERBOSE 再新建连接复验。"]


def build_steps(system, options, ctx):
    """按内置只读方案构造步骤；每步含状态确认/为什么/执行/验证/撤销。"""
    host = options.host or "SERVER"
    port = options.port
    user = options.user
    old_port = ctx["old_port"]
    # 账户修复与 tailnet 接入复用已知可用入口；none/未知旧端口不能凭空退回22。
    entry_port = old_port if isinstance(old_port, int) else (
        ctx["connection"]["port"] if ctx.get("connection") else port)
    sock = ctx["socket"]
    socket_activation = sock["load"] == "loaded" and sock["active"] == "active"
    restore_path = ctx["backup"].get("latest") or options.backup_dir + "/REPLACE_WITH_TIMESTAMP"
    steps = []

    def step(sid, title, status, evidence, why, do, verify, undo, blocked_by=None):
        blocked_by = list(blocked_by or [])
        if status == DONE:
            blocked_by = []
        elif blocked_by:
            status = BLOCKED
            rewritten = ["# 门槛未满足：" + "；".join(blocked_by) + " —— 先完成这些步骤再回来；下列命令暂不可执行。"]
            for line in do:
                parts = line.splitlines() or [line]
                for part in parts:
                    if not part.strip() or part.lstrip().startswith("#"):
                        rewritten.append(part)
                    else:
                        rewritten.append("# " + part)
            do = rewritten
        steps.append({"id": sid, "title": title, "status": status, "evidence": evidence,
                      "why": why, "do": do, "verify": verify, "undo": undo, "blocked_by": blocked_by})

    rescue = options.rescue_confirmed
    step("0-rescue", "救援通道演练确认",
         DONE if rescue else TODO,
         "已声明 --rescue-confirmed" if rescue else "尚未声明；脚本无法替你验证 VNC/串口",
         "2026-10-27 事故的教训是：救援通道“假定可用”等于没有救援通道。加固期间任何一步出问题，云控制台 VNC/串口是你唯一的退路。",
         ["在云控制台打开本实例的 VNC/串口终端，实际登录一次并确认可以使用（不是只看到按钮）。",
          "演练成功后，后续命令都加 --rescue-confirmed 重跑本脚本。"],
         ["云控制台能打开 VNC/串口并成功登录一次。"],
         ["无需撤销；这是前置事实确认。"])

    backup = ctx["backup"]
    backup_ok = backup.get("complete")
    step("1-backup", "手工全量备份",
         DONE if backup_ok else TODO,
         ("最近备份：%s（含 sshd_config）" % backup.get("latest")) if backup_ok else "未发现 %s 下的完整备份" % options.backup_dir,
         "此后每一步都改动系统；任何撤销都只依赖这份备份。工具不替你回滚，备份是唯一退路。",
         backup_commands(options.backup_dir),
         ["sudo ls -la -- " + shlex.quote(options.backup_dir),
          "# 重跑本脚本：必须同时有配置副本、快照/缺省记录与 backup-complete 标记"],
         ["# 保留备份；备份本身不改变配置，无需删除或撤销"])

    account = ctx["account"]
    keys = account.get("keys") or {}
    if not account.get("exists"):
        account_ok, account_note = False, "账户 %s 不存在" % user
    elif not account.get("sudo"):
        account_ok, account_note = False, "账户 %s 不在 sudo 组" % user
    else:
        account_ok = account_ready(account)
        account_note = ("uid=%s，sudo 组；管理候选=%s，已核实路径候选=%s，CA 路径=%s；"
                        "strong=%s legacy=%s critical=%s unknown=%s" % (
                            account.get("uid"), keys.get("management_candidates", 0),
                            keys.get("candidates_verified", 0), keys.get("ca_paths", 0),
                            keys.get("strong", 0), keys.get("legacy", 0),
                            keys.get("critical", 0), keys.get("unknown", 0)))
        if not account_ok:
            account_note += "；没有路径权限已核实、未过期、未被拒绝且无交互限制的管理公钥或可用 CA 路径"
            gaps = (account.get("auth_sources") or {}).get("gaps") or []
            if gaps:
                account_note += "；" + "；".join(gaps[:3])
        elif account.get("authorized_keys_mode") not in ("0o600", "0o400", None) or account.get("ssh_dir_mode") not in ("0o700", None):
            account_note += "；建议把默认目录/文件收紧至 700/600"
    identity_count = required_identity_count(ctx.get("effective"))
    home_raw = (account.get("home") or "/home/" + user).rstrip("/")
    home = shlex.quote(home_raw)
    auth_sources = account.get("auth_sources") or {}
    source_paths = [item["path"] for item in auth_sources.get("files", [])]
    default_key = account.get("authorized_keys_path")
    uses_default = default_key in source_paths
    custom_paths = [path for path in source_paths if path != default_key]
    permission_commands = []
    if not source_paths:
        install_commands = ["# 当前 AuthorizedKeysFile 未指向静态公钥文件（例如设置为 none）；ssh-copy-id 写入默认文件不会生效。"]
        if auth_sources.get("command"):
            run_as = (auth_sources["command"] or {}).get("user") or "默认用户"
            install_commands.append("# 当前启用了 AuthorizedKeysCommand（运行用户 " + str(run_as)
                                    + "）：请在外部密钥源中为 " + user + " 注册新的 Ed25519 公钥并验证登录。")
        if auth_sources.get("ca"):
            install_commands.append("# 当前启用了 TrustedUserCAKeys=" + auth_sources["ca"]["path"]
                                    + "：请由受信 CA 为 " + user + " 签发合规用户证书并核对 principals。")
        if not auth_sources.get("command") and not auth_sources.get("ca"):
            install_commands.append("# 请先恢复或配置有效的 AuthorizedKeysFile（或受信 CA），再安装 Ed25519 公钥。")
    elif custom_paths:
        install_commands = ["# 当前 AuthorizedKeysFile 含非默认路径；ssh-copy-id 的默认目标不足以证明可登录。",
                            "# 在服务器把新公钥逐条追加到以下实际生效路径（粘贴后 Ctrl-D）："]
        for path in custom_paths:
            quoted = shlex.quote(path)
            parent = str(Path(path).parent)
            if path.startswith(home_raw + "/"):
                install_commands += ["sudo install -d -m 700 -o " + user + " -- " + shlex.quote(parent),
                                     "sudo tee -a -- " + quoted + " >/dev/null  # 粘贴新公钥后按 Ctrl-D",
                                     "sudo chown -- " + user + " " + quoted,
                                     "sudo chmod 600 -- " + quoted]
            else:
                install_commands += ["# 系统共享路径 " + path + "：可能同时承担其他账户的认证，不要把它 chown 给 " + user
                                     + " 或收紧为 0600，也不修改目录 " + parent + " 的属主与权限；追加不会改变既有属主与模式。",
                                     "sudo ls -ld -- " + shlex.quote(parent) + " " + quoted
                                     + "  # 记录现状；文件不存在时由管理员决定属主（须是 root 或目标账户，且组/其他不可写）",
                                     "sudo tee -a -- " + quoted + " >/dev/null  # 仅追加新公钥后按 Ctrl-D",
                                     "sudo -u " + user + " test -r " + quoted + " && echo READABLE"
                                     + "  # 目标账户须可读；失败时由管理员人工评估信任边界，不要自动放宽或收紧共享文件"]
        if uses_default:
            permission_commands = [
                "# 服务器：只修复默认路径这三个位置，属主不含组名，不递归修改整个家目录：",
                "sudo chown -- " + user + " " + home + " " + home + "/.ssh " + home + "/.ssh/authorized_keys",
                "sudo chmod go-w -- " + home,
                "sudo chmod 700 -- " + home + "/.ssh",
                "sudo chmod 600 -- " + home + "/.ssh/authorized_keys",
            ]
    else:
        install_commands = ["# 客户端（本地机器）安装公钥，出现提示时输入该账户密码：",
                            "ssh-copy-id -i ~/.ssh/<你的公钥> -p " + str(entry_port) + " " + user + "@" + host]
        permission_commands = [
            "# 服务器：只修复这三个路径，属主不含组名，不递归修改整个家目录：",
            "sudo chown -- " + user + " " + home + " " + home + "/.ssh " + home + "/.ssh/authorized_keys",
            "sudo chmod go-w -- " + home,
            "sudo chmod 700 -- " + home + "/.ssh",
            "sudo chmod 600 -- " + home + "/.ssh/authorized_keys",
        ]
    step("2-account", "sudo 组非 root 账户与公钥",
         DONE if account_ok else TODO,
         account_note,
         "加固的终点是“只有非 root 账户 + 公钥”能登录。这一步先把新账户和公钥准备好，在当前已知入口上验证后再继续。",
         ["# 服务器（账户不存在时）：",
          "sudo adduser --gecos '' " + user,
          "sudo usermod -aG sudo " + user,
          "# 新用户密钥首选 Ed25519；RSA 2048–3071 仅作 RSA-SHA2 过渡，DSA/RSA<2048 不得作为管理候选：",
          "# 客户端（尚无密钥时手工生成）：ssh-keygen -t ed25519 -f ~/.ssh/<你的密钥>",
          *install_commands,
          *permission_commands,
          "# 客户端验证公钥登录与 sudo（sudo 输密码属正常）：",
          *identity_notes(identity_count),
          "ssh -S none " + identity_arguments(identity_count) + " -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o PasswordAuthentication=no -p " + str(entry_port) + " " + user + "@" + host + " 'sudo -v && echo SUDO_OK'"],
         ["重跑本脚本：本步骤应为“已完成”；账户权限异常会单独提示并给出 chmod/chown 命令"],
         ["sudo deluser --remove-home " + user + "  # 仅在决定放弃该账户时执行"])

    if options.tailnet:
        tn = ctx["tailnet"]
        if tn.get("up"):
            tn_status, tn_note = DONE, "tailscale0 已 up：节点已加入 tailnet"
        elif tn.get("present"):
            tn_status, tn_note = TODO, "tailscale0 存在但状态为 %s：tailscaled 未就绪" % (tn.get("state") or "不可读")
        else:
            tn_status, tn_note = TODO, "未发现 tailscale0：尚未加入 tailnet"
        step("2b-tailnet", "接入 Tailscale 网络（访问系统 OpenSSH）",
             tn_status, tn_note,
             "Tailscale 提供加密的私有网络，让客户端通过 tailnet 地址连接服务器的系统 OpenSSH。"
             "接入网络后仍需验证配置端口、公钥登录及 sudo；保留已演练的 VNC/串口救援通道。",
             ["# 服务器（Ubuntu/Debian，安装方式以官方当前说明为准）：",
              "sudo apt-get update && sudo apt-get install -y tailscale",
              "sudo tailscale up   # 按提示加入网络，随后通过 tailnet 地址连接系统 OpenSSH",
              "# 管理台 Machines 页对本节点禁用 key expiry（默认 180 天后节点会被登出）",
              "# 客户端（另一台已入 tailnet 的设备）：",
              "ssh -p " + str(entry_port) + " " + user + "@<本节点 tailnet 地址>   # 地址用 tailscale ip -4 查询；新端口在第 4 步再验证"],
             ["服务器：tailscale status 显示本节点；tailscale ip -4 返回 100.64.0.0/10 内的地址",
              "服务器：tailscale0 已启用（IFF_UP；TUN 的 operstate 可能显示 unknown）",
              "客户端：经 tailnet 用公钥登录成功（此时用当前/旧端口；新端口的公钥证明在第 4 步）"],
             ["sudo tailscale down    # 临时下线，保留登录状态",
              "sudo tailscale logout  # 完全退出 tailnet（之后需要重新授权）"],
             blocked_by=[] if backup_ok else ["1-backup"])

    new_listening = port in ctx["listeners"]
    disk_has_new = port in ctx["disk_ports"]
    if new_listening and disk_has_new:
        new_status, new_note = DONE, "端口 %d 正在监听且已写入磁盘配置（重启后仍生效）" % port
    elif new_listening:
        new_status, new_note = WARN, "端口 %d 正在监听但未见于磁盘配置，重启后会丢失；请按下方命令写入配置" % port
    else:
        new_status, new_note = TODO, "端口 %d 未在监听（当前 sshd 监听：%s）" % (port, ctx["listeners"] or "无")
    old_text = str(old_port) if isinstance(old_port, int) else ""
    nft_review_required = False
    if backup_ok:
        if socket_activation:
            new_commands = [
                "# 本机布局：ssh.socket 激活。新增监听端口（旧端口保留）：",
                "sudo install -d -m 755 " + SOCKET_DROPIN_DIR,
                "sudo tee " + NEWPORT_SOCKET_DROPIN + " >/dev/null <<'EOF'",
                "[Socket]",
                "ListenStream=" + str(port),
                "EOF",
                *socket_switch_commands(),
                "sudo ss -tlnp",
            ]
        else:
            new_commands = [
                "# 本机布局：传统 sshd 服务。写入端口配置（旧端口保留）：",
                "# 注意：一旦显式声明 Port，默认 22 不再隐式生效，所以现有端口与目标端口都要列出。",
                "sudo install -d -m 755 " + SSHD_CONFIG_D,
                "sudo tee " + NEWPORT_DROPIN + " >/dev/null <<'EOF'",
                *(["Port " + old_text] if old_text else []),
                "Port " + str(port),
                "EOF",
                "sudo sshd -t && sudo systemctl reload ssh.service",
                "sudo ss -tlnp",
            ]
        new_commands += ["", "# 本机防火墙（按实际检测结果选择；云安全组放行新端口需到云控制台人工完成）："]
        fw = ctx["firewall"]
        if fw["ufw"].get("active"):
            new_commands += ["sudo ufw allow " + str(port) + "/tcp comment 'stage1 新端口过渡'"]
        elif fw["nft_input"]:
            new_commands += ["# 检测到 nft input 链：不猜测链、不追加可能位于 drop 后的规则。",
                             "# 人工检查 sudo nft -a list ruleset，逐个协调 ip/ip6/inet 的所有 input 拦截链。",
                             "# 保留旧端口；以 nft 文件事务插入确实位于拒绝之前的放行，使用文件内 comment 字符串。",
                             "# 需覆盖 IPv4/IPv6，并从新端口新建公钥会话后重跑；未验证前保持阻断。"]
            if not (new_listening and ctx.get("auth") == "publickey" and ctx["connection"] and ctx["connection"]["port"] == port):
                new_status = BLOCKED
                nft_review_required = True
                new_commands = [x for x in new_commands if x.startswith("#")][-4:]
                new_note += "；nft 多链放行需人工协调并以新入口连接证明"
        else:
            new_commands += ["# 未检测到本地放行需求（input 默认 accept 或无法采集）；请以云安全组为准"]
    else:
        new_commands = ["# 被门槛阻塞：请先完成 1-backup（备份）"]
    if backup_ok and old_port is None and not socket_activation:
        new_status = BLOCKED
        new_commands = ["# 无法唯一识别旧端口；先用 --old-port 指定，确认没有旧端口则传 --old-port none。"]
    if backup_ok and not account_ok:
        new_status = BLOCKED
        new_commands = ["# 先完成 2-account：修复账户、公钥权限并验证登录，再切端口。"]
    new_undo = recovery_commands(restore_path)
    step("3-new-port", "开启新端口（旧端口保留）",
         new_status, new_note,
         "新入口必须先被证明可用，旧入口才能关闭。这里只新增监听与放行，不动旧入口。",
         new_commands,
         ["服务器：sudo ss -tlnp 应同时看到 " + str(port) + ((" 与 " + str(old_port)) if isinstance(old_port, int) else "") + " 在 sshd 进程下监听",
          "服务器：sudo sshd -t 通过；socket 激活时 systemctl show ssh.socket -p Listen 含新端口",
          "客户端：ssh -o PreferredAuthentications=publickey -p " + str(port) + " " + user + "@" + host + " true"],
         new_undo,
         blocked_by=(["1-backup"] if not backup_ok else []) + (["2-account"] if not account_ok else []) + (["--old-port"] if old_port is None and not socket_activation else []) + (["nft-input-review"] if nft_review_required else []))

    session = ctx["connection"]
    evidence = ctx.get("session_evidence") or {}
    if session and session["port"] == port and evidence.get("complete"):
        path = "经已核实的 tailnet 接口" if options.tailnet_session_confirmed else "入口接口未证实（地址段不足为证）"
        verify_status = DONE
        verify_note = "当前会话即新端口 %d 的公钥登录（%s），已核对账户、对端、会话进程及完整认证组合与密钥身份" % (port, path)
        if evidence.get("status") == C_WARN:
            verify_note += "；" + (evidence.get("detail") or "RSA 过渡密钥已确认 RSA-SHA2")
    elif session and session["port"] == port:
        verify_status = UNKNOWN
        verify_note = "当前会话在新端口 %d 上，但新会话证据未通过：%s" % (
            port, evidence.get("detail") or "认证方式或密钥身份无法证实")
        if evidence.get("hints"):
            verify_note += "；" + "；".join(evidence["hints"])
    else:
        verify_status, verify_note = TODO, "当前会话不在新端口 %d 上（或非公钥认证）" % port
    step("4-verify-new", "从新端口外部公钥登录验证（硬门槛）",
         verify_status, verify_note,
         "这是整个流程的防锁死闸门：必须从新端口、以公钥、从一个全新外部会话登录成功，才允许关闭旧端口。工具无法代替你在客户端操作，只能用“你从这个会话重跑脚本”作为证据。",
         ["# 客户端（保持旧会话不关）新开终端：",
          *identity_notes(identity_count),
          "ssh -S none " + identity_arguments(identity_count) + " -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -p " + str(port) + " " + user + "@" + host,
          "# 在新会话里执行 sudo，并在提示符确认后重跑本脚本（同一参数）：",
          continuation_command(options, old_port=old_port)],
         ["同一命令下，本步骤状态变为“已完成”（脚本核对当前会话端口与 journal 公钥证据）"],
         ["无需撤销；登录尝试是只读操作"],
         blocked_by=[] if new_listening else ["3-new-port"])

    if old_port == "none":
        no_other_ports = ctx["listeners"] == [port] and (socket_activation or not (set(ctx["disk_ports"]) - {port}))
        old_close_status = DONE if no_other_ports and verify_status == DONE else TODO
        old_close_note = "已显式声明无旧端口；仍要求唯一新监听与新公钥会话验证"
        old_close_evidence = "listeners=%s" % ctx["listeners"]
    elif old_port is None:
        old_close_status, old_close_note, old_close_evidence = BLOCKED, "无法唯一识别旧端口；请用 --old-port 指明（若无需关闭用 --old-port none）", "推断失败"
    elif old_port not in ctx["listeners"] and (socket_activation or old_port not in ctx["disk_ports"]):
        old_close_status, old_close_note, old_close_evidence = DONE, "端口 %d 已不在监听且不在磁盘配置中" % old_port, "listeners=%s" % ctx["listeners"]
    else:
        old_close_status, old_close_note, old_close_evidence = TODO, "端口 %d 仍在监听或仍在磁盘配置中" % old_port, "listeners=%s" % ctx["listeners"]

    old_close_why = "完成端口切换的最后一步：确认新入口被外部证实可用（第 4 步）之后，才移除旧入口。保持至少一条已验证会话开着直到这一步结束。"
    if options.tailnet:
        old_close_why += (" 已声明 --tailnet：如果最终只保留 tailnet 入口，公网侧的彻底关闭由 stage2 的 1b-close-public 负责；"
                          "本步仍按端口切换处理，不要在 tailnet 路径未被验证前先行切断公网。")
    if old_port == "none":
        old_close_do = ["# 已明确声明没有旧端口，无需关闭。"]
        old_close_verify = ["重跑本脚本核对唯一新端口"]
        old_close_undo = ["无需撤销"]
    elif old_port is None:
        old_close_do = ["# 旧端口未知；核对监听后，把下面模板中的端口替换为真实旧端口再执行：",
                        "# " + continuation_command(options) + " --old-port REPLACE_WITH_OLD_PORT",
                        "# 只有确认没有旧端口时才显式声明 --old-port none；脚本不会把未知自动变成 none。"]
        old_close_verify = ["重跑本脚本，本步骤应变为“已完成”或给出明确可执行命令"]
        old_close_undo = ["无需撤销：本步骤尚未执行"]
    else:
        if socket_activation:
            old_close_do = ["# 编辑 " + NEWPORT_SOCKET_DROPIN + "，先清空继承的 Listen 再只保留新端口：",
                            "systemctl cat ssh.socket | grep -n ListenStream  # 先核对主单元是否声明过其它 Listen（地址绑定/多栈），如有需一并镜像",
                            "sudo tee " + NEWPORT_SOCKET_DROPIN + " >/dev/null <<'EOF'",
                            "[Socket]",
                            "ListenStream=",
                            "ListenStream=" + str(port),
                            "EOF",
                            *socket_switch_commands(),
                            "sudo ss -tlnp",
                            "",
                            "# 防火墙与云安全组同步收口旧端口：",
                            "sudo ufw delete allow " + old_text + "/tcp 2>/dev/null || true",
                            "# 云控制台：删除旧端口 " + old_text + " 的放行规则"]
        else:
            locations = ctx["disk_ports"].get(old_port, [])
            files = sorted({location.rsplit(":", 1)[0] for location in locations})
            edit_commands = (["# 移除以下位置的旧 Port 声明，保留目标端口和其它配置：", "# " + "; ".join(locations)]
                             + ["sudoedit -- " + shlex.quote(path) for path in files])
            old_close_do = [*edit_commands, "sudo tee " + NEWPORT_DROPIN + " >/dev/null <<'EOF'",
                            "Port " + str(port),
                            "EOF",
                            "sudo sshd -t && sudo systemctl reload ssh.service",
                            "sudo ss -tlnp",
                            "sudo ufw delete allow " + old_text + "/tcp 2>/dev/null || true",
                            "# 云控制台：删除旧端口 " + old_text + " 的放行规则"]
        old_close_verify = ["sudo ss -H -ltn 'sport = :" + old_text + "'  # 命令成功且无输出才代表无 TCP 监听；失败不算通过",
                            "客户端：ssh -p " + old_text + " " + user + "@" + host + "  # 应连接失败（预期）",
                            "客户端：ssh -p " + str(port) + " " + user + "@" + host + "  # 应仍可用"]
        old_close_undo = recovery_commands(restore_path)
    blocked = []
    if old_close_status != DONE:
        if not rescue:
            blocked.append("0-rescue")
        if verify_status != DONE:
            blocked.append("4-verify-new")
        if old_port != "none":
            if not backup_ok:
                blocked.append("1-backup")
            if not account_ok:
                blocked.append("2-account")
    step("5-close-old", "关闭旧端口",
         old_close_status, old_close_note,
         old_close_why,
         old_close_do,
         old_close_verify,
         old_close_undo,
         blocked_by=blocked)
    return steps


def resolve_context(system, options):
    ctx = {}
    connection = find_connection(system)
    ctx["connection"] = connection
    addr = connection["source"] if connection else "192.0.2.1"
    laddr = connection["local"] if connection else "127.0.0.1"
    lport = connection["port"] if connection else options.port
    target_context = "user=%s,host=stage1.invalid,addr=%s,laddr=%s,lport=%d" % (options.user, addr, laddr, options.port)
    session_context = "user=%s,host=stage1.invalid,addr=%s,laddr=%s,lport=%d" % (options.user, addr, laddr, lport)
    runtime = sshd_runtime_facts(system, process_chain(system)[0]) if connection else None
    ctx["runtime"] = runtime
    query_config = (runtime or {}).get("config") or SSHD_CONFIG
    effective, session_effective = None, None
    if not runtime or runtime.get("replayable"):
        extra = (runtime or {}).get("options") or ()
        try:
            effective = sshd_effective(system, query_config, target_context, extra)
        except EvidenceError:
            effective = None
        try:
            session_effective = effective if session_context == target_context else sshd_effective(
                system, query_config, session_context, extra)
        except EvidenceError:
            session_effective = None
    ctx["effective"] = effective
    ctx["session_effective"] = session_effective
    ctx["config_files"] = sorted(set(sshd_config_files(system, query_config)))
    ctx["version"] = openssh_version(system, effective)
    version = ctx["version"].get("tuple")
    ctx["account"] = account_facts(system, options.user, effective, version)
    session_account = (ctx["account"] if session_effective == effective else
                       account_facts(system, options.user, session_effective, version))
    evidence = session_evidence(system, connection, options.user, session_effective, {
        "account": session_account, "config_files": ctx["config_files"], "version": version})
    ctx["session_evidence"] = evidence
    ctx["auth"] = evidence.get("method")
    ctx["socket"] = socket_state(system)
    ports = set(sshd_listeners(system))
    if ctx["socket"]["active"] == "active":
        # socket 激活时监听由 systemd 持有，ss 里没有 sshd 进程归属
        ports.update(ctx["socket"]["listen_ports"])
    ctx["listeners"] = sorted(ports)
    socket_on = ctx["socket"]["load"] == "loaded" and ctx["socket"]["active"] == "active"
    ctx["disk_ports"] = disk_port_directives(system, source="socket" if socket_on else "sshd")
    ctx["backup"] = backup_facts(system, options.backup_dir)
    ctx["firewall"] = firewall_summary(system)
    ctx["tailnet"] = tailnet_facts(system)
    ctx["match_blocks"] = match_blocks(system)
    valid, error = sshd_valid(system)
    ctx["sshd_valid"] = valid
    ctx["sshd_error"] = error
    ctx["legacy"], ctx["legacy_traces"] = legacy_blocking(system)
    # 旧端口推断：显式 > 当前会话 > 唯一其它监听
    if options.old_port == "none":
        ctx["old_port"] = "none"
    elif options.old_port:
        ctx["old_port"] = int(options.old_port)
    elif ctx["connection"] and ctx["connection"]["port"] != options.port:
        ctx["old_port"] = ctx["connection"]["port"]
    else:
        candidates = [p for p in ctx["listeners"] if p != options.port]
        ctx["old_port"] = candidates[0] if len(candidates) == 1 else None
    return ctx


# ---------------------------------------------------------------- 输出

def render_text(ctx, options, steps):
    print("SSH 加固只读指导（stage1-port-key.sh：切端口 / 装公钥 / 验证 sudo 用户）")
    print("本脚本只读：不修改任何配置、不代执行命令；下列操作由你（或你监督下的智能体）手工执行。")
    print("目标：新端口 %d，账户 %s，旧端口 %s" % (options.port, options.user,
          ctx["old_port"] if ctx["old_port"] else "未识别（--old-port）"))
    connection = ctx["connection"]
    if connection:
        print("当前会话：%s:%d -> %s:%d，认证=%s" % (connection["source"], connection["source_port"],
              connection["local"], connection["port"], ctx["auth"] or "未证实"))
    else:
        print("当前会话：未检测到 SSH 连接（请从真实 SSH 会话运行本脚本）")
    if options.verbose:
        print("布局：%s" % ("ssh.socket 激活" if ctx["socket"]["active"] == "active" else "传统 sshd 服务"))
    tailnet = ctx.get("tailnet", {})
    if options.verbose and tailnet.get("present"):
        state = tailnet.get("state") or "状态不可读"
        if tailnet.get("flags") is not None:
            state = ("up" if tailnet.get("up") else "未启用") + "（接口标志；operstate=" + state + "）"
        print("tailscale0：%s（通过 tailnet 地址连接系统 OpenSSH）" % state)
    elif options.tailnet and not tailnet.get("present"):
        print("tailscale0：未发现（已声明 --tailnet，请先完成 2b-tailnet）")
    completed = sum(item["status"] == DONE for item in steps)
    print("\nstage1：已完成 %d/%d 项，剩余 %d 项。" % (completed, len(steps), len(steps) - completed))
    if options.verbose:
        print("\n步骤清单：")
        for item in steps:
            print("  [%s] %s —— %s" % (STATUS_LABEL[item["status"]], item["title"], item["evidence"]))
    current = next((item for item in steps if item["status"] != DONE), None)
    if current is None:
        print("\nstage1 目标全部达成。下一步（收紧：nft 白名单 / 禁 root / 禁密码）：")
        command = continuation_command(options, script=STAGE2)
        if options.tailnet or options.allow:
            print("  " + command)
        else:
            print("  尚未声明可信来源：用 stage1 --allow CIDR（可重复）续跑后再进入 stage2。")
            print("  以下是模板，必须先替换可信来源；不会自动把当前 IP 或整个私网加入白名单：")
            print("  # " + command + " --allow REPLACE_WITH_TRUSTED_CIDR")
    else:
        print("\n当前步骤：%s（%s）" % (current["title"], STATUS_LABEL[current["status"]]))
        print("  当前依据：" + current["evidence"])
        if current["blocked_by"]:
            print("  门槛未满足：" + "；".join(current["blocked_by"]) + " —— 先完成这些步骤再回来")
        if options.verbose:
            print("  为什么：" + current["why"])
        print("  执行：")
        for line in current["do"]:
            print("    " + line if line else "")
        print("  验证：")
        for line in current["verify"]:
            print("    " + line)
        if options.verbose:
            print("  手工撤销（如需）：")
            for line in current["undo"]:
                print("    " + line)
        else:
            print("\n完整清单、原因和手工恢复命令：在原检查命令末尾加 --verbose（仅显示）。")
    if not ctx["sshd_valid"]:
        print("\n[阻断] sshd -t 失败：" + (ctx["sshd_error"] or ""))
    if ctx["match_blocks"]:
        print("[注意] 存在 Match 块，端口与认证改动可能被上下文规则覆盖，需人工复核：" + "; ".join(ctx["match_blocks"][:6]))
    if ctx.get("legacy_traces"):
        print("[信息] 旧版体系痕迹：" + "；".join(ctx["legacy_traces"][:8]))
    if ctx["legacy"]:
        print("[阻断] 旧版残留：" + "；".join(ctx["legacy"]))
    print("\n保持当前会话和救援控制台；只执行当前步骤，完成后建立新连接验证并重跑检查。")
    if options.verbose:
        print("\n常备纪律：")
        print("- 每一步只做一件事，做完重跑本脚本核对，不跳步。")
        print("- 保持当前会话不关；云安全组放行必须到云控制台人工完成。")
        print("- 本脚本永远不会替你 reboot、reload、rollback 或安装任何东西。")


def main(argv=None):
    options = parse_args(argv if argv is not None else sys.argv[1:])
    system = System()
    if not is_root():
        print("需要完整读取权限。请运行：")
        print("  sudo bash " + shlex.quote(os.environ.get("REINFORCE_SELF", SCRIPT)) + " " + " ".join(shlex.quote(a) for a in (argv if argv is not None else sys.argv[1:])))
        return 2
    try:
        ctx = resolve_context(system, options)
        steps = build_steps(system, options, ctx)
    except EvidenceError as exc:
        report = {
            "schema": 1, "script": SCRIPT, "read_only": True,
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "error": str(exc), "complete": False, "next_step": None,
        }
        if options.format == "json":
            print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        else:
            print("采集失败（证据不足）：" + str(exc))
        return 2
    complete = all(item["status"] == DONE for item in steps)
    report = {
        "schema": 1, "script": SCRIPT, "read_only": True,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "goals": {"port": options.port, "user": options.user, "old_port": ctx["old_port"],
                  "host": options.host, "tailnet": options.tailnet},
        "rescue_confirmed": options.rescue_confirmed,
        "layout": "socket" if ctx["socket"]["active"] == "active" else "service",
        "session": ctx["connection"], "session_auth": ctx["auth"],
        "session_evidence": ctx["session_evidence"], "account": ctx["account"],
        "effective": ctx["effective"], "openssh_version": ctx["version"],
        "tailnet": ctx["tailnet"],
        "listeners": ctx["listeners"], "disk_ports": sorted(ctx["disk_ports"]),
        "steps": steps, "complete": complete,
        "next_step": next((item["id"] for item in steps if item["status"] != DONE), None),
    }
    if options.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
    else:
        render_text(ctx, options, steps)
    if not ctx["sshd_valid"] or ctx["legacy"]:
        return 1
    return 0 if complete else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已中断；本脚本只读，系统未发生任何变更。", file=sys.stderr)
        sys.exit(130)
REINFORCE_STAGE1_PY
