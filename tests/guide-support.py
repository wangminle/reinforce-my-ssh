"""仅供测试：提取三个指导脚本的内嵌实现并提供只读桩件；不属于部署文件。

约定与脚本本身一致：每个脚本的 Python 实现位于唯一的 heredoc 边界内，
测试直接 exec 该段源码为模块，并把 System 替换为 StubSystem，
从而在不接触真实系统的前提下验证探测、判定与输出逻辑。
"""
from pathlib import Path
import json
import ipaddress
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
MARKERS = {
    "stage0-check.sh": "REINFORCE_STAGE0_PY",
    "stage1-port-key.sh": "REINFORCE_STAGE1_PY",
    "stage2-lockdown.sh": "REINFORCE_STAGE2_PY",
}
_CACHE = {}


def script_source(name):
    return (ROOT / name).read_text(encoding="utf-8")


def load_script(name):
    """按 heredoc 边界提取内嵌 Python 并加载为模块。"""
    if name in _CACHE:
        return _CACHE[name]
    marker = MARKERS[name]
    text = script_source(name)
    prefix = 'exec python3 - "$@" <<\'%s\'\n' % marker
    suffix = marker + "\n"
    if text.count(prefix) != 1 or not text.endswith(suffix):
        raise ValueError(name + " 的内嵌边界不完整")
    source = text.split(prefix, 1)[1][:-len(suffix)]
    module = types.ModuleType("guide_%s" % name.replace("-", "_").replace(".", "_"))
    module.__file__ = str(ROOT / name)
    sys.modules[module.__name__] = module
    exec(compile(source, str(ROOT / name), "exec"), module.__dict__)
    module.SOURCE = source
    _CACHE[name] = module
    return module


class StubSystem:
    """只读桩件：命令按最长前缀匹配给出预置输出，文件系统全部内存化。

    文件读取先按完整路径匹配，再按以 / 结尾的目录前缀匹配；其它前缀一律不匹配，
    避免 authorized_keys 之类的路径碰撞到 authorized_keys2。有界读取按 utf-8 字节数模拟上限。
    """

    def __init__(self):
        self.calls = []
        self.canned = {}
        self.reads = {}
        self.dirs = {}
        self.files = set()
        self.mtimes = {}
        self.stats = {}
        self.realpaths = {}
        self.sizes = {}    # 覆盖有界读取报告的字节数，用于模拟超限
        self.special = set()  # 非普通文件路径：有界读取拒绝

    def can(self, prefix, stdout="", returncode=0, stderr=""):
        self.canned[prefix] = types.SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)
        if prefix == "journalctl" and hasattr(self, "auth_journal"):
            del self.auth_journal
        return self

    def run_allow_fail(self, *args):
        self.calls.append(list(args))
        key = " ".join(str(a) for a in args)
        if hasattr(self, "_mod"):
            allowed = self._mod.READ_ONLY_COMMANDS
            if args[0] not in allowed:
                raise self._mod.EvidenceError("桩件拒绝非白名单命令：" + args[0])
            subs = allowed[args[0]]
            if subs is not None and (len(args) < 2 or args[1] not in subs):
                raise self._mod.EvidenceError("桩件拒绝非白名单子命令：" + " ".join(args[:2]))
            # 参数级校验沿用被测脚本自己的白名单实现，桩件不另写一套规则。
            if hasattr(self._mod, "validate_read_only_command"):
                self._mod.validate_read_only_command(args)
        # 最长前缀优先：用例可用更具体的命令前缀覆盖 make_stub 的通用输出。
        matches = [(len(prefix), result) for prefix, result in self.canned.items() if key.startswith(prefix)]
        if not matches:
            raise self._mod.EvidenceError("桩件未预置命令输出：" + key)
        return max(matches, key=lambda item: item[0])[1]

    def run(self, *args):
        result = self.run_allow_fail(*args)
        if result.returncode != 0:
            raise self._mod.EvidenceError("%s 退出码 %d" % (args[0], result.returncode))
        return result.stdout

    def lookup(self, path):
        if path in self.reads:
            return self.reads[path]
        prefixes = [prefix for prefix in self.reads if prefix.endswith("/") and path.startswith(prefix)]
        if not prefixes:
            raise self._mod.EvidenceError("桩件无法读取 " + path)
        return self.reads[max(prefixes, key=len)]

    def read(self, path):
        return self.lookup(path)

    def read_bounded(self, path, limit=1048576):
        if path in self.special:
            raise self._mod.EvidenceError("不是普通文件：" + path)
        text = self.lookup(path)
        size = self.sizes.get(path, len(text.encode("utf-8")))
        if size > limit:
            raise self._mod.EvidenceError("文件超过读取上限（%d 字节）：%s" % (limit, path))
        return text, {"size": size}

    def exists(self, path):
        return path in self.files

    def is_dir(self, path):
        return path in self.dirs

    def list_dir(self, path):
        if path in self.dirs:
            return sorted(self.dirs[path])
        raise self._mod.EvidenceError("桩件无目录 " + path)

    def stat(self, path):
        if path in self.stats:
            return self.stats[path]
        raise self._mod.EvidenceError("桩件无属性 " + path)

    def realpath(self, path):
        return self.realpaths.get(path, path)

    def mtime(self, path):
        return self.mtimes.get(path)

    def touch_dir(self, path, names):
        self.dirs[path] = list(names)
        return self

    def touch_file(self, path):
        self.files.add(path)
        return self

    def set_read(self, prefix, value):
        self.reads[prefix] = value
        return self

    def set_stat(self, path, mode, uid, gid=0):
        self.stats[path] = types.SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)
        return self


def bind_stub(module, stub):
    stub._mod = module
    return stub


def packet_nft(rules):
    """渲染 nft -j 输出；rules 元素形如 (verdict, dport, saddr, ct[, iif[, negate]])。"""
    items = [{"table": {"family": "inet", "name": "sshguard"}},
             {"chain": {"family": "inet", "table": "sshguard", "name": "ssh_allow", "hook": "input", "policy": "accept"}}]
    for rule in rules:
        verdict, dport, saddr, ct = rule[:4]
        iif = rule[4] if len(rule) > 4 else None
        negate = bool(rule[5]) if len(rule) > 5 else False
        expr = []
        if ct:
            expr.append({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": {"set": list(ct)}}})
        if iif:
            expr.append({"match": {"op": "!=" if negate else "==",
                                   "left": {"meta": {"key": "iifname"}}, "right": iif}})
        if dport is not None:
            expr.append({"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": dport}})
        # 真实 nft 不允许把 IPv6 字面量塞进 ip saddr；混合来源须按族拆成两条规则。
        groups = {}
        for address in saddr or []:
            groups.setdefault(ipaddress.ip_network(address).version, []).append(address)
        for version, addresses in (groups.items() if groups else [(None, [])]):
            body = list(expr)
            if addresses:
                body.append({"match": {"op": "==", "left": {"payload": {
                    "protocol": "ip" if version == 4 else "ip6", "field": "saddr"}},
                    "right": {"set": addresses}}})
            body.append({verdict: None})
            items.append({"rule": {"family": "inet", "table": "sshguard", "chain": "ssh_allow", "expr": body}})
    return json.dumps({"nftables": items})


# ---------------------------------------------------------------- 会话取证夹具

BOOT_ID = "0f0e0d0c-0b0a-0908-0706-050403020100"
MONITOR_PID, LISTENER_PID = 4242, 31337


def proc_status(pid, name, ppid):
    return "Name:\t%s\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t%d\nNgid:\t0\nPid:\t%d\nPPid:\t%d\n" % (name, pid, pid, ppid)


def proc_stat(pid, name, ppid, start_seconds):
    """`/proc/<pid>/stat`：第 22 字段 starttime 以时钟滴答计（桩件按 100 Hz），相对 btime 起算。"""
    fields = ["%d" % pid, "(%s)" % name, "S", "%d" % ppid] + ["0"] * 17 + ["%d" % (start_seconds * 100)]
    return " ".join(fields) + "\n"


def install_session(system, btime, *, session_name="sshd", listener=True, unprivileged=False):
    """安装进程链：python3 ← bash ← sudo ← bash ← sshd 会话进程 ←（可选）sshd 监听者。

    监听者启动于 btime+600，会话进程启动于 btime+700；`/proc/` 前缀兜底提供 SSH_CONNECTION。
    """
    chain = [(100, "python3", 200, 705), (200, "bash", 300, 704), (300, "sudo", 400, 703), (400, "bash", MONITOR_PID, 701)]
    chain.append((MONITOR_PID, session_name, LISTENER_PID if listener else 1, 700))
    if unprivileged:
        # 9.8 之前的会话进程：shell 的父进程是非特权 sshd，其上是 monitor。
        chain[3] = (400, "bash", 4241, 701)
        chain.append((4241, "sshd", MONITOR_PID, 702))
    if listener:
        chain.append((LISTENER_PID, "sshd", 1, 600))
        system.set_read("/proc/%d/cmdline" % LISTENER_PID, "/usr/sbin/sshd\0-D\0")
    else:
        system.set_read("/proc/%d/cmdline" % MONITOR_PID, "/usr/sbin/sshd\0-i\0")
    for pid, name, ppid, started in chain:
        system.set_read("/proc/%d/status" % pid, proc_status(pid, name, ppid))
        system.set_read("/proc/%d/stat" % pid, proc_stat(pid, name, ppid, started))
    # process_chain 从 /proc/self 起算，self 即链首的 python3 进程。
    system.set_read("/proc/self/status", proc_status(100, "python3", 200))
    system.set_read("/proc/self/stat", proc_stat(100, "python3", 200, 705))
    return system


def journal_json(records, boot_id=BOOT_ID):
    """渲染 journalctl -o json 输出；元素为 (时间戳秒, pid, 消息) 或完整字典。"""
    lines = []
    for record in records:
        if not isinstance(record, dict):
            stamp, pid, message = record
            record = {"__REALTIME_TIMESTAMP": "%d" % round(stamp * 1000000), "_PID": str(pid), "MESSAGE": message}
        item = {"_BOOT_ID": boot_id, "SYSLOG_IDENTIFIER": "sshd", "__MONOTONIC_TIMESTAMP": "0"}
        item.update(record)
        lines.append(json.dumps(item))
    return "".join(line + "\n" for line in lines)


def accepted_message(method, source, detail=""):
    return "Accepted %s for fenix from %s port 54321 ssh2%s" % (method, source, ": " + detail if detail else "")
