# SSH 加固只读指导设计（v2）

面向 Ubuntu/Debian 的 SSH 加固工具。**本版定位为分步指导（guidance），不是执行器（executor）**：工具只读地检查现状、判断流程位置、打印下一步的手工命令与验证方法；所有系统变更由操作员本人（或其监督下的智能体）手工执行。

## 1. 铁律与设计动机

工具对系统**零写入**：不修改 SSH/nft/systemd 配置，不写状态文件，不安装 systemd 定时器，不代执行任何命令，不存在任何形式的自动回滚。恢复永远依赖操作员在流程早期手工创建的备份，且恢复命令同样由人执行。

本版是对 v1"自动执行 + 事务 + 定时回滚"体系的直接回应：2026-10-27 京东云真实节点发生失联事故（[[BUG-016]]，根因未查明；VNC 亦不可用；本地复现同族缺陷 [[BUG-015]]——初次回滚在复验前删除策略文件，恢复失败即停止 SSH 接入且回滚入口无法重试）。事故结论是：在只有 SSH 一条活路的机器上，把判断外包给定时器和自动回滚，任何未建模的故障都会把"保护"变成"自我锁死"。v1 全部脚本冻结在 `legacy/`，仅作取证与远端旧事务对照，禁止使用。

结构性对比：

| | v1（legacy/） | v2（本版） |
| --- | --- | --- |
| 修改系统 | 事务化自动 apply/rollback | 从不修改 |
| 失败处理 | 定时器无人值守自动回滚、失败即停 SSH | 停在原地，打印手工恢复命令 |
| 状态 | /var/lib 状态文件 + 摘要 | 无状态文件；每次只读探测推断 |
| 防失联 | 依赖"旧会话应保留"假设 | 硬门槛：新入口必须被外部实测证明后才允许关旧入口 |
| 救援通道 | 配置里一行 `RESCUE_CONFIRMED=yes` 声明 | 必须真实演练，`--rescue-confirmed` 只是记录该事实 |

## 2. 三个脚本

| 入口 | 职责 |
| --- | --- |
| `stage0-check.sh` | 只读现状检查与流程定位：会话事实、监听/服务、sshd 有效配置、账户与公钥、nft/UFW、备份、旧版痕迹、重启证据；对照声明的目标（`--port/--user/--allow/--closed-port`）输出所处位置与下一步该跑哪个脚本 |
| `stage1-port-key.sh` | 指导：切端口（开新端口→外部验证→关旧端口）、切密钥（sudo 组非 root 账户 + 公钥）、验证 sudo 用户 |
| `stage2-lockdown.sh` | 指导：nft 来源白名单、禁 root/禁密码/禁键盘交互、最终确认清单、重启后复验；`--tailnet` 时叠加接口与声明 CIDR 放行，拒绝白名单外来源 |

三个脚本各自自包含（bash 包装 + 内嵌 Python heredoc），只依赖 Bash、Python 3 与系统自带的 `ss`/`sshd`/`nft`/`ufw`/`systemctl`/`journalctl`。需要完整读取权限（`sudo`）；非 root 运行会降级并打印 sudo 命令（退出码 2）。

## 3. 只读契约（代码级保证）

- 命令白名单按完整参数形式验证：`ss -tlnpH`、账户查询、`sshd -t/-T`、`nft list`/`nft -j list`、`ufw status` 及指定只读的 `systemctl`/`journalctl` 查询。`nft -j` 不能绕过动词检查；`ss -K`、`journalctl --rotate` 等变更形式在执行层直接抛错，不创建子进程。
- 文件系统访问全部经 `System` 抽象（read/exists/is_dir/list_dir/stat/mtime），便于审计与桩件测试。
- 测试套件断言：完整跑一遍探测流程后，所有被执行的命令均在白名单内；源码扫描禁止 `shell=True`、`os.system` 与可写 systemctl 子命令。

## 4. 状态推断（无状态文件）

不写任何状态，位置由只读证据及明确记录的人工验收事实共同判断；人工声明不能替代实际验证：

| 信号 | 来源 |
| --- | --- |
| 会话事实（来源、端口、认证方式） | `SSH_CONNECTION`（含 sudo 后的祖先进程 environ 恢复）识别本地地址/端口；journal 日志不含本地端点，取证按本 boot 内的认证用户、对端地址与端口、认证进程归属于会话进程链（含 `sshd-auth`）及时间窗口匹配 Accepted/Partial 记录 |
| 监听 | `ss -tlnpH` 的 sshd 归属 + `systemctl show ssh.socket -p Listen`（`(Stream)` 后缀解析） |
| 持久化配置 | `/etc/ssh/sshd_config(.d)` 的 Port 指令、`ssh.socket.d` 的 ListenStream |
| 有效认证策略 | `sshd -T -C user=...,addr=...` 上下文（Match 块单独警告，不自动解释） |
| 防火墙 | `nft -j list ruleset` 的指导级摘要（dport/saddr 字面量）+ `ufw status verbose` |
| 账户与公钥 | `id`/`getent` + authorized_keys 数量与权限 |
| 备份 | 约定目录（可用 `--backup-dir` 指定），必须有配置副本、服务/防火墙快照（工具缺失需显式记录）、可选目录的副本或缺省记录，以及成功后才写入的 `backup-complete` |
| 旧版残留 | `/var/lib/reinforce-my-ssh`、旧受管文件、`reinforce-my-ssh-*.timer` |
| 重启候选证据 | `/proc/stat` btime 与 SSH 主配置、drop-in、白名单文件、实际加载器 unit/drop-in 等相关文件的 mtime 比较；采集失败不认定通过 |

推断不确定时输出"无法证实"并给出补齐手段（`--old-port`、`--user`、`--port`），绝不猜测。

## 5. 硬门槛（防锁死设计）

每个步骤带 `blocked_by`；门槛未满足时只打印被阻塞状态与原因，不给可执行命令：

1. **救援通道演练**（`--rescue-confirmed`）：真实登录一次 VNC/串口后才可声明；没有它，关旧端口与禁用密码的步骤保持阻塞。
2. **手工全量备份**：无备份不开放"开新端口"及其后步骤。
3. **新入口外部证明**：第 4 步要求"从新端口、公钥、全新外部会话"重跑脚本；脚本以当前会话端口 + journal 公钥证据判定。密码会话不算通过（[[BUG-015]]、事故的直接教训）。
4. **白名单来源自检**：stage2 应用白名单前检查当前会话来源是否在 `--allow` 内；不在且没有实际核实入口的 `--tailnet-session-confirmed` 声明则硬阻断。`100.64.0.0/10` 或 Tailscale IPv6 地址范围只提供候选信息，不能证明报文来自 `tailscale0`。声明只记录操作员已核实本次会话从该接口进入 sshd 的事实，不能由智能体据地址自行补上。
5. **禁用密码前置**：必须已有新端口公钥会话验证通过。
6. **重启持久化**：文件 mtime 比较只产生候选证据。完整通过还需要相关文件均可采集、当前启动晚于其修改、运行态全部达标，以及实际冷启动后完成白名单内成功/外部拒绝的新连接验证，再用 `--reboot-confirmed` 记录该事实。仅运行态变更不修改文件 mtime，脚本无法自动识别；任何后续运行态改动后须撤销旧声明，重新冷启动并验证，不能把人工声明当作持续监测保证。

### 5.1 Tailscale 拓扑（可选）

管理通路是否经过 tailnet 不改变加固目标，只改变"白名单写什么、新入口用什么证据、最终还暴露什么"。三个脚本都接受 `--tailnet`；不声明时行为与默认流程完全一致。

| 场景 | 白名单 | 新入口证据 | 终态 |
| --- | --- | --- | --- |
| 不入 tailnet | `--allow` 来源 CIDR | 该端口上的公钥会话重跑 stage1 | 公网端口仅白名单可达 |
| 加入 tailnet | `iifname "tailscale0" accept` 加全部 `--allow` 云内网/指定公网来源 | 经 tailnet 到 **sshd** 的新端口公钥会话，并分别验证声明来源 | `1b-close-public` 拒绝白名单外来源；未声明 CIDR 时才只留 tailnet |
| tailnet + DERP | 同上 | 同上 | 443/tcp、3478/udp 属独立规则域，不并入 SSH 白名单 |

只读检测读取 `/sys/class/net/tailscale0`：存在且 `flags` 的 IFF_UP 位为 1 即视为可用（TUN 的 `operstate` 常为 `unknown`，只在读不到 flags 时回退）。地址识别同时覆盖 `100.64.0.0/10` 与 `fd7a:115c:a1e0::/48`。只读检测不调用 `tailscale` CLI，聚焦网络接口状态。接口 up 与候选地址只反映拓扑，当前会话是否真正经该接口进入由操作员核实，必要时显式声明 `--tailnet-session-confirmed`。

**混合白名单**：云服务商内网只保留用户明确声明的可信来源 IP/CIDR，不从私网属性或当前连接自动推导信任。`--tailnet` 与重复 `--allow` 为并集；规则生成、最终确认和重启续跑都保留该并集。每个声明来源必须有放行证据，不能仅凭 tailnet 放行即判定达标。混合模式不再提示仅绑定 tailnet，也不要求指定公网来源连接失败。

**使用方式与证据边界**：Tailscale 提供私有网络，用户通过 tailnet 地址及配置端口使用服务器的系统 OpenSSH。接口启用不代表 SSH 登录已经验证；stage1 第4步仍须通过 journal 确认当前新端口公钥会话。缺少证据时只提示核对系统 SSH 日志与新连接，不猜测其它认证服务。`--tailnet` 只改变指导内容，不写任何系统状态。界面优先显示接口标志所指示的 up/未启用，同时保留原始 operstate；TUN 的 unknown 不单独作为网络故障提示。

## 6. 输出约定

安全证据补充（BUG-057～060）：nft 摘要保留链身份、hook、协议、地址族及条件是否可解释；只在同一有效 input 基链内按顺序证明某地址族的放行和默认拒绝，再核对 IPv4/IPv6 均成立。无法解释的条件、命名集合及链跳转保守保持未通过，不能退化为无条件规则；单族拒绝不得代替另一族。公网关闭判定共用该取证路径。无密码公钥目标接受显式 `AuthenticationMethods` 备选链，且每条链的必需因素均为 `publickey`（含 `publickey,publickey`）；`any` 与含密码、键盘交互或未评估机制的链不作为等价证据，stage2 保留当前合规多公钥组合。systemd 监听以 active `ssh.socket` 的 Listen 端点关联，避免误纳其它服务。账户/接入命令优先使用明确旧端口，其次当前 SSH 会话端口，否则使用声明的目标端口。

文本模式面向人：stage1/stage2 默认显示完成数量和当前步骤的依据、执行、验证；当前操作中的保护检查不省略，实际阻断与 Match/旧版风险仍显示。加 `--verbose` 展开完整步骤清单（已完成/未完成/被门槛阻塞）、原因及手工撤销程序；该参数只控制显示，不改变判定或执行命令。stage0 保留现状审计输出。JSON 模式不受 `--verbose` 影响，始终保留完整步骤、门槛及恢复内容，面向智能体：

```json
{
  "schema": 1, "script": "stage1-port-key.sh", "read_only": true, "time": "...",
  "goals": {"port": 62207, "user": "deploy", "old_port": 22, "host": "..."},
  "rescue_confirmed": true,
  "session": {"source": "...", "port": 62207}, "session_auth": "publickey",
  "steps": [{"id": "3-new-port", "title": "...", "status": "todo", "evidence": "...",
             "why": "...", "do": ["..."], "verify": ["..."], "undo": ["..."],
             "blocked_by": ["1-backup"]}],
  "complete": false, "next_step": "3-new-port"
}
```

退出码：`0` 已声明目标全部达成（stage0 未声明目标时表示采集完成）；`1` 阻断性异常（旧版待确认事务/恢复定时器残留、sshd 配置损坏）；`2` 参数错误、步骤未完成（含白名单来源阻断）、证据不足或需要 sudo；`130` 中断。

## 7. 智能体执行契约

智能体（如 Claude）可以按 JSON 驱动执行，但必须遵守：

1. 只执行 `blocked_by` 为空的步骤的 `do` 命令；被阻塞时先完成被依赖的步骤；
2. 每个步骤执行后重跑同一脚本核对状态，再进入下一步；不跳步、不合并步骤；
3. `0-rescue`、当前会话的 tailnet 入口及冷启动验收，只能依据实际验证记录对应声明；智能体不得代为声称，也不能在续跑命令中自动制造已完成事实；
4. 云安全组/云控制台的放行与删除只能由操作员完成（脚本不模拟）；
5. 任何验证失败：停止推进，输出 `undo` 手工恢复命令清单，交由操作员执行；不存在自动回滚。

可选后续（待办）：`run.sh` 交互式执行器（逐步确认、逐步复核、无定时器）。当前先以"人工执行 + 智能体按 JSON 执行"为主。

## 8. 分发与旧版处置

部署只包含三个指导脚本 + Python 3；`legacy/` 与 `tests/` 不随部署分发。远端曾部署的旧版（OPS-015/016/019 记录了 md5）在本地 `legacy/` 与台账中保留取证；aliyun-1 的旧 `~/ssh-apply` 已按用户要求于 2026-10-27 整体删除（OPS-024），其他机器上遗留的旧目录不由上传器更新或删除。上传器位于本地忽略的 `working-scripts/`，不随克隆分发。本地上传器 `working-scripts/upload-ssh-guides-to-aliyun-1.sh` 与 `upload-ssh-guides-to-jdcloud-1.sh` 只把三个脚本上传到远端 `~/ssh-guides`，严格校验 `REMOTE_DIR`，本地以 `sha256sum` 或 `shasum -a 256` 计算 SHA-256，上传后以单次远端 SSH 合并完成 `sha256sum` 预检、逐文件核对与三个 `--help` 自检；任一失败不得报告成功。`--dry-run` 不调用 SSH/SCP。上传不等于部署，实际执行仍需按机器逐个授权（台账 DEV-013、DEV-014）。

## 9. 验证范围与验收边界

- 回归（桩件、隔离 shell 与 nft 语法）：`python3 tests/run-tests.py`，测试数量和结果以本次实际输出为准（解析、判定、门槛、退出码、只读契约、Tailscale 拓扑、socket 激活与防火墙规则顺序）。隔离 shell/nft 需在 Linux/WSL 运行。
- 未闭环（不得省略）：在可销毁整机上完成真实迁移与故障注入——外部连接成功/失败、白名单外来源拒绝、救援通道真实可用、跨重启复验；京东云节点的远端根因与旧事务处置（[[BUG-016]]、[[CHK-013]]）。桩件测试不替代整机验收。

## 剩余路径复核修复（2026-10-30）

后续 2026-10-31：BUG-037 的服务切换与 BUG-047 的缺失单元备份已完成本地修复。恢复写文件前先验证会话保护条件，daemon-reload 后再次验证；要求 KillMode=process、SendSIGHUP=no 且停止钩子为空，手工程序以 busctl 读取 D-Bus 明确数组。socket 与主进程协同切换，任何一步失败立即停止，只输出状态检查和人工恢复建议；不在失败分支继续执行查询、启动、停止或回滚，不清理备份，后续执行由操作员决定。备份的 not-found 必须来自成功的 LoadState 查询，不能把空 stdout 当成缺失。验证细节与局限见 [修复记录](checkpoints/2026-10-31-service-recovery-fixes.md)。

设计复核补充（[[CHK-027]]）：首轮生成的手工程序曾在失败后自动再尝试 start，与第 7 节失败停止原则不一致。[[ADJ-015]] 已完成调整：失败分支不调用系统命令，只提供独立的人工建议。只读指导脚本本身仍不执行这些变更命令，执行权始终属于操作员；此说明不放宽原有设计原则。

- stage0 端口解析支持裸数字及 IPv4/IPv6 端点；socket drop-in 全部经 System 读取，桩件能覆盖 stage1 实际生成内容。公钥读失败和确认空文件分开判定。
- stage1 所有续跑与阶段衔接共用参数拼接；旧端口未知时省略该声明并保持阻断，显式 none 也不能绕过其它监听或新会话验证。stage1 的可选重复 --allow 仅用于明确声明并传给 stage2，不推导信任范围。
- 手工备份新增 nftables.d、ufw、nft JSON、原 sshguard 表/缺省记录、socket 活跃及 nftables 启用状态。旧快照缺少这些事实时应重做，不手工伪造完成标记。
- 撤销与救援生成同一份自包含 Python 程序，仅供操作员从救援通道手工执行。先验证备份和 nft 替换事务，再还原文件；指定工具文件原来不存在则移除，原来存在则恢复。仅替换 inet sshguard 和删除本流程新增的带标记过渡规则，不 flush ruleset；原 UFW active 时重载备份配置，不 stop nftables.service。最后校验 sshd、重载 systemd 并恢复监听/认证配置，须另做外部连接验证。
- tests/recovery-program.txt 是恢复程序的测试参考，部署脚本已内嵌完整副本，不依赖该文件。测试验证两处内嵌内容一致，并在临时文件系统及独立用户/网络命名空间中实际执行文件恢复和 nft 事务；sshd/systemctl/ufw 为假命令，不冒充真实整机恢复。


## 2026-10-31 全量复核修复

- **UFW 方向**：支持 verbose 动作列的 `IN`；无方向兼容已有输入。`OUT`/`FWD` 不能充当 input 放行或拒绝证据。
- **UFW 范围与地址族（BUG-061/062）**：共用 `ufw_rules` 按行序解析；`80,62000:63000/tcp`、`62000:63000`、`Anywhere`/`Anywhere/tcp` 等覆盖目标端口的规则与单端口规则一并判定，`LIMIT` 视为放行，UDP 与不覆盖的范围忽略。应用名、目的地址限定、来源端口等无法解释且可能涉及目标端口的规则，无论放行或拒绝，均保守阻止白名单完成；未知拒绝既不能证明关闭，也不能被消去后用后续放行证明可达。公网入口函数遇到无法解释的相关规则保留未知。白名单通过要求 IPv4 与 IPv6 各自有 `Anywhere` 拒绝；`1b` 公网入口关闭同样要求两族均被拒绝，仅一族有证据为未知。
- **nft 过渡规则**：stage1 不再选择第一个 input 链，不生成可能丢失注释定界符、追加在旧 drop 后或漏过其它 family/链的过渡写命令。检测到 nft input 链而新入口尚未证明时保持阻断，要求人工协调完整规则域并从新端口公钥会话复验。
- **专用加载器**：stage2 生成仅替换 `inet sshguard` 的单次事务（table 声明、delete table、完整重建），重复装载不会追加在旧 drop 后；事务失败保留旧表。不修改或启用全局 `nftables.service`，不调用全局 `flush ruleset`。专用 `ssh-allowlist.service` 只加载独立白名单文件；运行中重载由操作员显式执行，不能以 `enable --now` 冒充 active oneshot 的重载。
- **备份与恢复**：覆盖专用加载器 unit/drop-in、存在/缺省记录以及 active/enabled 状态。恢复先验证备份完整性，再分别处理磁盘配置、定向 nft 表及开机状态，失败即停止；旧备份缺这些事实时重新创建，不补造快照或完成标记。稳态备份不等于加固前基线。未知加载器 drop-in 须先人工协调；原 active 加载器无法安全重现时以未完成退出，保留独立人工恢复建议，不盲目执行未知 ExecStart。
- **阶段衔接与声明**：stage0 无来源时只打印含 `REPLACE_WITH_TRUSTED_CIDR` 的注释模板；未演练救援时只提示如何核实后补 `--rescue-confirmed`，不自动代填。`Port` 解析允许行尾注释，socket 目录采集失败不使指导进程崩溃；重启比较所需时间或目录采集失败时证据为未知。

实现及本地验证记录见 [全量复核修复检查点](checkpoints/2026-10-31-review-fixes.md)。ADJ-012～014 的远端加载器故障、实际备份、WebTerminal/VPC 需求和外部连通性验收仍待执行；未连接、更新或验证真实服务器，不将这些事项标成完成。

## 2026-11-12 UFW 取证补全（BUG-063/064）

- 两个入口的 UFW 解析与白名单判定保持 AST 一致。明确不相关的端口/UDP/出站与转发仍可排除；其它无法解释的相关规则一律要求人工核对，包含出现在末尾的未知规则，避免宣称已完整理解规则集。
- `--tailnet` 使用 IPv4/IPv6 独立的完整接口放行证据；每族须有无来源限制的 `tailscale0` allow，且未被前置拒绝遮挡。受限地址、单主机或 CIDR 的接口放行不能证明整个 tailnet；后面补充有效的完整接口放行可以补齐证据。
- 缺失证据的详情明确显示 `tailscale0 IPv4` 或 `tailscale0 IPv6`。双族拒绝要求保留；不新增隐式单栈豁免，也不把当前公钥会话当作其它入口可达的证明。
- 默认保持保守判定：可能误拒复杂但合法的规则集，操作员应通过人工核对处理；脚本只读，不自动改防火墙或恢复服务。具体用例及验证结果见 [修复记录](checkpoints/2026-11-12-ufw-063-064-fixes.md)。

## 2026-11-16 复核修复（BUG-065～073）

- **nft 多基链（BUG-065）**：数据包须通过全部已挂接 input 基链，因此每条链都必须能证实目标端口行为；任一链默认 drop、显式拦截或条件无法解释即 fail，与目标端口无关且默认放行的链不构成拦截。含 `return`/jump 或由 iptables-nft 管理的附加链（如 Tailscale `ts-input`）会被保守判为未证实并需人工复核；这是有意的误拒方向，不放宽为“忽略其它链”。
- **来源折叠与 nft 合并（BUG-066）**：三入口解析 `--allow` 时按地址族折叠重叠/相邻网段；判定前再次折叠声明网段，并把 nft 输出的超网前缀与来源 `range` 展开为 CIDR 比较；端口区间仍保持不可解释。
- **UFW 前置插入（BUG-067）**：stage2 生成 `ufw prepend`（ufw >= 0.36）而不是数值 `insert 1`，使 IPv6/双栈放行规则位于拒绝之前。
- **stage0 降级（BUG-068）**：nft 不可采集时仍继续 UFW 采集与判定；仅当 UFW 非 active 时记为采集缺口。无 active UFW 时 nft 仍是唯一证据来源。
- **定位与续跑（BUG-069/070）**：stage1 完成纳入已声明的 Tailscale 接入与完整备份；Match 块使位置停在 `match-review`；stage0 续跑命令携带三个确认旗标并引用路径；stage2 回退 stage1 的命令保留全部 `--allow`、`--tailnet` 与确认旗标。
- **OpenSSH 解析与验证提示（BUG-071/072/073）**：`Port`/`Match` 按大小写不敏感解析并允许 `keyword=value`；`Match=...` 与 `Match ...` 等价计入 Match 风险；stage1 的监听验证提示统一加 `sudo`。
- **2026-11-17 复核补充（BUG-074～077）**：nft 集合或列表中任一元素不可解析时整体判定不可解释，避免混入端口区间（如 `{ 80, 60000-65000 }`）或未知来源元素时静默丢弃并误判 `pass`；stage0 必须具备 `--port` 与非 root 目标用户才进行阶段推进，缺 `--port` 时定位为 `goals-undeclared` 且声明其他目标时退出 2；stage2 `loader_facts` 先核对 `nftables.service` 的 `LoadState` 并用 `run_allow_fail` 区分专用加载器 `inactive`/`disabled`（`fail`）与查询异常（`unknown`）；stage0/stage2 的 `sshd -T -C` 携带 `laddr`/`lport`。
- **2026-11-17 复核补充（BUG-078～080）**：UFW 文本通过后仍核对可解释的额外 nft input 基链（无法解释的 iptables-nft jump 链在 UFW 路径视为透明，空 nft 仍保留 UFW pass）；三入口跟随 `sshd_config` 的 `Include`/`Include=`（含 glob）以免漏检 Match/Port；stage1 监听提示改为 `sudo ss -tlnp`，不再 `grep sshd`。
- **2026-11-17 复核补充（BUG-081）**：附加 input 基链为 `policy drop` 且没有可解释的目标端口规则（完全无规则，或仅有 established/回环放行）时，判定必须为 `fail`，不能因没有可解释规则退化为 `unknown` 而在 UFW 路径放行；默认放行且与目标端口无关的链仍为 `unknown`，不构成拦截证据。
- **验证**：`python3 tests/run-tests.py` 247 项中 240 通过、7 项因本机缺 Linux 原生依赖跳过，0 失败；三脚本 `bash -n`、`check` 门禁与 `git diff --check` 通过。`ufw prepend`、真实多链 nft 与 `sudo ss` 仍未在真实 Linux 服务器实测，不替代整机验收。


## 2026-12-07 密钥等级、算法与会话证据（DEV-014）

- 三脚本共用文本一致的有界读取、公钥/证书解析、认证来源、版本、运行实例、结构化 journal 和会话组合实现。生产检查器不调用 `ssh-keygen`，不执行 `AuthorizedKeysCommand`/`AuthorizedPrincipalsCommand`；授权命令只作为覆盖缺口记录。
- `AuthorizedKeysFile` 默认双文件、自定义路径及版本适用的 glob 均按目标用户展开。除 StrictModes 属主/写位外，还模拟目标用户 DAC 的目录穿越与文件读取。`command=`、`restrict`、`no-pty`、过期、撤销、仅 CA 或无法解析的条目不能冒充无限制管理候选；每条密钥等级与当前可用状态分别保存。
- `sshd -T -C` 统一返回小写指令名到 `list[str]` 的映射，保留多行值。只读白名单允许结构化 journal，并按原顺序逐项校验、重放最多 64 个安全 `-o`，拒绝 `-E`、授权命令、HostKey 加载及非查询参数。运行态推导 RSA-SHA2 必须绑定当前启动、会话进程、账户、对端地址与端口及密钥指纹，并满足启动参数可重放（监听者重写后的 `sshd: <argv> [listener] ...` 标题可还原）且**连接进程出生时**生效的已确认成功加载代次晚于全部配置文件的未漂移判据；出生之后的 reload、配置修改和认证时间不能反向证明旧连接策略，未确认成功的 reload 记 `UNKNOWN`。
- `AuthenticationMethods` 的逗号表示连续因素、空格表示备选链。只有显式且全部因素均为 `publickey` 的链可作为合规无密码目标；双公钥须证明使用不同密钥。stage2 保留当前合规组合，检测主配置缺少候选 Include、主配置或词典序更早 drop-in 的首胜冲突，以及候选之前或之后任意来源的 Match 覆盖；手工候选命令先 `sshd -t` 和逐来源（当前会话、`--allow` 代表地址、tailnet）用户/root 的 `sshd -T -C`，成功后才对 `MainPID` 等于本次监听进程的服务单元 reload，失败或绑定不上不 reload 并按 undo 撤回。`3-confirm` 允许 PASS/WARN 继续，FAIL 或必需项 UNKNOWN 阻断，且只核对当前会话所属的同一 sshd 实例。
- 密钥与算法按 `FAIL → 必需 UNKNOWN → WARN → PASS` 汇总；`WARN` 可完成，硬失败和必要证据缺失不可完成。默认 `RequiredRSASize=1024` 本身不构成失败；提高阈值前同时核查用户、host-based 和服务器 RSA HostKey。PQ KEX、AEAD 与签名策略分别展示，不将 RSA 密钥位数误当作会话 KEX 证据。
- stage1 备份新增 `/etc/ssh/ssh_host_*` 公私钥与证书（或缺省记录），恢复程序逐项还原；旧备份缺该状态时须重做。`reboot_facts` 同时纳入已生效且实际存在的 HostKey、HostCertificate、认证文件、CA 与 RevokedKeys 路径。可读 KRL 的修改时间也参与复验，静态撤销状态保持 UNKNOWN。真实主机轮换仍须人工 `sshd -t/-T`、保留需兼容的旧密钥、带外核对指纹并建立全新连接。
- 本地回归证明桩件逻辑与只读契约，不替代 Ubuntu 20.04/22.04/24.04、Debian 11/12/13 的真实版本矩阵、外部连接与冷启动验收。上传器路径与 SHA-256 流程使用本地假命令测试，未因此执行真实上传。
