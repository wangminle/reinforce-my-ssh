# tests/ —— 三个只读指导脚本的回归测试

## DEV-014 密钥、算法、会话与上传器回归（2026-12-08）

`test-crypto-key-strength.py` 与 `test-review-097-103-followups.py` 覆盖纯 Python 公钥/证书解析、RSA 指数与模数、SK/ML-DSA 名称、认证来源与 DAC/StrictModes、撤销/KRL、主机密钥与证书指纹配对、代理/孤立证书/缺盘覆盖判定、算法分级、结构化日志（含 DEBUG3 裸键与 `-cert-v01@openssh.com` 签名）、运行态未漂移（含 MFA 首因素时间与自定义 `-f` Include 树）、多因素和 RSA-SHA2（含 RSA CA 签发非 RSA 证书）证据，以及三脚本共享代码的文本/AST 一致性。集成用例还覆盖生效来源（系统自定义路径保护与 `AuthorizedKeysFile none`）、双公钥模板保留、前置 drop-in/Match 抢占阻断、同实例 `-f`/`-o` 用户与 root 候选语义校验先于 reload、主机密钥备份门槛和扩展重启路径。

`test-review-098-103-round2.py` 覆盖 CHK-073 复核重开项：连接进程早于重载而认证晚于重载（700/705/707/710 反例）不得判未漂移、出生前已确认成功的重载可判未漂移、未确认成功的重载保持 UNKNOWN、`Server listening` 纳入 journal 过滤；常规监听者标题 `sshd: <argv> [listener] N of A-B startups` 还原 argv 且三脚本仍采集有效策略、含空白参数不可重放；stage2 主配置缺少 Include、候选之前/之后及其他 drop-in 的 Match 覆盖、逐来源（会话、`--allow`、tailnet）用户/root 候选核对（含 8.2 旧名 `challengeresponseauthentication`）、reload 目标须 `MainPID` 等于监听进程、3-confirm 提示与 PASS/WARN/UNKNOWN 语义一致；只配置公开 `.pub` 的 HostKey 在无 agent 时覆盖不完整；stage1 系统共享公钥文件不生成 chown/chmod，以及 `publickey,publickey` 的双私钥客户端指引。

`test-review-104-108.py` 覆盖 RSA-2048 主机密钥的过渡告警及证据缺失、按参数顺序重放多个安全 `-o`、存活与已退出的认证子进程、PID 复用、不同启动周期及两种启动 ID 格式。还核对 KRL 参与冷启动时间证据但撤销结果保持未知、公钥选项引号内的 `#`、多因素日志提示和大小写归一化前的版本能力观察。

`test-upload-scripts.py` 用本地命令桩件覆盖两个上传器的 `--help`、离线 `--dry-run`、非法 `REMOTE_DIR`、本地 `sha256sum`/`shasum -a 256` 回退、单次远端合并核验、工具/SSH/SCP 失败、空或畸形摘要、摘要不一致及缺失 `--help`。上传器属于 Git 忽略的本机工作包；缺失时这些用例明确跳过，不计为通过。真实上传与三阶段真机/冷启动验收不在本地桩件范围内。

## BUG-063/064 未知拒绝与 tailnet 完整放行（2026-11-12）

`test-review-063-064.py` 新增10项：前置应用名/目的地址/来源端口拒绝不得被跳过；未知IPv6拒绝不能认证tailnet；已知不相关端口、UDP、OUT不误报；tailnet缺哪一族、来源受限、错误接口、放行在拒绝之后均不通过；正常双族完整接口放行以及受限规则后补完整放行仍可通过。完整stage0/stage2入口覆盖失败退出2与正常退出0；独立固定种子模型生成2000个带地址族/接口/来源/判决的规则表，按首条匹配核对每个pass仍保留tailnet且拒绝公网。

修复前10项中出现12个预期失败（含子用例），修复后全通过。旧 BUG-062 测试不再把“仅IPv4 tailnet放行 + 双族拒绝”断言为pass；混合来源正向夹具补完整IPv6接口放行。完整套件197项总计：190通过、7因本机缺Linux原生依赖跳过，0失败/错误。三脚本bash -n通过；ShellCheck未安装。未上传服务器，不替代真实外部连接与冷启动验收。

## BUG-061/062 UFW 端口范围与地址族回归（2026-11-12）

`test-review-061-062.py` 覆盖：覆盖目标端口的范围/列表/全端口/`LIMIT` 放行不得被漏判；声明来源的范围放行与范围拒绝仍是有效证据；不相关端口、UDP、`OUT`/`FWD` 不误报；应用名/目的地址/来源端口等无法解释的规则不能证明白名单；仅 IPv4 或仅 IPv6 的拒绝不能通过，失败详情指明缺失地址族；stage2 `ufw_public_verdict` 同样按两族判定；stage0/stage2 完整入口复现用例退出码非 0、`complete=false`；固定种子随机规则表按 UFW 首条匹配模型（最坏情况默认允许入站）校验所有 pass/关闭判定都真实成立；`ufw_rules` 与 `allowlist_assessment` 的 AST 在两脚本间不得漂移。原有 UFW 夹具按真实 UFW 输出补充了 `(v6)` 拒绝行（IPv6 启用时 `ufw deny` 会同时写入两族）。

## BUG-057～060 安全证据与入口回归（2026-11-02）

`test-review-057-060.py` 新增16项回归（含参数化反例）：否定端口/来源、UDP、单族拒绝、未挂接链/forward 链、带状态/标志限制的拒绝、跨链拼接、命名集合、否定其它端口的宽泛放行；正向覆盖双栈 inet、policy drop 及分离的 ip/ip6 基链。完整 stage0/stage2 复现不得返回完成；认证多阶段及 `any` 不通过单公钥目标；socket 归属核对端口和地址，账户安装/接入沿用正确入口。两份自包含防火墙实现以 AST 比较防止漂移。

原混合地址测试夹具已修正：IPv4/IPv6 来源按 `ip saddr` / `ip6 saddr` 分规则输出，不再把 IPv6 放进 `ip saddr`。真实 nft 用例在独立用户/网络命名空间加载规则并读取内核 JSON，验证合法规则通过，否定端口、UDP、仅 IPv4 拒绝不误报。修复后 Debian WSL 完整159项全部通过，无跳过；bash -n、ShellCheck warning 与差异门禁通过。未操作宿主防火墙或远端，不替代真实整机与外部连接验收。

## 当前步骤聚焦输出（2026-11-02）

stage1/stage2 默认隐藏已完成步骤的逐项清单及大段手工恢复程序，原命令加 `--verbose` 可查看。`test-text-output.py` 新增3项回归：以新端口验证完成、只剩关闭22端口的 socket 激活场景，确认默认和详细模式的当前执行/验证命令完全一致、保护检查未被缩减；确认实际阻断、Match 风险与当前证据仍可见；确认两种显示模式的 JSON 步骤、下一步、完成状态和完整恢复程序一致。本轮 Debian WSL 完整143项全部通过，无跳过；两份修改脚本的 bash -n 与 ShellCheck warning 级检查通过。未连接或上传远端，不代表新的服务器部署验收。

## 服务恢复与缺失单元回归（2026-10-31）

`test-service-recovery.py` 现有 12 项测试：协调 service/socket 切换、危险 KillMode/SendSIGHUP/停止钩子拒绝、查询或 sshd 校验失败不停止服务、失败即停止并输出人工建议、传统模式恢复、两条 stage1 指导入口、恢复文件改动前的保护检查，以及加载器启用状态恢复。故障矩阵覆盖 sshd 校验、daemon-reload、stop/start、传统模式 reload 和 service/socket 运行态检查；断言失败命令是最后一次调用，两个阶段均不执行自动重试。真实 shell 执行备份命令，覆盖空 stdout 的缺失单元、真实 systemctl 的 not-found、bus 错误及无效状态；失败不得写完成标记。`ssh-service-program.txt` 是两脚本共同生成的手工切换程序参考，回归要求逐字一致。

在有 systemd 的 Linux/WSL 中，可显式执行 `sudo python3 tests/verify-systemd-switch.py`。此检查不纳入默认套件，需要 root、systemctl 和 busctl；只创建随机命名的 `codex-ssh-test-*` 临时回环 socket/service。它先复现活跃服务持有监听 fd 时旧命令被拒，再验证新命令保留已有 TCP 会话、新连接成功、危险 KillMode 拒绝及启动失败后立即停止。调用记录须证明启动仅尝试一次，没有执行输出中的建议；随后由夹具模拟操作员另行决定修正配置并再次手工运行。结束时核对临时单元已移除。sshd 校验在此夹具中替换为成功，服务为 fork TCP 夹具；不能把结果表述为真实 OpenSSH 登录或整机重启验收。

生成的手工命令依赖 busctl 读取停止钩子的明确空数组，因为 systemctl show 即使 --all 也可能不输出空数组。只读指导脚本本身不执行该程序，不增加 busctl 到只读命令白名单。

## 默认回归入口

```bash
python3 tests/run-tests.py
```

完整测试请在 Linux/WSL 中运行，需要 Bash、Python 3、nftables、util-linux 的 `unshare` 和可查询的 systemd（缺失单元真实查询用例）；nft 测试使用非特权用户/网络命名空间，不需要改动主机规则。ShellCheck 作为独立静态检查运行。

测试数量及本轮通过、失败、跳过数量以实际运行结果为准。主体通过内存桩件验证；新增的 shell 测试只在临时目录内使用假命令执行备份，验证目录引用与失败停止，不修改系统配置；另在用户/网络命名空间内用真实 nft 检查生成规则语法。主体测试方式：通过 `tests/guide-support.py` 提取三个脚本内嵌的 Python 实现，并把 `System` 替换为内存桩件（`StubSystem`），因此文件系统、`ss`/`sshd`/`nft`/`systemctl`/`journalctl` 全部为预置输出。Windows 上若 `bash` 是 WSL 转发桩，套件内 `bash -n` 会失败，需改用 Git Bash；依赖 `unshare` 的隔离测试在 Windows 上跳过。

命名约定：仓库内脚本与辅助文件统一使用连字符风格（如 `stage0-check.sh`、`run-tests.py`，不使用空格或下划线分隔）。由于 `unittest` 的发现机制拒绝非标识符文件名（`VALID_MODULE_NAME`），`run-tests.py` 按路径用 `importlib` 显式加载 `test-*.py`，`test-guides.py` 同样以模块名导入 `guide-support`。

## 覆盖范围

- **脚本完整性**：三个脚本 `bash -n` 通过；heredoc 内嵌边界唯一且完整。
- **只读保证**：命令白名单按实际参数形式断言（`nft -j list` 仍检查完整动词、`sshd` 仅 `-t/-T`、`ufw` 仅 `status`、`systemctl` 仅查询子命令），并实测一遍完整探测流程，断言所有被执行命令都未越过白名单；源码级扫描禁止 `shell=True`/`os.system`/可写 systemctl 子命令。
- **解析**：`SSH_CONNECTION`（含非法值报错）、journal 用户/对端地址与端口/进程链公钥证据匹配（本地端点取自 `SSH_CONNECTION`）、`ss -tlnpH` 的 sshd 归属与 `(Stream)` 后缀、socket `Listen` 解析、账户/公钥权限、nft `-j` 单元素集合折叠。
- **白名单判定**：nft 通过 / 无来源限制 / 缺默认拒绝 / 来源超出声明 / ufw 变体 五条路径。
- **stage1 步骤**：初始态与门槛（`1-backup`、`0-rescue`、`4-verify-new`）、监听但未持久化（warn）、新端口公钥会话满足硬门槛、**密码会话不满足硬门槛**、`--old-port none`。
- **混合白名单**：Tailscale + 云内网 + 指定公网（IPv4/IPv6）可完成最终确认与重启复验；缺失声明来源/接口、拒绝前置、额外公网来源、缺默认拒绝不能通过；覆盖 UFW 等效路径、续跑参数和真实 nft prefix JSON。stage0 同步验证全部声明来源。
- **stage2 步骤**：前置阻塞、来源不在白名单的硬阻断、全部达成但未重启、跨重启复验完成、禁用密码前必须有已验证公钥会话。
- **stage0 定位**：进行中 / 待跨重启验证 / 已通过跨重启验证三种位置、旧版待确认事务阻断（退出码 1）、非 root 与已声明目标未达成（退出码 2）、未声明目标且采集完成（退出码 0）、公钥认证未启用不能标为已验证、JSON 结构。
- **Tailscale 拓扑**：`tailscale0` 的 IFF_UP 检测（含 `operstate=unknown`）、IPv4/IPv6 地址识别；`--tailnet` 下的接口放行判定（`iifname tailscale0 accept` + 默认拒绝）、缺少接口时的目标不达标、缺少 tailnet 接口时 stage2 前置阻塞、stage1 仅在声明时增加接入步骤。
- **socket 激活与规则顺序**：`ss` 中归属 systemd 的监听不被当作“无监听”；UFW 宽泛 ALLOW 与 tailnet→deny 的顺序按首条匹配判定；续跑命令保留 `--tailnet`。
- **参数与输出**：非法端口/root 账户/缺失 `--allow`/端口冲突被拒；严格 CIDR 规范化；JSON 报告可序列化且退出码正确。

## BUG-065~071 回归

`test-review-065-071.py` 覆盖：多条 nft input 基链须全部证实（另一链默认 drop/显式拦截使白名单 fail，无关放行链不拦截）、重叠/相邻 `--allow` 折叠与 nft 超网/`range` 来源解析、stage2 UFW `prepend` 命令、缺少 `nft` 的纯 UFW 主机评估、stage0 位置对 Tailscale 接入/备份/Match 块的约束与续跑旗标、`boot_id` 采集、stage2 回退 stage1 命令保留 `--allow`/`--tailnet-session-confirmed`、`Port`/`Match` 大小写与 `sudo ss` 提示。附加 input 链若含 `return`/jump 等无法解释条件（包括 iptables-nft 管理的 Tailscale `ts-input`），按设计保守判为未证实并需人工复核，这是有意的误拒方向。

## BUG-072/073 回归

`test-review-072.py` 覆盖：OpenSSH 的 `Match=User ...`、`match=all` 等号写法与 `Match ...` 同样计入 Match 块风险，stage0 不得据此报告 `verified`；stage1 `3-new-port` 的 `ss -tlnp` 验证提示必须带 `sudo`。

## BUG-074~077 回归

`test-review-074-077.py` 覆盖：nft 集合或列表中混入端口区间（如 `tcp dport { 80, 60000-65000 }`）或未知来源元素时，`literal_values` 整体返回空而不得静默丢弃并跳过规则或放行；stage0 缺 `--port` 时定位保持 `goals-undeclared` 且返回退出码 2（不再误标 `verified`/`stage1-done`）；stage2 `loader_facts` 对 `inactive`/`disabled` 专用加载器返回 `fail`（并先以 `LoadState` 排除缺失的 `nftables.service`）；stage0/stage2 的 `sshd -T -C` 携带 `laddr`/`lport` 以兼容 `Match LocalAddress`/`LocalPort`。

## BUG-078~080 回归

`test-review-078-080.py` 覆盖：UFW 文本看起来完整时，额外可解释的 nft `input` 基链（默认 drop 或显式拦截目标端口）不得判白名单 `pass`，stage0/stage2 入口不得 `verified`/complete；纯 UFW 主机的空 nft 与仅含 iptables-nft jump 的链仍可通过；`Include`/`Include=` 额外文件中的 Match/Port 计入扫描，stage0 不得据此 `verified`，stage1 `5-close-old` 在磁盘仍声明旧端口时保持 todo；stage1 生成的监听提示为 `sudo ss -tlnp`，不再 `grep sshd`。

## BUG-081 回归

`test-review-081.py` 覆盖：双族声明来源下，额外 nft `input` 基链为 `policy drop` 且没有可解释的目标端口规则（完全无规则，或仅有 `ct state established,related` 放行）时，白名单必须为 `fail`，不得因没有“可解释规则”退化为 `unknown`；UFW 文本通过时同样不得放行，stage0 不得 `verified`（退出码 2），stage2 `1-allowlist` 保持 todo。默认放行且与目标端口无关的链仍为 `unknown`，不构成拦截证据。修复前 6 项测试含 10 个子项失败（`pass`/`done`/`verified`），修复后全部通过。

## 京东云反馈回归

`test-safety-regressions.py` 覆盖非 root 的 EACCES、不可见监听、host key 权限不足、公钥认证假阳性、危险权限和错误属主、完整备份门槛、未知旧端口、主配置旧 Port 清理、定时器 active/enabled 组合、UFW/nft 过渡规则收口及自定义路径引用。生成的备份命令通过临时目录内的假命令实际执行，验证成功和失败退出；生成的混合 IPv4/IPv6/Tailscale 规则通过真实 `nft -c` 检查，运行在独立用户/网络命名空间。

## 边界

桩件测试证明的是脚本的判定与只读契约，**不替代真实服务器验收**：真实整机迁移、外部连接成功/失败、跨重启持久化仍需在可销毁环境按 `plans/DESIGN-v2.md` 的验收边界执行（台账 CHK-001、BUG-016 范围）。


## 续跑与救援回归（BUG-031、035～041）

`test-followup-regressions.py` 覆盖旧端口未知续跑不变成 none、显式 none 不能跳过已有监听、补录参数完整保留、stage2 衔接的来源与救援声明、stage0 裸 ListenStream/公钥读取证据/退出码、三个脚本的根目录别名拒绝。

恢复程序参考为 `recovery-program.txt`，同时内嵌在 stage1/2，两份内容必须逐字一致；测试在临时目录和独立用户/网络命名空间中使用真实 cp/nft 执行“原表存在”和“原表不存在”两种恢复，断言新增工具文件及表被清理、原有项恢复、无关文件及表保留。sshd、systemctl 和 ufw 仍为假命令，不能替代真实监听、认证和整机重启验收。备份不完整时测试确认程序在删除文件前停止。


## 全量复核修复回归（2026-10-31）

新增复核覆盖 UFW verbose 的 IN 解析及 OUT/FWD 排除、CGNAT 非 tailnet 来源硬阻断、nft 过渡链人工协调、Port 行尾注释、SSH 主配置及加载器变更后的重启候选证据、stage0 缺来源的注释模板与救援声明边界。只读执行层以 mock 验证 `nft -j flush ruleset`、`ss -K`、`journalctl --rotate` 在创建子进程前被拒绝，不实际执行破坏命令。

重启验收用例必须区分“文件早于启动”的候选证据与 `--reboot-confirmed` 的实际冷启动外部验证声明；tailnet 入口用例不得仅凭 CGNAT 地址或接口存在自动通过。新增声明不能作为真实验证的替代品。

本机 macOS 缺少 `unshare`、nft 和 systemctl 时，Linux 隔离用例不能完成验收。报告须分别记录通过、失败、错误、跳过及依赖，不能把依赖缺失计为通过；当前本地结果和未闭环的原生检查见 `plans/checkpoints/2026-10-31-review-fixes.md`。真实 nft 原子重装、失败保留旧表、专用加载器状态恢复和整机冷启动仍须在相应隔离 Linux 环境或可销毁机器上验收。


本轮结果：macOS 133 项（130 通过、3 跳过）；隔离 Linux 133 项（132 通过、1 个真实 systemd 总线子项跳过）。原子 nft 替换已在独立命名空间实测通过；`python3 tests/verify-nft-transaction.py` 可复验首装、来源更新、失败留旧表及无关表保留。它不会在宿主网络命名空间执行 nft；缺依赖退出 2。

BUG-053～055 修复新增接口限定来源假阳性、早期加载单元与启动事务、`enabled-runtime` 持久链接清理回归。2026-10-31 Windows/Git Bash 结果为 136 项中 131 项通过、5 项平台跳过；其中 `systemd-analyze` 启动事务用例未在本机执行，不能据此宣称完成真实冷启动验证。

后续 TST-016 已修复启动排序夹具：补 basic/sysinit/multi-user 的关键依赖边、shutdown/local-fs 的默认依赖设置，以及 socket 和加载器的 wants 安装链接；从 multi-user.target 展开完整事务。旧图必须报告涉及加载器的 ordering cycle（Wants 任务被删除时 verify 可能返回 0），新图要求返回 0 且无排序环。只在临时目录内运行 systemd-analyze verify，不启动宿主服务，不调用 daemon-reload。修复后 Debian WSL 完整套件 136 项全部通过，无跳过；ShellCheck/bash -n 与差异检查通过，仍不等于真实冷启动验收。

BUG-054/056 后续新增 4 项测试，完整套件为 140 项：数值/未知 iif 标量、集合、区间与否定条件，不能充当来源、tailnet 或全局拒绝证据；另用真实 nft 用户/网络命名空间输出的 JSON 复验接口约束。启用恢复用例在两份完整恢复程序中结合实际文件复制及 `systemctl --root` 验证 enabled/enabled-runtime/static 与 multi-user/sysinit/custom 三种安装目标，共 18 个组合，检查精确链接集合和 is-enabled 结果。systemctl 只操作临时根目录，SSH、nft 和 daemon-reload 仍为桩件，不涉及宿主服务。回退到修复前链接逻辑时，12 个 enabled/static 子项均失败；修复后 Debian WSL 140 项全部通过，无跳过。
