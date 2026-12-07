# RSA 传闻影响评估调查报告与 SSH 密钥等级检查整改设计（含 WBS）

- 初稿 2026-12-05，实施与验证更新 2026-12-08。
- 提交 `1f98d9f`（Build1191）的本地实现已覆盖 `BUG-097` 至 `BUG-108` 的报告场景；两个上传器位于 `.gitignore` 的 `working-scripts/`，按设计不入库。macOS 与隔离 Debian 13 回归、OpenSSH 10.0 本地真实会话取证和两个上传器的隔离传输已验证，详细结果见第 4.7 节。目标服务器三阶段全链路、整机冷启动和实际目标上传仍待验收，`DEV-014` 进行中。
- 关联台账 `CHK-060` 至 `CHK-076`、`BUG-097` 至 `BUG-108`、`DOC-026` 至 `DOC-033`、`DEV-014`。
- 适用范围：[stage0-check.sh](../stage0-check.sh)、[stage1-port-key.sh](../stage1-port-key.sh)、[stage2-lockdown.sh](../stage2-lockdown.sh)、`working-scripts/upload-ssh-guides-to-*.sh`、`tests/`
- 设计约束：遵守 [DESIGN-v2.md](DESIGN-v2.md) 的只读零写入契约和防锁死门槛。

---

## 核心结论摘要

1. 截至 2026-12-05，公开证据不足以认定通用 RSA-2048 已被攻破。RSA-896 GPU 分解纪录是独立的经典计算结果。Anthropic 公开的格密码研究对现行 ML-KEM、ML-DSA 参数没有给出实用攻击。
2. RSA-1024 和 DSA 应退出 SSH 认证。现有 RSA-2048 可以用 RSA-SHA2 过渡，新增用户密钥优先选 Ed25519。
3. 本次 RSA 事件未发现对指导脚本的直接代码影响。`HEAD a62b6e2` 基线的主要缺口在于认证来源、密钥等级、算法策略、会话验收以及两个上传器使用 `md5sum`；当前工作区已完成三脚本与本地上传器（SHA-256 + 路径校验 + 单次远端合并核验）的实现和本地桩件回归，真实上传与真机会话验收仍待办。
4. 任何收紧步骤都应先以全新外部连接验证替代入口、保留救援会话，并在变更后重新建立连接。`RequiredRSASize` 还会筛除服务器自身过短的 RSA 主机密钥，建议提高阈值前要同时检查用户认证和主机密钥。

---

## 一、2026 年底“RSA 被破解”事件调查报告

### 1.1 传闻与技术事实对照

| 传闻说法 | 已核实的公开证据 | 工程决策 |
| --- | --- | --- |
| “RSA-2048 已被 AI 攻破” | 截至 2026-12-05，未见通用 RSA-2048 已被分解的公开可核验证据。12 月 2 日美国联合声明给出整体风险判断，未公布具体 RSA 攻击结果。 | RSA-2048 可以用 RSA-SHA2 过渡，按计划迁移。 |
| “AI 大幅降低了大整数分解成本” | 2026-09-19，Stephen A. Weis 报告在 Claude 辅助下将 CADO-NFS 移植到 GPU，分解 RSA-896 用时约 10 个日历日，累计约 30 GPU 年。作者称该工作没有显著改善 GNFS 的运行时间标度。 | 将该数字用于描述一次已报告的实测。更大模数所需资源取决于外推模型和硬件，报告不将其换算为 GPU 年。 |
| “RSA-1024 仍可长期使用” | Weis 据 RSA-896 结果评估，数据中心级 GPU 集群可能触及 RSA-1024 的成本范围。此处的公开实测针对 RSA-896。 | 淘汰用户、CA 和主机使用的弱 RSA 密钥，先验证替代密钥。 |
| “Anthropic 攻破了后量子密码” | 2026-11-30 公开四篇论文。其中的量子渐近结果适用于某些结构格问题。CIRG 估计，即使在有利假设下，`2^1000` 次量子操作仍远低于现有方法针对最小 ML-KEM、ML-DSA 标准参数集的成本。 | 继续推进后量子混合密钥交换与算法迁移。 |

### 1.2 本项目范围内 SSH 的密码学职责

- **用户认证和服务器身份**使用 RSA、Ed25519 或 ECDSA 等签名。`ssh-rsa` 公钥格式可配合 `rsa-sha2-256` 或 `rsa-sha2-512` 签名。身份密钥失陷的直接风险包括冒充和主动中间人攻击。 [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332)
- **密钥交换（KEX）**决定会话密钥。后量子混合 KEX 可应对“先截获、后解密”的长期风险。增加 RSA 签名密钥位数不会改变会话采用的 KEX。 [OpenSSH 发布说明](https://www.openssh.org/releasenotes.html#10.0)
- **会话流量**由协商出的对称套件保护。AEAD（如 `chacha20-poly1305@openssh.com`、`aes256-gcm@openssh.com`）自带完整性校验。非 AEAD 套件另行协商 MAC。 [OpenSSH 10.6p2 默认算法表](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/myproposal.h#L65-L84)

### 1.3 本地仓库现状与影响面核查（`HEAD a62b6e2` 基线缺口与当前实现边界）

- 以下缺口记录基于提交 `a62b6e2` 的实施前基线（原引用行号对应 `a62b6e2` 快照）；当前工作区已在 `1f98d9f` 提交三脚本与测试实现，并同步升级本地 `working-scripts/` 两个上传器至 SHA-256（该目录按 `.gitignore` 不入库）；真机会话与真实上传验收仍待办。
- 三个指导脚本读取系统状态并输出手工指导。它们不实现密码学原语，也不生成或保存密钥。本次 RSA 事件未发现直接代码影响。`CHK-061` 核查了本机九个生效别名的 Ed25519 身份配置和非 root 用户，远端实际使用的身份密钥和协商结果仍待验证。 [本地检查台账](../task-list.md)
- 基线版三个 `account_facts` 只读取默认 `.ssh/authorized_keys` 并统计非空、非注释行；畸形、受限及弱密钥会进入行数统计，root 检查器未模拟目标用户 DAC，且旧 `StubSystem.read` 前缀匹配会与 `.ssh/authorized_keys2` 冲突。
- 基线版 stage0 和 stage2 的 `keep` 丢弃了 KEX、Ciphers、MACs、签名算法和 HostKey 等字段，两处 `sshd_effective` 返回结构不一致，stage1 缺少生效认证来源采集；旧白名单锁死 `journalctl -o cat` 与 `sshd -f/-C`。
- 基线版 `session_auth` 仅按文本匹配账户与来源端口，未绑定进程链、完整认证组合、运行态未漂移与密钥指纹；默认 `LogLevel INFO` 也仅记录 `RSA` 标签而非具体签名算法。
- 基线版两个上传器用 `md5sum` 比对且多次串行 SSH、未限制 `REMOTE_DIR` 字符；工作区已升级为 SHA-256、`REMOTE_DIR` 白名单与单次远端合并核验并通过本地桩件回归（位于 Git 忽略的 `working-scripts/`，干净克隆中不会出现）。 [部署边界](DESIGN-v2.md#8-分发与旧版处置) · [上传器测试](../tests/test-upload-scripts.py)
- 基线版 stage2 `2-auth` 硬编码单值 `AuthenticationMethods publickey` 且未按 `Include` 顺序核对前置抢占，也未在 reload 前校验用户/root 候选语义；`1-backup` 未归档 `/etc/ssh/ssh_host_*`，`reboot_facts` 未追踪主机密钥/证书、CA 与撤销文件。

### 1.4 推荐加固等级与防锁死边界

| 对象 | 推荐基线 | 兼容与迁移 |
| --- | --- | --- |
| 用户密钥和 CA | 新增用户密钥首选 Ed25519，淘汰 DSA 和 RSA 小于 2048 位 | RSA 2048–3071 位可用 RSA-SHA2 过渡，等级为 `legacy`。条目强度与是否可登录分别判断。 |
| 主机密钥 | 优先提供 Ed25519，可与合规 RSA 并存 | 以实际加载及客户端信任情况为准，显式列出需要保留的主机密钥。 |
| `RequiredRSASize` | 确认兼容后可设 `2048`，更高阈值按目标评估 | 上游 9.1 引入，默认 `1024`。审核用户认证、启用的 host-based 认证和服务器自身 RSA HostKey，再验证候选配置。 |
| RSA 签名 | 迁移至 RSA-SHA2，淘汰 SHA-1 的 `ssh-rsa` 签名 | 上游 8.8 起默认禁用 `ssh-rsa` 签名。保留对应的 RSA-SHA2 裸密钥及证书签名算法。 |
| KEX | 具备条件时优先采用后量子混合 KEX | 上游 `sntrup761x25519-sha512@openssh.com` 在 8.5 可用、8.9 进入默认列表、9.0 成为默认首选。`mlkem768x25519-sha256` 在 9.9 进入默认列表、10.0 成为默认首选。以实际构建、有效配置和新连接证据为准。 |
| Ciphers / MACs | 优先 AEAD，淘汰明确弱项 | MAC 严重度取决于是否允许非 AEAD 回退，详细判定见第 4.3 节。 |

维持现有救援入口，先补齐替代身份和主机密钥，再完成第 4.5 节的会话验证。`20-hardening.conf` 默认模板保留最小通用认证设置。若需提高 RSA 阈值或修改算法策略，按目标发行版和候选配置分别核验。

### 1.5 参考来源

- [Stephen A. Weis 的 RSA-896 分解记录](https://saweis.net/posts/rsa-896.html)
- [CIRG 对 Anthropic 格密码研究的初步评估](https://cirg.org/statements/1/) · [Trail of Bits 技术问答](https://blog.trailofbits.com/2026/12/01/answering-your-questions-about-anthropics-lattice-cryptography-results/) · [英国 NCSC 声明](https://www.ncsc.gov.uk/sites/default/files/2026-12/NCSC-statement-on-recent-post-quantum-cryptography-research_0.pdf)
- [美国 ONCD、NSA、CISA 联合声明](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [OpenSSH 发布说明](https://www.openssh.org/releasenotes.html) · [sshd_config(5)](https://man.openbsd.org/sshd_config) · [sshd(8)](https://man.openbsd.org/sshd)

---

## 二、后续优化密钥等级与算法检查的整改设计

### 2.1 设计原则与架构约束

1. 指导脚本对目标系统零写入。绝不为了验证“候选配置”而在磁盘落临时文件调用 `sshd -t/-T`：脚本侧只做基于当前有效配置与 `Include` 优先级的静态推演，真正的落盘后 `sshd -t` 与 `sshd -T -C` 校验放在输出给操作员的手工 `do` 命令（位于 `reload` 之前）。会话证据每次重新采集，禁止执行配置中的授权命令。受控扩展只读命令白名单：`journalctl` 增加 `-o json` 以提取 `_PID`、`_BOOT_ID`、`SYSLOG_IDENTIFIER` 与时间戳；`sshd -T` 仅允许 `-f`、`-C` 及经安全白名单校验的只读 `-o Keyword=Value`（严禁透传 `-E` 等写文件或守护进程标志，遇到不可安全重放的启动参数时运行态一致性记 `UNKNOWN`）；OpenSSH 版本结合只读包/二进制元数据与 `sshd -T` 指令能力判定，版本未知时按保守分支/`UNKNOWN` 处理。
2. 保留独立脚本和可替换的文件采集层。用纯 Python 解析公钥，生产检查器不新增 `ssh-keygen` 子进程依赖。离线测试可用 `ssh-keygen` 生成或核验夹具。
3. 把 `tests/test-guides.py` 的 `AAAATEST` 换成有效的测试公钥；旧占位串作为畸形样例，不能通过强密钥门槛。同步升级 `tests/guide-support.py` 的 `StubSystem`：补齐有界非阻塞读取接口，并将 `StubSystem.read` 的前缀匹配收敛至显式目录前缀（如 `/proc/`），防止 `.ssh/authorized_keys` 桩件误匹配 `.ssh/authorized_keys2`。 [现有夹具](../tests/test-guides.py#L71) · [桩件读取实现](../tests/guide-support.py#L83-L87)
4. 统一三脚本的 `sshd_effective` 签名与返回结构（指令名小写归一化，按行聚合为 `list[str]`），为共用的密钥解析、配置与认证来源取证、账户事实和会话验证增加 AST 一致性断言；只在 stage0 和 stage2 使用的策略评估保持两处一致。 [既有 AST 测试](../tests/test-review-057-060.py) · [共享实现回归](../tests/test-review-061-062.py)

### 2.2 模块设计

#### 模块 A：公钥解析与强度评估

- 跳过空行及 `#` 注释。通过 `System` 采集层限制单行 8 KiB、单文件 1 MiB、每个来源 4096 个条目，并对本次采集的路径数和总读取字节数设上限。以非阻塞方式（`O_RDONLY | O_NONBLOCK`，不设 `O_NOFOLLOW` 以兼容指向合规普通文件的符号链接）打开，再用同一描述符 `fstat` 核对 `S_ISREG` 和实际读取量，防止在检查前阻塞于 FIFO/设备节点，也防止路径替换或文件增长使预检失效。超限或拒读记为覆盖不完整，保留已核验的条目和严重度。
- 按 OpenSSH 词法切分前导选项，处理双引号内空格、逗号和转义。识别 `cert-authority`、`expiry-time=`、`from=`、`principals=` 以及限制交互管理会话的 `command=`、`restrict`、`no-pty` 选项。严格校验 base64、外层算法与内部 wire 类型、字段长度和结构，确认无多余尾字节。支持 Ed25519、ECDSA nistp256/384/521、对应的 FIDO/U2F 安全密钥类型（解析裸密钥尾部的 `string application` 字段及对应证书扩展）、RSA、DSA 和已知证书类型。ML-DSA/Ed25519 按目标版本识别历史名称和正式名称。支持的密钥类型以第 4.1 节为准。
- 对 RSA 同时校验公开指数 `e` 与模数 `n` 均为规范最小正数 `mpint` 编码（无负号位与冗余前导零），要求 `e >= 3` 且为奇数，再用 `n` 的实际有效位数分级；不满足 `e` 或编码规范的 RSA 记为 `unknown`。DSA 和 RSA 小于 2048 位为 `critical`，RSA 2048–3071 位为 `legacy`，RSA 至少 3072 位及已识别的合规非 RSA 密钥为 `strong`。畸形、未知类型、未解析的变体或超限输入为 `unknown`，不能用于证明可登录。
- 证书分别记录底层公钥、签名 CA、证书签名算法、有效期和 principals。证书授权按第 4.2 节判断。OpenSSH 的证书指纹取自底层公钥，可与 `ssh-keygen -lf` 和日志对照。同一底层公钥可拥有多张证书，若证书序列号重复，仅凭公钥指纹、CA 指纹与序列号无法唯一识别。确需核对具体证书时，用能绑定到本次认证的证据核对完整证书编码的 SHA-256 摘要，或使用足以唯一对应的服务器记录。无法区分时记 `UNKNOWN`。 [OpenSSH 指纹实现](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/sshkey.c#L858-L879) · [指纹计算](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/sshkey.c#L976-L1004)
- `key_summary` 保留各等级数量、`has_critical_keys`、`has_legacy_keys`、`has_unknown_keys`、`coverage_complete`、无限制管理候选计数和必要明细。每条将密钥自身等级与当前上下文可用状态分开记录：`expiry-time` 已过期、被可求值 `RevokedKeys` 撤销或不被生效 `PubkeyAcceptedAlgorithms` / `RequiredRSASize` 接受的条目记为已拒绝；仅含 `cert-authority` 或带 `command=`、`restrict`、`no-pty`、未核实 `from=` 的条目单列为 CA/受限/待确认，不能单独充当无限制交互管理公钥候选。文本和 JSON 输出限于类型、位数、角色、指纹、状态及必要选项标志，禁止输出公钥 blob、私钥和条目注释，证书 ID 等自由文本也不直接输出。

#### 模块 B：认证来源、配置及主机密钥采集

- 三脚本共用按目标用户和连接上下文调用 `sshd -T -C` 的 `sshd_effective` 取证入口（同时按需覆盖 `root` 上下文并保持采集失败 fail-closed）。至少采集 `PubkeyAuthentication`、`AuthenticationMethods`、`AuthorizedKeysFile`、`AuthorizedKeysCommand` 及其运行用户、`TrustedUserCAKeys`、`AuthorizedPrincipalsFile`、`AuthorizedPrincipalsCommand` 及其运行用户、`RevokedKeys`、`StrictModes`、`FingerprintHash` 和目标版本可用的 `RequiredRSASize`、`PubkeyAcceptedAlgorithms`（兼容 `PubkeyAcceptedKeyTypes`）、`CASignatureAlgorithms`。stage1 在 `2-account` 检查现有入口，同时识别新端口上下文可能改变的授权规则，在 `4-verify-new` 按实际连接再采集。
- stage0 和 stage2 另采集 `KexAlgorithms`、`Ciphers`、`MACs`、`HostKeyAlgorithms`、`HostbasedAuthentication`、`HostbasedAcceptedAlgorithms`、`HostKey`、`HostCertificate`、`HostKeyAgent` 等主机策略字段。只归一化指令名，对值保留大小写与边界，完整聚合多行 `HostKey`、`HostCertificate`、`Port` 等多值指令。`stage0` 的 `facts["effective"]` 保留旧 7 键及列表类型，新增完整策略与密钥摘要放入独立结构化字段，旧行数统计仍可供既有调用方读取。将已解析出的生效磁盘路径（`HostKey`、`HostCertificate`、`TrustedUserCAKeys`、`RevokedKeys`）一并纳入 `reboot_facts` 的 `mtime < btime` 持久化校验集合。
- 记录查询的 sshd 实例、服务端版本/能力来源、配置文件路径、目标账户及连接上下文。从主进程 `/proc/<pid>/cmdline` 或激活单元只读提取启动参数，仅重放经白名单校验的 `-f` 与安全的 `-o Keyword=Value`（拒绝 `-E` 等写盘或非查询标志）。`-C` 按适用条件提供 `user`、`addr`、`laddr`、`lport`、`host` 和 `rdomain`；仅在可以证实实际 `Match Host` 求值语义时使用真实主机名。明确区分当前磁盘求值、实际运行实例（须满足第 4.5 节的运行态未漂移判据）和脚本侧静态候选推演。无法确认运行实例、重载代次、启动标志或必要 `Match` 输入时保留 `UNKNOWN`。目标构建已证实缺少的可选能力记为不适用。 [sshd(8) 的连接上下文和启动参数](https://man.openbsd.org/sshd#C) · [Match 条件](https://man.openbsd.org/sshd_config#Match)
- 从 HostKey 配置路径收集主机公钥候选，默认私钥路径优先尝试对应 `.pub`。公私钥对应关系、实际加载、agent 可用性和 HostCertificate 分别记录。主机私钥仅检查属性。无法独立核对的候选可以报告观察到的公钥类型和位数，实际加载状态保持 `UNKNOWN`。第 4.4 节规定主机密钥备份归档、迁移和客户端验证过程。
- `assess_crypto_policy` 按第 4.3 节进行分级。逗号分隔列表精确匹配算法 token。原始配置中的 `+`、`-`、`^` 具有配置语义，避免把未经求值的文本当成最终算法列表。

#### 模块 C：三脚本会话验证与分步引导

- **stage0** 在账户项展示认证来源、撤销状态和密钥等级，新增算法策略检查。认证达标判定承认所有显式非 `any` 的合规无密码 `AuthenticationMethods` 组合（如 `publickey` 或 `publickey,publickey`）。第 4.3 节规定的硬失败和必要证据缺失都阻止报告 `verified`。跨重启验收需要包含密钥/撤销路径在内的 `reboot_facts` 与第 4.5 节的新会话证据。
- **stage1** 在 `2-account` 推荐 Ed25519，按生效来源确定正确的添加路径。只有发现至少一条未过期、未被策略或撤销拒绝、且无 `command=`/`restrict`/`no-pty` 限制的合规管理公钥候选（或明确配置的 CA 路径），且路径的目标用户 DAC 权限与 `StrictModes` 合规时，才标记账户静态就绪并继续到新端口验证。限制规则未能求值或仅有受限/CA 条目时，提示证据缺口并保留现有入口，允许执行明确安全的添加和验证步骤。`4-verify-new` 通过（含旧基线下的 RSA-SHA2 破局要求）后方可执行 `5-close-old`。混合弱条目在 stage1 提醒清理，最终按第 4.3 节验收。
- **stage2** 在 `2-auth` 和任何会移除当前可用入口的步骤前，用同一只读规则重验当下会话，并按 `Include` 展开顺序静态扫描是否存在词典序早于 `20-hardening.conf`（如 `00..19-*.conf` 或主配置前置行）的首胜冲突指令。若前置文件会抢占 `AuthenticationMethods` 或认证开关并导致锁死，阻断默认直写模板并提示人工合并；若当前已是 `publickey,publickey` 等合规多公钥组合，直接判达标并在模板中保留原组合强度。生成的手工 `do` 命令在写入候选 drop-in 后，先执行 `sudo sshd -t` 与目标上下文 `sudo sshd -T -C ...` 核验无误再 `reload`（失败按 `undo` 撤回文件，不 `reload`）。`3-confirm` 与 `4-reboot-verify` 按第 4.3、4.5 节判定。`RequiredRSASize` 等扩展仅在目标实例支持、保留身份与 HostKey 均达标时才给出人工变更模板。
- **上传器** 严格校验 `REMOTE_DIR` 为安全相对路径（仅允许 `[A-Za-z0-9._/-]`，拒绝空值、前导 `/` 或 `-`、以及 `..` 路径段）。本地优先用 `sha256sum`，缺失时回退 `shasum -a 256`，目标 Linux 使用 `sha256sum`。实际上传后可通过单次远端 SSH 调用合并完成 `sha256sum` 可用性预检、逐文件 64 字符十六进制 SHA-256 摘要计算与 `--help` 自检；仅在两端命令均成功且摘要严格一致时报告通过。`--dry-run` 保持离线。未提供忽略目录时单独记录该工作包待验。

---

## 三、WBS（工作分解结构）与实施计划

### 3.1 WBS 总览

| WBS | 工作包 | 交付内容 | 前置 | 验收标准 |
| --- | --- | --- | --- | --- |
| **1.0** | **基线与门禁** | | | |
| 1.1 | 台账门禁升级与基线记录 | 将 `tests/check-task-list.py` 升级为 CommonMark 等长反引号跨度解析并补自测，运行现有回归、`bash -n` 与双台账 `check` | 无 | 仓库门禁独立拦截表内空行、裸 `<div>`、未闭合双反引号并放行围栏示例；记录基线结果 |
| **2.0** | **解析、策略和证据** | | | |
| 2.1 | 升级桩件与回归夹具 | 升级 `StubSystem` 有界读取与精确/目录路径匹配（消除 `authorized_keys2` 前缀碰撞），替换 `AAAATEST` 正常夹具，新增 `tests/test-crypto-key-strength.py` | 1.1 | 新用例先重现缺口，既有 271 项正常路径与只读白名单审计保持可测 |
| 2.2 | 纯 Python 密钥与选项解析 | 扩展三脚本的 `parse_openssh_pubkey`、`analyze_authorized_keys`、`account_facts`（含 RSA `e`/`n`、SK `application` 字段及 `expiry-time`/`command=`/`restrict` 等候选分级） | 2.1 | 校验密钥结构、位数和指纹，受限/过期/CA 条目不误充无限制管理候选，符号链接兼容且防 FIFO 阻塞 |
| 2.3 | 算法、主机密钥和版本采集 | 统一三脚本 `sshd_effective`，受控放开安全 `-o` 重放与只读版本/能力探测，stage0/stage2 采集算法与 HostKey 并统一大小写、多值及 `RequiredRSASize` | 2.1 | 拒绝 `-E` 等写盘参数，按第 4.1、4.3 节判定，区分磁盘配置、未漂移运行态与静态候选推演 |
| 2.4 | 认证来源、权限与撤销取证 | 三脚本共用认证来源解析，覆盖默认双文件、自定义来源、通配符、目标用户 DAC 可读/目录穿越 + `StrictModes`、CA、principals 与撤销状态 | 2.2, 2.3 | 拦截 `root:root 0600` 自定义路径假阳性，stage1 不把默认文件当作完整授权，授权命令仅采集配置 |
| 2.5 | 结构化日志与共用会话取证 | 白名单纳入 `journalctl -o json`，关联启动 ID、sshd 实例、会话进程链、账户、对端地址与端口及完整认证组合 | 2.1, 2.4 | 旧记录、错误进程、配置漂移、模糊 RSA 签名或残缺多因素均不能通过，覆盖 `sshd-session`/`sshd-auth` 拆分 |
| **3.0** | **三阶段引导与防锁死** | | | |
| 3.1 | 更新 stage0 展示与定位 | 展示密钥等级、覆盖范围、算法与会话事实，承认合规无密码多因素组合，联动 `assess`、`reboot_facts` 和 `verified` | 2.2–2.5 | 既有 JSON 字段与类型兼容，硬失败和必要证据不足均不能报完整验收 |
| 3.2 | 更新 stage1 账户及新入口验证 | `2-account` 推荐 Ed25519 并接入生效认证来源与无限制管理候选门槛，`4-verify-new` 补齐旧基线 RSA-SHA2 破局提示并通过后才准关闭旧入口 | 2.4, 2.5 | 强弱共存可先证明替代入口，所有过门槛 RSA 身份均须证明 SHA-2，Ubuntu 20.04 等旧基线不发生无提示死锁 |
| 3.3 | 更新 stage2 收紧和验收 | `2-auth` 检测 `00..19-*.conf` 前置抢占、保留 `publickey,publickey` 等多因素强度并在手工 `do` 中前置 `sshd -t && sshd -T -C`；`reboot_facts` 纳入密钥/CA/撤销文件 | 2.3–2.5, 3.2 | 前置抢占与未验证多因素保持阻断，`WARN` 不误阻断，`FAIL` 和必要项 `UNKNOWN` 阻断完整验收 |
| 3.4 | 主机密钥备份与迁移指引 | 移除或停用旧 HostKey 前强制归档备份公私钥/证书，枚举需保留的 HostKey，经手工 `sshd -t/-T` 核验后验证各类客户端并带外核对新指纹 | 2.3, 3.2 | 弥补 `1-backup` 不含 `ssh_host_*` 的恢复边界，覆盖阈值淘汰、首次显式 HostKey 和主机证书/agent 边界 |
| **4.0** | **上传器与文档** | | | |
| 4.1 | 上传器 SHA-256 与路径加固 | 更新本机 `working-scripts/` 两个上传器：校验 `REMOTE_DIR` 安全字符集，支持本地双工具回退与远端单次连接合并预检、SHA-256 比对及 `--help` 核验 | 本机可访问两份脚本 | `--help`、`--dry-run` 和 `bash -n` 通过；用桩件验证非法 `REMOTE_DIR`、工具缺失、空/畸形摘要、远端非零退出和哈希不一致 |
| 4.2 | 文档与共享函数回归 | 同步 `README.md`、`plans/DESIGN-v2.md`（含多公钥 `AuthenticationMethods` 口径）、`tests/README.md`，添加跨脚本共用逻辑的 AST 检查 | 3.1–3.4 | 文档表述与脚本只读白名单、多因素口径及证据范围一致 |
| 4.3 | 密钥与算法迁移说明 | 说明 RSA-SHA2（含旧基线破局步骤）、`RequiredRSASize` 的用户与主机两类影响、配置转储版本变化及主机密钥归档轮换边界 | 3.4 | 静态推演范围、手工校验命令和复验动作明确 |
| **5.0** | **本地与真机验收** | | | |
| 5.1 | 本地和 WSL/Linux 回归 | `tests/run-tests.py`、`bash -n`、ShellCheck、`git diff --check` 以及 `tests/check-task-list.py` + `task_list_cli.py check` 双台账门禁 | 指导脚本和文档依赖 4.2、4.3，上传器回归依赖 4.1 | 适用测试无回归。分别记录上传器缺档及缺原生依赖的跳过项 |
| 5.2 | 三阶段真实会话验收 | 在具备预置状态的受控主机运行三个只读脚本，采集真实认证来源、结构化日志和新连接，验证现状、迁移前后和冷启动后的门槛 | 5.1 指导脚本回归 | 按目标入口实测 Ed25519、RSA-SHA2 过渡和证据不足分支，验证多因素路径与收紧命令门槛。仅具备 stage0 结果时，三阶段会话验收仍待办 |
| 5.3 | 真机版本矩阵 | Ubuntu 20.04/22.04/24.04 和 Debian 11/12/13 按可用目标逐机核验。有条件时加入 10.4、10.5、10.6 | 5.1 指导脚本回归 | 记录服务版本、发行版回移植、原始字段、认证来源及实际协商范围。缺少主机或日志证据的版本单列 |

### 3.2 里程碑与交付节奏

1. **M1，设计复核，已完成**。落实 `CHK-067`、`CHK-068`、`CHK-069` 的事实、代码契约与防锁死验收修订。`DEV-014` 以 `DOC-030` 修订后的第 2.1–2.2、4.2–4.7 节口径实施。
2. **M2，门禁升级、测试先行与解析核心，本地已完成**。WBS 1.1、2.1–2.5 已落地：升级仓库台账门禁与 `StubSystem`，完成只读白名单、公钥解析、认证来源和结构化会话取证；后续审查反例见 `BUG-097`～`BUG-108`。
3. **M3，三脚本联动与上传器升级，本地已完成**。WBS 3.1–3.4、4.1–4.3 已落地：前置 Include 顺序与抢占检测、多因素保留、候选语义校验、HostKey 归档恢复、SHA-256 上传器、文档和共用逻辑 AST 检查均已接线。`CHK-073` 复核后重开的加载代次、Include/Match 抢占、reload 目标绑定、纯公钥 HostKey 和共享系统公钥文件已在 `CHK-075` 复修，均仅有 macOS 桩件证据。
4. **M4，本地回归和隔离验证有结果，整机验收待办**。WBS 5.1 已运行 macOS 与 Debian 13 容器回归，结果及环境限制见第 4.7 节。WBS 5.2–5.3 的真实外部会话、冷启动和整机版本矩阵仍须在受控主机验收。

---

## 四、实施判定与验收细则

### 4.1 OpenSSH 版本和 RSA 阈值

- `RequiredRSASize` 自上游 9.1 可用，默认 `1024`。在服务端，它限制用于用户和 host-based 认证的 RSA 密钥，并在加载服务器自身的 RSA HostKey 时筛除过短密钥。客户端的同名选项可影响接受服务器主机密钥的阈值。建议提高门槛前，检查目标配置各上下文、服务器启动时的 HostKey、要保留的 RSA 身份以及仍需要 RSA 主机密钥的客户端。一条成功的 Ed25519 用户认证不能代替主机密钥的兼容验证。 [9.1p1 HostKey 加载逻辑](https://github.com/openssh/openssh-portable/blob/V_9_1_P1/sshd.c#L1873-L1881) · [10.6p2 HostKey 加载逻辑](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/sshd.c#L1661-L1669) · [客户端手册](https://man.openbsd.org/ssh_config#RequiredRSASize)
- `PubkeyAcceptedKeyTypes` 自上游 8.5 改名为 `PubkeyAcceptedAlgorithms`，保留旧名称别名。上游 10.4 配置转储开始使用混合大小写，10.5 统一了剩余指令。保留低版本小写、10.4 混合和 10.5 以后样例，归一化后再查找。
- 上游 8.8 默认禁用 SHA-1 的 `ssh-rsa` 签名。DSA 在 9.9 默认编译禁用，10.0 移除支持。被目标构建明确拒绝的 DSA 残留按第 4.3 节提示清理。 [OpenSSH 8.8、9.9 和 10.0 发布说明](https://www.openssh.org/releasenotes.html)
- `AuthorizedKeysFile` 和 `AuthorizedPrincipalsFile` 的 glob 支持自上游 10.0 引入。旧服务器按对应版本处理路径。发行版回移植以目标构建实测为准。Ubuntu 20.04 和 22.04 的发行时上游基线分别为 8.2 和 8.9，Debian 12 与 Ubuntu 24.04 的基线分别为 9.2 和 9.6。
- PQ KEX 精确识别 `mlkem768x25519-sha256`、`sntrup761x25519-sha512` 和 `sntrup761x25519-sha512@openssh.com`。兼容引导区分算法可用、列入默认列表和默认首选三个阶段。`ssh-ed448` 不属于 OpenSSH 支持的密钥类型。ML-DSA/Ed25519 在 10.4 和 10.5 为实验实现，裸密钥名称是 `ssh-mldsa44-ed25519@openssh.com`。10.6 改为正式名称 `ssh-mldsa44-ed25519`。证书名称和 CA 签名用途按版本分别取证。 [OpenSSH 发布说明](https://www.openssh.org/releasenotes.html) · [9.9p1 默认 KEX](https://github.com/openssh/openssh-portable/blob/V_9_9_P1/myproposal.h#L27-L35)

### 4.2 用户公钥、证书及撤销覆盖

- 以目标用户实际的 `AuthorizedKeysFile` 为准。上游默认查询 `.ssh/authorized_keys` 与 `.ssh/authorized_keys2`。区分 `none`、明确不存在的单个默认路径、配置求值失败和权限不可知。支持相对或绝对路径和对应版本的 `%%`、`%h`、`%U`、`%u`。`sshd` 读取 `AuthorizedKeysFile` 与 `AuthorizedPrincipalsFile` 时会 `temporarily_use_uid` 切换为目标用户身份，而检查器以 `root`（`sudo`）运行会绕过 POSIX DAC 权限；因此检查器除在 `StrictModes yes` 下核对目标文件及整条祖先目录链（符号链接另核解析后目标路径）属主为 `0` 或目标 `uid` 且无组/其他用户写位（`022`）外，还必须按目标用户的 `uid` 与附加 `gid` 集合模拟验证每一级祖先目录具备 `+x` 穿越权、目标文件具备 `+r` 读取权（如 `root:root 0600` 的自定义路径须判目标用户不可读）。`TrustedUserCAKeys` 与 `RevokedKeys` 按 `sshd` 服务身份（通常为 `root`）核对可读性。若转储无法保留带空格路径的参数边界、存在无法静态判定的特殊 ACL，或无法核实整条路径权限，标 `UNKNOWN`。 [AuthorizedKeysFile 手册](https://man.openbsd.org/sshd_config#AuthorizedKeysFile)
- `authorized_keys` 通过 `cert-authority` 行信任 CA，该行可用 `principals=` 限定主体。`TrustedUserCAKeys` 是另一路 CA 信任来源，其 principals 可由 `AuthorizedPrincipalsFile` 或 `AuthorizedPrincipalsCommand` 决定。前者按目标版本和上下文核对，后者只采集配置。普通条目的来源限制、有效期及证书的 CA、签名、有效期和 principals 都可能影响授权。证书结构解析只提供静态事实。具体证书的认证结果以 sshd 对该凭据的实际验证及会话证据为准，确认不了的范围保持 `UNKNOWN`。`@revoked` 和 `@cert-authority` 属于 `known_hosts` 语法，在 `authorized_keys` 中按畸形条目处理。 [证书授权实现](https://github.com/openssh/openssh-portable/blob/V_10_6_P1/auth2-pubkeyfile.c#L311-L358) · [授权配置手册](https://man.openbsd.org/sshd_config)
- `AuthorizedKeysCommand` 只记录配置。它可能提供未被静态文件覆盖的密钥，相关范围为 `UNKNOWN`。已有会话可以单独证明一次认证，整体来源覆盖仍需另外判断。
- 文本 `RevokedKeys` 按 OpenSSH 的用户密钥和证书/CA 语义检查。KRL 的路径及修改时间纳入跨重启证据，撤销结果保持 `UNKNOWN`。检查器无法判断 sshd 是否可读时标 `UNKNOWN`。已证实 sshd 无法读取已配置的撤销文件时，报告对应上下文的公钥认证被拒绝，并按可用性硬失败处理。 [RevokedKeys 手册](https://man.openbsd.org/sshd_config#RevokedKeys)

### 4.3 算法分级与流程判定

| 项目 | `FAIL` | `WARN` 或非阻断 |
| --- | --- | --- |
| 弱用户密钥、证书、CA 或 HostKey | DSA 或 RSA 小于 2048 位，且已确认当前可接受或提供 | 已证实被撤销或被生效策略拒绝的残留弱条目提示清理。RSA 2048–3071 位作为过渡告警。 |
| `RequiredRSASize` | 阈值导致拟保留的主机密钥或必需的认证路径不可用 | 默认 1024 本身不阻断。存在合规 RSA 且阈值低于项目基线时提示。全部相关来源已覆盖且没有 RSA 时记不适用。 |
| 签名算法 | 对应的用户、主机或 CA 签名策略允许适用的 SHA-1 RSA 签名或 DSA | 上游旧版本默认允许时注明默认来源和迁移路径。`ssh-rsa` 公钥格式配合 RSA-SHA2 可继续使用。 |
| KEX | `diffie-hellman-group1-sha1`、`diffie-hellman-group-exchange-sha1` 仍允许 | `diffie-hellman-group14-sha1` 或目标支持但未启用混合 PQ KEX。确认不支持时视为迁移信息。 |
| Ciphers | 允许 `3des-cbc`、RC4、Blowfish-CBC、CAST-CBC 等明确淘汰套件 | AES-CBC 提示迁移。 |
| MACs | 允许非 AEAD 回退，且 MAC 列表含 `hmac-md5*`、`hmac-sha1*`。此处对 HMAC-SHA1 的阻断属于本项目严格基线。 | 已证实仅允许 AEAD 时，相关 MAC 只作为配置告警。`umac-64*` 作为迁移提示。 |

- 先声明本次验收的目标 sshd 实例、管理账户、入口、本地地址和端口、须保留的客户端及来源类别，再判定各项适用性。配置存在 `Match` 时保留现有复核门槛，覆盖目标上下文后方可完成。一次会话只能为该连接提供正向证据。启用 host-based 认证时，单独核查其签名策略和信任来源。相关入口未评估时记必需证据 `UNKNOWN`。服务范围、磁盘求值、运行中服务采用、连接实际协商分别展示。 [Match 条件](https://man.openbsd.org/sshd_config#Match) · [HostbasedAuthentication](https://man.openbsd.org/sshd_config#HostbasedAuthentication)
- 汇总顺序为 `FAIL` → 必需证据 `UNKNOWN` → `WARN` → `PASS`。明确不适用的检查跳过。保留每项事实和证据缺口。例如，发现弱钥但撤销状态未知时，展示弱条目及当前是否可用的未知状态。全局告警或失败不代替某条连接的防锁死判定，涉及拟收紧入口的缺失证据仍阻断对应命令。
- 在 `PubkeyAcceptedAlgorithms`、`HostKeyAlgorithms` 和适用的 `HostbasedAcceptedAlgorithms` 中，精确匹配弱签名可用的算法名称，包括 `ssh-rsa`、`ssh-dss` 和对应证书形式，例如 `ssh-rsa-cert-v01@openssh.com`。`CASignatureAlgorithms` 按 CA 给证书签名时用的签名算法检查，例如 `ssh-rsa`。审计结果分别报告公钥或证书编码类型、认证或主机签名、证书自身的 CA 签名。`rsa-sha2-256`、`rsa-sha2-512` 和适用的 SHA-2 证书形式不触发 SHA-1 告警。配置调整后验证候选 `sshd -T -C` 的结果及实际新连接。 [CA 签名算法](https://man.openbsd.org/sshd_config#CASignatureAlgorithms) · [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332)
- 适用项没有硬失败或必要证据缺失时，stage2 `3-confirm` 可带 `WARN` 完成，保留提示明细。`4-reboot-verify` 可继续，并仍须满足原有跨重启和新连接验收。stage0 的 `verified` 使用同一口径。局部未知且与开新入口无关时，允许保留旧入口继续采集或验证。失败与未知都不得成为跳过防锁死门槛的理由。
- OpenSSH 10.6p2 的默认 MAC 列表仍含 HMAC-SHA1 和 UMAC-64，默认 Ciphers 也有 AES-CTR。按本项目严格基线检查时，默认主机也可能触发 MAC 失败。文案说明允许回退的条件和项目口径，只有新连接证据能说明实际使用了哪套算法。 [10.6p2 默认算法列表](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/myproposal.h#L65-L84)

### 4.4 主机密钥迁移

1. 先确认救援入口和备份，盘点 sshd 启动时加载的主机密钥、主机证书、agent 和需要兼容的客户端。现有 stage1 `1-backup` 仅备份 `sshd_config` 与 `sshd_config.d`，不包含 `/etc/ssh/ssh_host_*`；因此在修改 `HostKey` 配置、替换或停用任何主机密钥前，必须先将原有主机公私钥对及 `HostCertificate` 单独归档备份到仅 root 可访问的备份目录。公钥文件只是候选证据。所有私钥由 sshd 自身校验，检查器侧仅核对文件属性：主机私钥一般为 root 属主，组与其他用户不可访问；父目录应由可信主体拥有且组、其他用户不可写，标准 `/etc/ssh` 的 `0755` 符合该基线。
2. 增加 Ed25519 时保留所有仍需使用的旧主机密钥。首次显式设置 `HostKey` 会取代缺省路径集合，应明确列出需保留的路径。提高 `RequiredRSASize` 时也要验证拟应用配置仍可加载面向各类客户端的密钥。 [HostKey 手册](https://man.openbsd.org/sshd_config#HostKey) · [10.6p2 主机密钥加载逻辑](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/sshd.c#L1661-L1707)
3. 操作员手工写入候选配置后，先执行 `sudo sshd -t` 与 `sudo sshd -T -C ...` 核验生效 `hostkey` 列表，再按实际服务方式重载。用全新连接分别验证新主机密钥及仍须兼容的旧路径。新指纹经带外渠道核对后更新 `known_hosts`。`ssh-keyscan` 可用于采集候选公钥，信任依据来自独立渠道。按实际主机名、别名或端口处理已有条目；优先通过移除 `HostKey` 引用并保留备份归档来停用旧键，确认全部客户端验证完成后再决定是否清理磁盘文件。

### 4.5 防锁死与会话证据

1. stage1 保持 `2-account` → `3-new-port` → `4-verify-new` → `5-close-old` 的顺序。先增加有效无限制管理认证路径并保留旧会话。旧键共存不阻断添加或测试新键。开放新端口的前提是已满足既有备份、救援及目标用户权限与管理候选公钥条件。
2. 结构化 journal 提供启动 ID、进程、账户、对端地址与端口、时间和公钥身份。本地地址与端口来自 `SSH_CONNECTION`，启动 ID 比较兼容 journal 的无连字符格式和内核 UUID 格式。OpenSSH 9.8 拆出 `sshd-session`，10.0 再拆出 `sshd-auth`。子进程记录须以存活进程的父进程和出生时刻，或同一启动周期内可信 monitor 的 `Network child is on pid` 日志绑定到当前会话。归属不明时保留 `UNKNOWN`。Debian 13 的实际 OpenSSH 10.0 会话观测到 `Accepted` 由 monitor 写出。 [OpenSSH 进程拆分发布说明](https://www.openssh.org/releasenotes.html) · [OpenSSH monitor 源码](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/monitor.c#L319-L326)
3. 核对已完成的认证组合与前置配置抢占。`AuthenticationMethods` 中逗号分隔的是连续必需因素，空格分隔的是备选组合；`publickey,publickey` 要求两把不同的密钥。`Partial` 或单条 `Accepted publickey` 无法单独证明完整组合。stage0 与 stage2 的认证达标口径承认所有显式非 `any` 且每条备选链均仅含合规非密码因素的配置（如 `publickey` 或 `publickey,publickey`）。生成 `20-hardening.conf` 前，按 `Include` 顺序静态检查是否存在词典序更早（如 `00..19-*.conf` 或主配置前置行）的首胜冲突指令：同时检查三类风险：主配置缺少载入候选 drop-in 的 `Include`、候选之前的 Match 块，以及候选之后（主配置后置行或词典序更晚的 drop-in）设置了认证指令且取值不同的 Match 块——sshd 对全局指令取首个值，但 Match 里的值无论位置先后都会覆盖匹配连接的全局值。若存在抢占风险，或禁用密码/键盘交互会使唯一已验证组合失效，则保持阻断并说明需人工合并或验证的替代组合；若当前已是 `publickey,publickey` 等合规组合，模板保留原有多因素强度，绝不降级为单 `publickey`。 [AuthenticationMethods 手册](https://man.openbsd.org/sshd_config#AuthenticationMethods) · [多因素认证处理](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/auth2.c)
4. 每个用于过门槛的 RSA 身份都须确认 RSA-SHA2，含至少 3072 位的 RSA 和 RSA 证书身份。OpenSSH 默认 `LogLevel INFO` 的 `Accepted publickey` 仅输出 `RSA` 或 `RSA-CERT` 密钥类型标签，不输出签名算法；上游签名算法日志位于 `LogLevel DEBUG3`（`have <sigalg> signature for ...`），`VERBOSE` 主要用于补充多因素 `Partial` 记录。若日志本身未携带绑定本次认证的 `rsa-sha2-256`/`512`（含 `-cert-v01@openssh.com`）签名证据，仅在同时满足以下**运行态未漂移判据**时方可由策略推导通过：(a) 已确认本次会话归属的运行中 `sshd` 实例，且**连接进程出生时刻**所用配置的加载代次晚于 `sshd_config` 及全部 `Include` 配置文件的 `mtime`。每个连接沿用其出生时监听者内存里的配置，所以加载代次取监听者启动时间或出生之前最近一次**已确认成功**的 reload（`Received SIGHUP; restarting.` 之后须有同一监听进程在连接出生前写出的 `Server listening on` 记录，缺证据即 `UNKNOWN`）；出生之后的 reload、配置修改以及认证完成时间都不能反向证明旧连接适用的策略（`Accept=yes` 模式核对本次会话进程启动时间）。启动 `-f`/安全 `-o` 参数须可靠：监听者运行中会把进程标题重写为 `sshd: <启动命令行> [listener] N of A-B startups`，脚本从该标题还原 argv，含空白的参数或无法还原的标题保持不可重放；还原结果须已完整纳入 `sshd -T -C` 求值，且不含主机密钥覆盖或不可重放标志；(b) 该连接上下文求值出的 `PubkeyAcceptedAlgorithms`（或旧版 `PubkeyAcceptedKeyTypes`）已排除 `ssh-rsa`（证书另排除 `ssh-rsa-cert-v01@openssh.com`，且任意由 RSA CA 签发的证书均须证实 CA 签名为 RSA-SHA2）。在 Ubuntu 20.04（OpenSSH 8.2）等默认仍允许 `ssh-rsa*` 且日志为 `INFO` 的旧基线上，若操作员使用 RSA 密钥过渡，stage1 `4-verify-new` 保持 `UNKNOWN` 阻断并给出明确破局指引：优先改用 Ed25519 密钥验证；确需以 RSA 过渡时，须先在保留救援/旧会话前提下于 sshd 配置剔除 `ssh-rsa` 与 `ssh-rsa-cert-v01@openssh.com`、经 `sshd -t` 后 reload（或临时开启 `LogLevel DEBUG3` 产出本次会话的 SHA-2 签名日志），再从新端口重新建立连接复验。RSA 2048–3071 位满足上述条件后可带 `WARN` 过渡。 [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332) · [OpenSSH 签名日志源码](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/auth2-pubkey.c#L192-L195)
5. 单公钥路径用 `ssh -S none -i ~/.ssh/<私钥> -o IdentitiesOnly=yes -o PreferredAuthentications=publickey ...` 建立全新外部连接。多因素路径按拟保留的组合测试。验证范围包含可用的管理能力，例如目标账户可取得所需 sudo 权限。客户端命令限制验证方式，最终以匹配后的会话证据为准。 [SSH 客户端手册](https://man.openbsd.org/ssh#S)
6. stage2 在禁用旧认证、关闭公网入口或收紧算法前，以当前替代会话和静态候选推演核对目标入口、来源和保留客户端；操作员执行手工 `do` 落盘后须先通过 `sudo sshd -t` 与逐来源 `sshd -T -C ...`（当前会话来源、每个 `--allow` 网段代表地址及声明 `--tailnet` 时的 tailnet 两族，用户与 root 两种上下文）再 `reload`。旧版（8.7 之前）转储只含 `challengeresponseauthentication` 而无 `kbdinteractiveauthentication`，候选核对按旧名取值，两个名称都缺失视为不达标。`reload` 目标只取 `MainPID` 等于本次取证监听进程的唯一 `ssh.service`/`sshd.service`，绑定不上则不生成 `reload` 并阻断 `2-auth`；逐连接实例无需 reload。保留救援会话并重新连接核对实际认证与协商。只读取证无法证明完整路径时，继续收集证据并保持对应收紧步骤阻断。冷启动验收要求本次启动后的新连接，加上涵盖 `sshd_config(.d)`、防火墙及生效 `HostKey`/`HostCertificate`/`TrustedUserCAKeys`/`RevokedKeys` 的 `reboot_facts` 持久化证据与外部允许/拒绝来源核验。

OpenSSH 8.2 可分别配置 `KbdInteractiveAuthentication` 和 `ChallengeResponseAuthentication`，启用后者也会启用键盘交互。目标转储含旧字段时，stage2 候选显式关闭两项，并逐上下文核验。 [OpenSSH 8.2 服务器初始化](https://github.com/openssh/openssh-portable/blob/V_8_2_P1/sshd.c#L1617-L1622)

### 4.6 回归与取证矩阵

- **白名单与测试桩件**。覆盖 `journalctl -o json` 白名单放行、拒绝 `journalctl --rotate` 与 `sshd -T -E` 等写盘/变更参数、服务端版本探测缺失时的保守 `UNKNOWN` 回退，以及 `StubSystem` 精确区分 `.ssh/authorized_keys` 与 `.ssh/authorized_keys2`、有界非阻塞读取和符号链接公钥文件。
- **版本和名称**。覆盖 8.2、8.5、8.8、8.9、9.0、9.1、9.6、9.8、9.9、10.0、10.4、10.5、10.6。验证旧签名指令名、`RequiredRSASize` 缺失与默认、DSA 从可选到移除、PQ KEX 可用/默认/首选、两种 sntrup 名称、通配符的版本变化、10.4 部分混合大小写和 10.5 后统一输出，以及 ML-DSA/Ed25519 名称变化。
- **阈值和主机密钥**。覆盖纯 Ed25519、RSA-1024 被阈值筛除后的残留、RSA-2048 过渡、来源不足、有效用户密钥全部达标但候选 `3072` 会筛掉 RSA-2048 HostKey、多 HostKey、缺失 `.pub`、只配置公开 `.pub` 且无 agent、agent、HostCertificate、标准目录权限，以及停用旧 HostKey 前的归档备份提示与 `reboot_facts` 对主机密钥/撤销文件 `mtime` 的追踪。
- **公钥、证书和路径**。覆盖外层与内部类型不符、畸形 base64、截断字段、多余尾字节、选项引号和转义、FIFO、文件增长、累计读取上限、RSA 偶指数或 `e < 3` 及非规范 `mpint` 前导零、`sk-ed25519`/`sk-ecdsa` 的 `application` 字段、同底层指纹且同 CA 同序列号的不同证书、弱 CA 或弱证书底层密钥。覆盖 `expiry-time` 过期、`command=`/`restrict`/`no-pty`/`from=`/`cert-authority` 仅存时不误判无限制管理候选，以及 `root:root 0600` 自定义公钥路径因目标用户 DAC 不可读被拒。覆盖默认双文件、`none`、自定义路径、旧版和新版 glob、principals、授权命令只采集、撤销文本、KRL 不可判定及 sshd 不可读的拒绝语义，测试 `@revoked` 和 `@cert-authority` 误入用户公钥文件的情况。
- **会话和流程**。覆盖当前 boot/会话、不同 sshd 实例或目标端口、`sshd-session` 与 `sshd-auth` JSON 日志关联、旧日志、连接端口复用、错误指纹、仅有泛化 `publickey`、运行中 `sshd` 晚于或早于配置文件 `mtime`（未漂移通过 vs 配置漂移 `UNKNOWN`）、连接进程早于重载而认证晚于重载、未确认成功的 reload、监听者重写标题还原 argv、Ubuntu 20.04 默认 `INFO` 日志且策略仍含 `ssh-rsa` 时的阻断与破局提示、RSA 2048 位及至少 3072 位时签名证据缺失、RSA-SHA2 过渡、强弱共存、收紧前后和本次启动后的重连。对 `publickey,publickey`、`password,publickey`、`publickey,keyboard-interactive`、带备选组合及 `05-mfa.conf` 前置抢占 `20-hardening.conf` 的配置验证成功与阻断。关键反例包括 `Accepted publickey` 之前已使用密码、未证实第一把密钥、候选模板将双公钥降为单公钥、`00..19-*.conf` 抢占导致锁死。确认未满足门槛时不会输出对应的可执行收紧命令。
- **策略和兼容**。覆盖默认 HMAC-SHA1 且可回退非 AEAD、仅 AEAD、签名与公钥类型区分、弱项残留和实际允许的区别、`WARN` 可完成、必需证据 `UNKNOWN` 不可完整验收、多项混合时的优先级、`Match` 的真实上下文、磁盘文件和运行实例不一致。验证旧 JSON 字段、类型、行数口径、现有阶段定位和退出码契约，以及三脚本共用 `sshd_effective`/解析/会话逻辑的 AST 一致性。
- **上传器**。以本地命令桩件覆盖 `REMOTE_DIR` 含 `..`/前导 `/`/非法字符被拒、两种本地 SHA-256 工具、远端合并校验正常比对、工具缺失、SSH 错误、空或错误格式的摘要、摘要不一致。确认 `--dry-run` 不调用 SSH 或 SCP，且校验失败不会报上传验收成功。

### 4.7 台账门禁与环境记录

WBS 1.1 先将仓库内的 `tests/check-task-list.py` 升级为完整零第三方依赖门禁：保留其全标签 `HTML_RE`（天然拦截裸 `<div>` 等任意裸 HTML 标签）及表格空行、列数、ID、枚举、引用检查，把原有的行内反引号奇偶计数和单反引号剥离替换为纯标准库 CommonMark 等长反引号代码跨度扫描（支持转义与双反引号包裹单反引号/HTML 标签，拒绝未闭合的双反引号，忽略围栏代码块内的示例表格），并补齐门禁自测用例。WBS 1.1 和 5.1 同时运行 `python3 tests/check-task-list.py task-list.md` 与任务台账技能的 `task_list_cli.py check --file task-list.md`，确保仓库原生门禁与技能门禁双绿。 [仓库检查器](../tests/check-task-list.py#L22-L88)

Windows 环境用可用的 `python`，Linux/WSL 用 `python3`。语法检查可直接调用 Git Bash，完整回归可显式选定 WSL 发行版。2026-12-05 的 WSL Ubuntu 24.04 基线运行 271 项，4 项缺原生 nft 依赖跳过。2026-12-07 `a62b6e2` macOS 基线运行 271 项，7 项跳过。

2026-12-08 工作区回归运行 402 项，macOS 0 失败、7 项跳过，隔离 Debian 13 0 失败、1 个实机 systemd 总线子项跳过。独立网络命名空间中的 nft 原子替换、失败保留旧规则和保留无关规则均通过。在 Debian 13 的 OpenSSH 10.0p2 上，使用单独的 journal 按真实进程查日志，验证了三个脚本的 Ed25519 登录取证、两个 `-o` 的实例参数重放，以及 monitor 上的 `Accepted` 记录。两个上传器各通过三份脚本的真实 SSH/SCP 传输、SHA-256 与远端 `--help` 检查，目标为隔离服务器。默认服务单元的 journal 筛选、真实外部来源、目标机三阶段全链路、目标服务器上传和整机冷启动仍待验收。

Ubuntu 20.04 的 OpenSSH 8.2p1、22.04 的 8.9p1、24.04 的 9.6p1 已通过容器回环公钥登录和多 `-o` 查询。Debian 11、Debian 12 的软件源索引下载失败，实测待办。可选的 OpenSSH 10.4 至 10.6 与所有目标整机的版本验收仍待办。

### 4.8 范围

本次覆盖密钥和算法策略取证、迁移门槛及对应文档。Terrapin/严格 KEX、用户名枚举、Fail2ban、客户端全量配置审计、CA 生命周期管理、撤销发布及 HostCertificate 轮换可独立安排。现有 CA、撤销及 HostCertificate 配置仍参与证据覆盖判断，必要事实无法求值时按 `UNKNOWN` 报告。真机验收在预置状态下执行，只读脚本不更改远端配置。
