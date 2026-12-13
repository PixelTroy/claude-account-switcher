# Windows 宿主机 Claude 账号管家（Account Switcher）开发方案

> **适用对象**：Windows 机器上的 Antigravity 开发规范。  
> **参考实现**：本仓库内的 `macos/server.py`、`shared/ui.html` 与 `macos/tests/test_host_account_mgr.py`。  
> **配套网络基座**：独立仓库 `claude-network-guard`（网络分流、门禁与防直连规则与本仓库解耦，按标准契约对接）。

---

## 0. 已知目标机现网背景（供 Phase 0 快速核对）

目标 Windows 机器已提前部署了同款 Clash Party 与防直连基础环境（Phase 0 仍需只读复核，不要盲猜）：
- **系统**：Windows 10 64 位（无 VM，纯宿主机模式）；
- **代理客户端**：Clash Party v2.0.5+，**系统代理（`127.0.0.1:7890`）+ 虚拟网卡（TUN）双开**，规则模式（Rule），并开启 Clash Party **MCP 服务**；
- **原生防直连防火墙**：已安装规则组 `ClaudeGuard-AntiDirect`（Windows Defender Firewall 严格模式：仅允许 Chrome 与 Claude 连接 `127.0.0.0/8` + 局域网，封锁全部公网 IPv4 含 `198.18.0.0/16` 及公网 IPv6，并放行 `mihomo*.exe` 入站），配套计划任务 `ClaudeGuard-AntiDirect-AutoSync`；
- **统一网络基座能力**（通过最新版 `claude-network-guard/clash/windows/host-claude-gate-override.js` 一键补齐并统一）：
  1. **宿主机统一单出口**：取消单独的 `宿主机出口`，全宿主机 `MATCH`、默认与 Anthropic DoH DNS、Chrome 全部收敛到 `Claude-Chrome 保护出口`（零 `DIRECT`，`proxy-groups` 与 `GLOBAL.proxies` 均置顶 **第 1 位**）；
  2. **`宿主机 Claude 门禁`**（`['Claude-Chrome 保护出口', 'REJECT']`，固定 **第 2 位**）：Anthropic 域名/CIDR 与 Windows Claude 进程（MSIX + Squirrel + CLI）强制走门禁，Chrome 通用流量保留在 `Claude-Chrome 保护出口`；
  3. **浏览器分工**：`firefox.exe` 置顶纯直连（`DIRECT`）供日常国内/办公自用（严禁打开 Claude），`chrome.exe` 专用于 Claude + 海外；
  4. **独立只读出口探针监听 `127.0.0.1:7896`**（SOCKS5，sub-rule `host-claude-egress`），配合 `verify_proxy.ps1` 核验 `7890` 与 `7896` 出口 IP 一致且 IPv6 阻断；
  5. **`dns.fake-ip-range: 198.18.128.1/17` + TLS Sniffer + 微信/腾讯会议公网 IPv6 阻断**。

---

## 1. 核心目标与安全铁律（不可妥协）

1. **零跨 IP 串号（Fail-Closed 门禁铁律）**
   - 切号必须严格执行：**先锁 `宿主机 Claude 门禁 -> REJECT` 并断旧连接 → 彻底退出旧进程并硬校验零残留 → 原子换仓 → 切换 Clash 节点 → 经 `127.0.0.1:7896` 实测 IPv4 + 非 CN + IPv6 阻断 → 核验通过后才解锁放行并启动 Claude**。
   - 任何一步失败，保持 `REJECT` 并禁止启动 Claude。
2. **全程零远端 Anthropic API 请求**
   - 绝不向 `claude.ai` / `api.anthropic.com` 发任何后台探测、额度查询或心跳请求。
3. **多槽位（2~6 个）、允许同 IP 或独立 IP、默认不导入旧会话**
   - 支持多个槽位绑定同一固定 IP（切同 IP 账号时仅关 Anthropic 连接，保留 Chrome 其他网页）；
   - `syncSessionsOnSwitch` 默认 **`false`**（各槽位会话列表彼此独立；共享 `%USERPROFILE%\.claude\projects\` 记忆与可选手动同步按钮；注意手动同步仅覆盖有本地 `.jsonl` 的 `</> Code` 本地会话，云端 Projects / 普通 Chats 仍严格按账号隔离）；
   - 节点预设从 `%USERPROFILE%\.claude-account-vault\presets.json` 或 `shared/presets.local.json` 读取（不将私人 IP 写死进 Git）。
4. **Chrome 同机多号防漏（保留其他网站与标签页）**
   - 隔离 Chrome Claude 官方插件（ID: `fcoeoabgfenejglbffodgkkbkcdhcgfn`）5 个存储目录、Claude 域 IndexedDB，以及 `Network\Cookies` 中仅属于 Anthropic/Claude 域名的行。
5. **持续后台防漂移守护**
   - 2 秒监听 Clash `Claude-Chrome 保护出口` 链路变化 + 45 秒实测 `7896`（含 1.5 秒瞬时超时重试 + 超时恢复自动解锁）。

---

## 2. macOS → Windows 关键机制与避坑对照表（必读）

| 模块 | macOS 参考实现 (`macos/server.py`) | Windows 对等实现与关键避坑 |
| :--- | :--- | :--- |
| **Clash Party 路径** | `~/Library/Application Support/mihomo-party/` | `%APPDATA%\mihomo-party\`（便携版检测 `Clash Party.exe` 同级 `data\`） |
| **Clash 切换（UI 联动）** | `POST http://127.0.0.1:{mcpPort}/mcp`（`mihomoChangeProxy`） | **完全一致**：从 `mihomo-party\config.yaml` 读 `mcpEnabled`/`mcpPort`/`mcpToken` |
| **Mihomo 底层 API IPC** | Unix Socket `/tmp/mihomo-party-*.sock` | **重大差异**：Windows 用 **Named Pipe**（见 `work\config.yaml` `external-controller-pipe`）或 TCP `external-controller` + `secret`。<br>⚠️ Windows `curl.exe` **不支持** `--unix-socket` 访问 Named Pipe！必须用 Python `ctypes` (`CreateFileW`) 封装轻量 HTTP-over-Named-Pipe 客户端（支持 `Content-Length` 与 `chunked`） |
| **Claude Desktop 数据目录** | `~/Library/Application Support/Claude` | **重大差异（必须启动自动探测！）**：<br>1. 传统版：`%APPDATA%\Claude`<br>2. **MSIX 版**：`%LOCALAPPDATA%\Packages\Claude_<publisherId>\LocalCache\Roaming\Claude`<br>按实际存在且最新 `config.json` / `Local State` 自动判定，绝不写死 |
| **凭据与 Cookie 加密** | macOS Keychain 不动 + 换槽直接有效 | **DPAPI / Chrome ABE**：<br>• Claude Desktop 随槽位一起移动 `APP_SUPPORT\Local State` + `Network\Cookies` + `config.json` 即可免重登<br>• Chrome **绝不**替换 `User Data\Local State`；Chrome 完全退出后仅导出/回填 `Network\Cookies` 中 Claude 域名的原始 `encrypted_value` BLOB，同机 DPAPI/ABE 持续有效 |
| **Chrome 文件独占锁** | macOS 下只读 SQLite 可并发读取 | **重大差异**：Windows 下 Chrome 运行时独占锁定 `Network\Cookies`（`WinError 32`）。状态巡检遇锁必须优雅降级（不报错不崩接口）；切号时必须**硬确认 0 个 `chrome.exe` 且文件解锁**后才操作 |
| **进程优雅退出** | `osascript`（受 TCC 限制）+ `SIGTERM` | **Windows 更干净**：向顶层窗口发 `WM_CLOSE` 等 5s（让 Electron/Chrome 正常保存标签页与落盘）→ 对残留托盘/后台进程再发非强制 `taskkill` → 仅对顽固 Claude 进程 `taskkill /F /T`；**硬断言零进程 + 文件锁重试**（应对 Windows Defender 瞬时占锁） |
| **防直连健康审计** | LuLu + `/etc/hosts` | 审计 `MpsSvc` 服务与 Domain/Private/Public 启用态、规则组 `ClaudeGuard-AntiDirect`（Chrome+Claude Block Outbound + `mihomo*.exe` Allow Inbound）、计划任务 `ClaudeGuard-AntiDirect-AutoSync`、系统代理 `127.0.0.1:7890`、以及 `C:\Windows\System32\drivers\etc\hosts` |

---

## 3. 配置仓结构、严格隔离清单与残留裁剪

### 3.1 配置仓路径（必须与 `APP_SUPPORT` 同盘，保证 `O(1)` 原子重命名）
位于 `%USERPROFILE%\.claude-account-vault\`：
- `vault.json`、`guard-state.json`、`transaction.json`、`.switch.lock`（Windows 用 `msvcrt.locking`）
- `presets.json`（用户本地节点 IP ↔ 策略组预设，可由 UI 或手动维护）
- `shared-desktop-config.json`（仅同步 `mcpServers` 与 `coworkUserFilesPath`）
- `shared-cli-projects.json`（仅同步 `.claude.json` 中干净的项目信任与 MCP 子键）
- `ui-quota-cache.json`
- `slots\slot1\`, `slots\slot2\`, ...（含 `app_support\`、`cli\`、`chrome_ext\`）

### 3.2 Claude Desktop 共享 vs 隔离清单（完整吸收 macOS 实测教训）
- **保留共享（换仓不移动，`SHARED_APP_SUPPORT_ITEMS`）**：
  `claude-code`、`claude-code-spare`、`uv-runtime`、`worktree-dep-seed`、`ca-bundle.pem`、`terminal-shell-integration`、`git-worktrees.json`、`git-shadow`、`side-session-notes`、`Claude Extensions`、`Claude Extensions Settings`、`Extensions`、`Extensions Update Cache`、`dxt-staging`
- **跳过/清理锁文件（`EPHEMERAL_APP_SUPPORT_ITEMS`）**：
  `SingletonLock`、`SingletonCookie`、`SingletonSocket`、`lockfile`
- **⚠️ 严格按槽位隔离（绝不放入共享白名单）**：
  - `config.json`、`Local State`、`ant-did`、`plan-usage-history.json`
  - `Network\`、`IndexedDB\`、`Local Storage\`、`Session Storage\`、`Cache\`、`Code Cache\`、`GPUCache\`
  - `claude-code-sessions\<accountUuid>\`
  - **`claude_desktop_config.json`**（内含 `keptLaunchLatchedOrganization`、`*ByAccount`、`epitaxyPrefs.*.<uuid>`；整文件隔离，仅通过 `shared-desktop-config.json` 合并干净的 `mcpServers` 与 `coworkUserFilesPath`）
  - **`ccd-session-presets.json`**（内含 `byAccount` 多号 UUID）
  - **`scratch-workspaces`**（内含跨号工作区记录）
  - `logs\` 下除 `chrome-native-host.log` 外的所有日志
- **历史多号残留裁剪**（初始化 & 切号前执行，先备份到 `%USERPROFILE%\.claude-account-vault\trash-backup\<timestamp>\`）：
  1. `plan-usage-history.json` 只留当前 `orgUuid`；
  2. `config.json` 清除非当前 `orgUuid` 的 `dxt:allowlist*`；
  3. `claude_desktop_config.json` 清洗 `keptLaunchLatchedOrganization`、`*ByAccount`、`epitaxyPrefs.*` 异号 UUID；
  4. `ccd-session-presets.json` 清洗 `byAccount` 异号 UUID；
  5. `claude-code-sessions\` 归档异号 UUID 目录。

### 3.3 Claude Code CLI 与 Chrome 多 Profile 隔离
- **CLI**：共享 `%USERPROFILE%\.claude\projects\` 与 `CLAUDE.md`；隔离 `%USERPROFILE%\.claude.json`（保留合并项目工具/信任子键）、`.claude\.credentials.json` / `credentials.json` / `statsig` / `policy-limits.json*` / `remote-settings.json*`，以及 Windows 凭据管理器中 `Claude Code-credentials` / `Claude Code` 条目（`advapi32.dll` `CredEnumerateW`/`CredReadW`/`CredWriteW`/`CredDeleteW`）。
- **Chrome（`%LOCALAPPDATA%\Google\Chrome\User Data\` 下 `Default` 与 `Profile *`）**：
  - 5 个插件存储目录：`Local Extension Settings`、`Sync Extension Settings`、`Managed Extension Settings`、`Session Extension Settings`、`Storage\ext` 下的 `fcoeoabgfenejglbffodgkkbkcdhcgfn`；
  - 仅 Claude 域 / 插件 ID 的 `IndexedDB\` 子目录；
  - `Network\Cookies`（及旧版 `Cookies`）中仅匹配 6 个 Claude/Anthropic 域名的行（保留原始二进制 `encrypted_value` BLOB）。

---

## 4. 8 步 Fail-Closed 切号状态机（含 Windows 退出硬化）

1. **Step 1：活跃任务保护**（`force=False` 检查 20 秒内 `.jsonl` 写入及 ≥4 个 `claude-code` 子进程）。
2. **Step 2：Chrome 优雅退出 + 硬校验**（开启 `syncChromeExt` 且 `chrome.exe` 运行中）：
   - `force=False` → 返回 `needsConfirm: true`；
   - `force=True` → 枚举 `chrome.exe` 顶层窗口发 `WM_CLOSE` 等 5s → 若有托盘后台 `chrome.exe` 残留再发非强制 `taskkill /IM chrome.exe` 等 4s → **硬断言 0 个 `chrome.exe` 且 `Network\Cookies` 可独占打开**；退不出则**直接报错中止切号，绝不带锁操作 SQLite**！
3. **Step 3：先锁 `宿主机 Claude 门禁 -> REJECT` & 断开宿主机 Anthropic/Claude 连接**（若存在 VM 连接则严格跳过）。
4. **Step 4：彻底退出 Claude Desktop & 硬断言零残留**：
   - 进程扫描覆盖 `Claude.exe`、`claude.exe`、`AnthropicClaude\`、`WindowsApps\Claude_`、`claude-code(-spare)?`，**严格排除 `chrome-native-host.exe` 与管家自身**；
   - 发 `WM_CLOSE` 等 5s → 仍存活则 `taskkill /F /T /PID` → 硬断言 `get_claude_pids() == []`。
5. **Step 5：配额快照 + 残留裁剪 + 事务原子换仓（带 Windows 文件锁重试 `safe_move_with_retry` 与异常回滚）**；`syncSessionsOnSwitch` 默认 `false` 跳过导入他号会话。
6. **Step 6：通过 Clash Party MCP 联动切换 `Claude-Chrome 保护出口`**（Named Pipe 兜底），清理旧连接（同 IP 槽位仅清 Anthropic 连接）。
7. **Step 7：`127.0.0.1:7896` 实测出口 IPv4 + `loc != CN` + IPv6 阻断**；任一不通过保持 `REJECT` 禁止启动 Claude。
8. **Step 8：解锁 `宿主机 Claude 门禁 -> Claude-Chrome 保护出口` & 启动全新 Claude Desktop**（MSIX 用 `explorer.exe shell:AppsFolder\<AUMID>`，经典版用 `Claude.exe`），若 Step 2 关闭了 Chrome 则重新拉起 `chrome.exe`。

---

## 5. 后台守护、离线额度引擎与托盘外壳选型

- **后台防漂移线程**：与 `macos/server.py` `guard_monitor_loop` / `_guard_monitor_step` 保持完全一致（2s 链路变化即刻锁 `REJECT` + 45s 实测 `7896` + 纯超时防抖：间隔 2.5s 额外复测 2 次再落锁，但真正的 IP 错位 / CN / IPv6 泄漏依然 0 延迟秒锁秒报 + `lastBlockType == "timeout"` 恢复自动解锁 + Windows Toast 通知）；**关键避坑**：链路变化抢先锁 `REJECT` 之前必须先记录 `pre_blocked` 原状态并透传给 `evaluate_host_gate`，否则实测确认 IP 不符时会误判为「本来就锁着」而吞掉 Toast 告警与拦截计数！HTTP 写入静默捕获 `BrokenPipeError`/`ConnectionResetError`/`ConnectionAbortedError`，切号/熔断/自动恢复/对齐等关键事件统一写入 `%LOCALAPPDATA%\ClaudeHostAccountManager\server.log`（自动轮转，单文件 2 MiB，保留 3 份，对齐 macOS 的 `~/Library/Logs/ClaudeHostAccountManager/server.log`）。
- **纯本地 4 层额度引擎**：直接复用 `macos/server.py` 中的纯 Python Blink IndexedDB Snappy + LevelDB（`.ldb` + `.log`）解码器、`plan-usage-history.json`、会话 5h 限额覆盖、以及本地粘贴/手动校准（保留 `5h <= 5h30m` 上限与过期条目 `mtime` 封顶）。
- **Windows 原生托盘外壳（直接托管 `shared/ui.html` 三视图）**：
  - **首选**：**C# (.NET 8) WinForms + WebView2**（Windows 10/11 原生组件，`NotifyIcon` 托盘 + 任务栏上方精简弹窗 + 置顶浮窗 + 完整大窗 + 原生 Toast，且模态确认框打开期间锁定精简弹窗不因失焦收起；二期可无依赖扩展 `System.Windows.Automation` 画面读取）。
  - **备选（若无 .NET 8 SDK）**：Python `pystray` + `pywebview`（EdgeChromium / WebView2）+ `winotify`。

---

## 6. 分阶段开发与验收计划

### Phase 0：只读侦察（不做任何修改）
核实目标机 Clash Party IPC（Named Pipe 路径 / TCP / MCP 状态）、现有策略组与覆写、Claude Desktop 安装形态（MSIX vs Squirrel）、Chrome Profile、`ClaudeGuard-AntiDirect` 防火墙规则、Python 与 .NET 版本，向用户汇报并确认 `presets.json` 节点清单。

### Phase 1：对接 `claude-network-guard` 网络基座
若目标机尚未升级 `宿主机 Claude 门禁` 与 `7896` 探针，先应用 `claude-network-guard/clash/windows/host-claude-gate-override.js`（先备份 + `mihomo.exe -t` 校验 + API 零中断热重载），验证 `7896` IPv4/IPv6 与 `REJECT` 熔断（确认不伤 Chrome 非 Claude 网页）。

### Phase 2：`windows/backend/server.py` + `windows/tests/` 隔离单测
实现 Windows 后端引擎，并移植 `macos/tests/test_host_account_mgr.py` 的全部 6 大场景（基于 `CLAUDE_HOST_MGR_MOCK_HOME`，额外覆盖 Windows 文件锁重试、Chrome 锁拒绝中止、MSIX 路径探测、`ClaudeGuard-AntiDirect` 审计）且 100% 通过。

### Phase 3：`windows/shell/` 桌面托盘壳 + `shared/ui.html` 平台适配
构建托盘壳，拉起 `server.py --port 0` 读取 `READY <port>` 与注入 `CLAUDE_HOST_MGR_TOKEN`；在 `shared/ui.html` 中按后端返回 `platform: "windows" | "macos"` 展示对应的系统提示文案（保持 Mac 端完全兼容）。

### Phase 4：真机端到端验收
- [ ] 托盘图标与精简/浮窗/大窗三视图正常，模态确认框不因失焦关闭；
- [ ] 初始化槽位 1 不踢下线，自动裁剪历史多号 UUID 残留；
- [ ] Chrome 与 Claude 均开启时一键切号：二者均优雅退出、零锁文件报错、Chrome 重开无崩溃恢复条；
- [ ] 切槽后 Clash Party UI 同步高亮、`7896` 实测 IP 匹配、IPv6 阻断、Claude 为全新登录页、Chrome 的 Claude Cookie/插件隔离干净且其他网站保持登录；
- [ ] 人为切偏 Clash 节点 → 2 秒内自动 `REJECT` 熔断并弹 Windows 通知 → 切回后自动放行。
