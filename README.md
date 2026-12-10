# Claude Account Switcher（宿主机 Claude 账号管家）

跨平台（**macOS** / **Windows 10 & 11**）宿主机 Claude 多账号免清理秒切工具：
- **零跨 IP 串号**：严格 8 步 Fail-Closed 门禁状态机（先锁 `REJECT` → 退进程硬校验 → 原子换仓 → 切节点 → 7896 实测通过才放行启动）；
- **零远端 Anthropic API 请求**：离线解码本地 Blink IndexedDB Snappy + `plan-usage-history.json` 显示 5h/7d 额度与倒计时；
- **Chrome 同机多号防漏**：按槽位隔离 Claude 官方插件（5 个存储目录）、Claude 域 IndexedDB 与仅 Claude 域 Cookie 行，保留其他网站登录态与标签页；
- **默认不导入旧会话**（`syncSessionsOnSwitch: false`），保留共享项目记忆 `.claude/projects/*/memory/`；
- **持续后台防漂移守护**：2 秒监听 Clash 链路变化 + 45 秒实测 `7896` 出口（带 1.5s 瞬时超时重试与恢复自动解锁）。

---

## 与 `claude-network-guard` 的关系

本仓库专注**多账号切换与监控逻辑**，与网络基座仓库 `claude-network-guard` 通过 4 项标准契约解耦：
1. Clash 统一保护出口策略组：`Claude-Chrome 保护出口`（零 `DIRECT`，宿主机默认海外流量与 DoH 统一收敛于此，并在 Clash Party 置顶为 **第 1 位**）
2. Clash 熔断门禁策略组：`宿主机 Claude 门禁`（`Claude-Chrome 保护出口` / `REJECT`，在 Clash Party 固定为 **第 2 位**）
3. 本地只读出口探针监听：`127.0.0.1:7896`（SOCKS5，sub-rule `host-claude-egress`，常态下与 `7890` 出口 IP 一致）
4. 系统防直连审计锚点（macOS：`LuLu` + `/etc/hosts`；Windows：防火墙组 `ClaudeGuard-AntiDirect` + 系统代理 `127.0.0.1:7890` + `hosts`）

> 请先按 `claude-network-guard` 配好目标机器的网络门禁与防直连保护（并开启 Clash Party 的 **系统代理 + TUN 虚拟网卡 + MCP 服务**），再部署本仓库。

---

## 推荐日常用法（Clash Party + 账号管家 + 浏览器分工）

这套标准工作流在 macOS 与 Windows 10/11 上完全一致，目标是**「日常操作最简单，同时把跨 IP 串号与直连泄漏风险压到最低」**：

1. **单出口集中控制（不要再自己切代理）**
   - 启用 `claude-network-guard` 覆写后，宿主机只保留一个统一海外总出口 **`Claude-Chrome 保护出口`**（Clash Party 第 1 位），紧跟 **`宿主机 Claude 门禁`**（第 2 位），不再有单独的「宿主机出口」；
   - **原因**：避免宿主机默认出口和 Claude 出口选线不一致，导致 OAuth 登录回调、Claude Code 派生的 CLI/MCP 子进程或 DNS 解析串到别的 IP；
   - **日常操作**：在 Clash Party 开启 **MCP 服务**，切号时只需在账号管家一键点击目标槽位，管家会自动锁门禁 → 退进程 → 换仓 → 切 `Claude-Chrome 保护出口` → `7896` 实测通过后解锁放行。

2. **保持「系统代理 + 虚拟网卡（TUN）」双开（规则模式）**
   - **为什么必须双开**：**系统代理（`127.0.0.1:7890`）** 配合防直连防火墙保证 Clash 崩溃时 Chrome/Claude 立刻断网（宁断不直连）；**TUN 虚拟网卡**兜底接管不走系统代理的 Claude Code CLI、子进程、系统 53 端口 DNS 与国内软件分流（详尽原理解释见 `claude-network-guard/docs/tun-and-dns.md`）。

3. **浏览器分工（安全又省心）**
   - **Google Chrome（Claude 专用，建议设为系统默认浏览器）**：专用于 Claude 网页版 / OAuth 授权与海外站点；切号时账号管家只隔离 Chrome 里的 Claude 插件、IndexedDB 与 Claude 域 Cookie，保留其他网页登录态与标签页；锁门禁期间 Chrome 访问非 Claude 网页不断网。
   - **Firefox（日常纯直连自用浏览器）**：`claude-network-guard` 已在规则第 1 条内置 Firefox 100% 纯直连（`DIRECT`），建议用来逛国内网站、网银、办公后台、内网系统，完全不受代理切换影响；⚠️ **红线：严禁在 Firefox 中打开或登录 Claude**。

4. **切号会话同步的边界（本地 Code 会话 vs 云端 Projects / Chats）**
   - 默认 `syncSessionsOnSwitch: false`：切号后各账号槽位的会话列表彼此干净隔离，不互相污染；
   - 如果你在账号管家手动点击 **「同步会话」**，它同步的是**本机 `</> Code` 本地会话**（同时具备本地 `local_*.json` 与 `~/.claude/projects/` 下对应 `.jsonl` 文件的记录），方便切到新号后回看历史代码对话；
   - **云端 Claude Projects 与普通网页 Chats** 存储在 Anthropic 云端且严格按账号隔离，**无法也不会通过本地按钮跨号同步**；如需跨账号延续项目背景，建议把关键上下文沉淀在代码库文档或共享记忆目录 `~/.claude/projects/*/memory/` 中。

---

## 目录结构

```text
claude-account-switcher/
├── README.md
├── docs/
│   └── windows-dev-plan.md       # 给 Windows 端 Antigravity 的完整开发规范
├── shared/
│   ├── ui.html                   # macOS / Windows 共用三视图前端（托盘精简 / 置顶浮窗 / 完整大窗）
│   └── presets.example.json      # 节点 IP ↔ Clash 策略组映射模板（真实配置放 presets.local.json，已 gitignore）
├── macos/
│   ├── server.py                 # macOS 本地后端引擎
│   ├── main.swift                # macOS 原生菜单栏 + WKWebView + AX/Vision 壳
│   ├── build_app.py              # macOS .app 打包脚本（输出到 macos/dist/）
│   └── tests/
│       └── test_host_account_mgr.py  # 6 套隔离单元与集成测试（零碰真实配置）
└── windows/                      # Windows 10/11 端实现目录
    ├── README.md
    ├── backend/
    ├── shell/
    └── tests/
```

---

## 节点预设配置（脱敏隔离）

仓库内只提供 `shared/presets.example.json` 模板。在任意机器部署前，请将你自己的固定 IP 与 Clash 策略组映射写入以下任一路径（均已忽略、不会入库）：
1. `~/.claude-account-vault/presets.json`（推荐，全局生效，更新代码不丢失）
2. `shared/presets.local.json`（仓库本地覆盖）

---

## 多机 Git 协作规范

- `main`：稳定主干；
- **Windows 开发**：从 `main` 切出 `feat/windows-switcher` 分支，在 `windows/` 下实现并通过隔离单测后合入 `main`；
- **macOS 维护**：从 `main` 切出 `fix/macos-*` 分支，运行 `python3 macos/tests/test_host_account_mgr.py` 全绿后合入 `main`。

### macOS 运行隔离单元测试

```bash
python3 macos/tests/test_host_account_mgr.py
```

### Windows 端启动 Antigravity 开发提示词

在 Windows 克隆本仓库并切到 `feat/windows-switcher` 后，直接给 Windows 上的 Antigravity 发送：

> 请先阅读 `docs/windows-dev-plan.md`，并参考 `macos/server.py`、`shared/ui.html` 与配套 `claude-network-guard` 仓库的接口契约。请严格先执行 Phase 0 只读环境侦察并向我汇报，确认后再按 Phase 1~4 在 `windows/` 下分步开发、跑通隔离单元测试并提交到当前分支。
