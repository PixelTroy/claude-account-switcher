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
1. Clash 保护出口策略组：`Claude-Chrome 保护出口`（零 `DIRECT`）
2. Clash 熔断门禁策略组：`宿主机 Claude 门禁`（`Claude-Chrome 保护出口` / `REJECT`）
3. 本地只读出口探针监听：`127.0.0.1:7896`（SOCKS5，sub-rule `host-claude-egress`）
4. 系统防直连审计锚点（macOS：`LuLu` + `/etc/hosts`；Windows：防火墙组 `ClaudeGuard-AntiDirect` + 系统代理 `127.0.0.1:7890` + `hosts`）

> 请先按 `claude-network-guard` 配好目标机器的网络门禁与防直连保护，再部署本仓库。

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
