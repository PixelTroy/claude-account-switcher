# Windows 宿主机 Claude 账号管家

本目录由 Windows 端 Antigravity 在 `feat/windows-switcher` 分支下开发，完整需求、系统差异避坑指南、接口契约与分阶段验收清单请阅读：

- [../docs/windows-dev-plan.md](../docs/windows-dev-plan.md)
- 参考后端：[../macos/server.py](../macos/server.py)
- 复用前端：[../shared/ui.html](../shared/ui.html)
- 配套网络基座仓库：`claude-network-guard`（提供 `Claude-Chrome 保护出口`、`宿主机 Claude 门禁`、`127.0.0.1:7896` 探针与 `ClaudeGuard-AntiDirect` 防火墙规则组）

## 目标目录约定

- `backend/`：Windows Python 核心引擎（Named Pipe + MCP、MSIX/Squirrel 探测、8 步 Fail-Closed 切号、Chrome 锁校验、离线额度解码、防漂移守护）
- `shell/`：Windows 系统托盘壳（推荐 C# `.NET 8` WinForms + WebView2；若无 .NET SDK 可选 `pystray` + `pywebview`）
- `tests/`：基于 `CLAUDE_HOST_MGR_MOCK_HOME` 的隔离单元测试套件（绝不碰真实用户目录）
