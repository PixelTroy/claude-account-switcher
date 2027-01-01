# Windows 宿主机 Claude 账号管家

面向 Windows 10/11 的本地宿主机 Claude 多账号切换器，配套 `claude-network-guard` 网络基座实现 **0 远端 Anthropic 请求**、**8 步 Fail-Closed 切号**、**Chrome 多 Profile 隔离** 与 **2s/45s 后台防漂移熔断**。

## 目录结构

- `backend/server.py`：Windows Python 3 核心引擎
  - Clash Party MCP 联动 + 纯 Python `ctypes` Win32 Named Pipe HTTP 客户端（支持 `Content-Length` 与 `chunked`）
  - 三级自动探测 Claude Desktop 数据目录：`%LOCALAPPDATA%\Claude-Data\claude_*`（MSIX v18+）、`%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude`、`%APPDATA%\Claude`
  - 严格排除 `chrome-native-host.exe` 与 `cowork-svc.exe`（`CoworkVMService`）
  - 8 步 Fail-Closed 切号状态机（含 Chrome 优雅退出 + `Network\Cookies` 独占解锁硬校验、`WinError 32` 文件锁重试、异常事务回滚、默认 `syncSessionsOnSwitch: false`）
  - 离线 Blink IndexedDB Snappy + LevelDB 额度解码器 + `plan-usage-history.json` + 校准解析
  - 非管理员可读的 Windows Defender 防火墙（`ClaudeGuard-AntiDirect`）与系统代理审计
- `shell/`：C# (`.NET 8`) WinForms + Edge WebView2 原生系统托盘外壳（托管 `shared/ui.html` 精简弹窗 / 置顶浮窗 / 完整大窗三视图，支持模态框防失焦收起与托盘实时状态图标）
- `tests/test_windows_account_mgr.py`：10 套基于 `CLAUDE_HOST_MGR_MOCK_HOME` 的完全隔离测试（不触碰真实用户目录、Clash 或外网）
- `build.ps1`：一键跑测试并发布到 `windows/dist/`（已 gitignore）

## 快速运行与测试

```powershell
# 1. 运行全部 10 套隔离单测
python windows\tests\test_windows_account_mgr.py

# 2. 构建发布（并自动跑单测）
powershell -ExecutionPolicy Bypass -File windows\build.ps1 -Test

# 3. 构建并启动托盘应用
powershell -ExecutionPolicy Bypass -File windows\build.ps1 -Run
```

> 个人固定节点预设请写在本地 `%USERPROFILE%\.claude-account-vault\presets.json`（参考 `shared/presets.example.json`），切勿提交进 Git 仓库。
