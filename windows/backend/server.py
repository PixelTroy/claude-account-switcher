#!/usr/bin/env python3
"""Host Windows Claude Account Manager — Local 127.0.0.1 Backend Engine + Direct Clash Gate & Drift Guard.

Key Guarantees (ZERO remote Anthropic API calls, ZERO VM interference):
1. Direct Host Clash Party Gate ('宿主机 Claude 门禁': 'Claude-Chrome 保护出口' / 'REJECT') &
   dedicated local egress probe (127.0.0.1:7896 -> sub-rule 'host-claude-egress').
   - Switches Clash via Clash Party built-in MCP (127.0.0.1:28765/mcp) so Clash Party UI highlights
     refresh immediately, with pure-Python Win32 Named Pipe (ctypes CreateFileW) & TCP fallback.
   - Continuous 2s selector watch + 45s live 7896 IPv4/IPv6 drift probe (with 1.5s transient retry &
     timeout auto-recovery); auto-locks to REJECT & drops ONLY Host Anthropic/Claude connections.
2. Hardened Windows Process, MSIX & File-Lock Isolation:
   - Auto-detects Claude Desktop real data directory across:
     (a) %LOCALAPPDATA%\\Claude-Data\\claude_* (MSIX v18+ migrated data dir)
     (b) %LOCALAPPDATA%\\Packages\\Claude_*\\LocalCache\\Roaming\\Claude (classic MSIX)
     (c) %APPDATA%\\Claude (Squirrel / classic installer)
   - Strictly excludes Chrome's persistent `chrome-native-host.exe` & our own manager process.
   - Strict 8-step Fail-Closed order: Active work check -> Chrome graceful exit & exclusive Cookie
     lock assertion -> Lock REJECT & drop host Anthropic conns -> Quit Claude & hard assert 0 PIDs ->
     Atomic vault swap (with Windows file-lock retry & full rollback) -> Switch Clash node ->
     Live 7896 IPv4/loc/IPv6 verification -> Unlock -> Launch Claude (MSIX AUMID or EXE).
3. Strict Per-Slot Isolation + Shared Memories/Sessions:
   - Isolates `config.json`, `Local State`, `Network`, `IndexedDB`, `ant-did`, `ant-device-registry.json`,
     `plan-usage-history.json`, `claude-code-sessions/<uuid>`, `claude_desktop_config.json`
     (syncing ONLY clean mcpServers/coworkUserFilesPath), `ccd-session-presets.json`, `scratch-workspaces`,
     `logs/` (preserving `chrome-native-host.log`), `%USERPROFILE%\\.claude.json`, CLI credential files &
     Windows Credential Manager entries (`advapi32.dll`).
   - Default `syncSessionsOnSwitch: false`; shares `%USERPROFILE%\\.claude\\projects\\` memories & `.jsonl`.
   - Multi-profile Chrome isolation preserves `User Data\\Local State` (DPAPI/ABE intact) and non-Claude sites.
4. Pure-Local 4-Layer Quota Engine (0 remote Anthropic traffic):
   - Pure-Python Blink IndexedDB Snappy + LevelDB (.ldb + .log WAL) decoder, `plan-usage-history.json`,
     session 5h-limit override, and paste/manual calibration.
5. Non-Admin Windows Defender Firewall (`ClaudeGuard-AntiDirect`), AutoSync Task & System Proxy Audit.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import ctypes
from ctypes import wintypes
import datetime
import ipaddress
import json
import os
import re
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

if os.name == "nt":
    import msvcrt
    import winreg
else:
    msvcrt = None
    winreg = None

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
DETACHED_PROCESS = 0x00000008 if os.name == "nt" else 0
CREATE_NEW_PROCESS_GROUP = 0x00000200 if os.name == "nt" else 0

IS_MOCK = "CLAUDE_HOST_MGR_MOCK_HOME" in os.environ
HOME = Path(os.environ.get("CLAUDE_HOST_MGR_MOCK_HOME") or str(Path.home()))
if IS_MOCK:
    LOCAL_APP_DATA = HOME / "AppData/Local"
    ROAMING_APP_DATA = HOME / "AppData/Roaming"
else:
    LOCAL_APP_DATA = Path(os.environ.get("LOCALAPPDATA") or str(HOME / "AppData/Local"))
    ROAMING_APP_DATA = Path(os.environ.get("APPDATA") or str(HOME / "AppData/Roaming"))

CLAUDE_DIR = HOME / ".claude"
PROJECTS_ROOT = CLAUDE_DIR / "projects"
CLI_JSON = HOME / ".claude.json"
VAULT_ROOT = HOME / ".claude-account-vault"
VAULT_META = VAULT_ROOT / "vault.json"
GUARD_STATE_FILE = VAULT_ROOT / "guard-state.json"
TX_FILE = VAULT_ROOT / "transaction.json"
LOCK_FILE = VAULT_ROOT / ".switch.lock"
SHARED_CLI_PROJECTS = VAULT_ROOT / "shared-cli-projects.json"
SHARED_DESKTOP_CFG = VAULT_ROOT / "shared-desktop-config.json"
LEGACY_SESSIONS_DIR = VAULT_ROOT / "legacy-sessions"
UI_QUOTA_CACHE_FILE = VAULT_ROOT / "ui-quota-cache.json"
TRASH_BACKUP_ROOT = VAULT_ROOT / "trash-backup"
AUDIT_LOG_DIR = (VAULT_ROOT / "logs") if IS_MOCK else (LOCAL_APP_DATA / "ClaudeHostAccountManager")
AUDIT_LOG_FILE = AUDIT_LOG_DIR / "server.log"
SERVER_LOG_FILE = AUDIT_LOG_FILE
AUDIT_LOG_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per file
AUDIT_LOG_BACKUPS = 3
_AUDIT_LOG_LOCK = threading.Lock()
PROBE_TIMEOUT_RETRY_DELAYS = (2.5, 2.5)

CHROME_USER_DATA = LOCAL_APP_DATA / "Google/Chrome/User Data"
WIN_HOSTS_PATH = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32/drivers/etc/hosts"
ANTIDIRECT_RULE_GROUP = "ClaudeGuard-AntiDirect"
ANTIDIRECT_TASK_NAME = "ClaudeGuard-AntiDirect-AutoSync"
ANTIDIRECT_PERSIST_SCRIPT = Path(r"C:\ProgramData\ClaudeGuard-AntiDirect\sync_antidirect.ps1")

HOST_EXIT_GROUP = "Claude-Chrome 保护出口"
HOST_GATE_GROUP = "宿主机 Claude 门禁"
HOST_PROBE_PORT = 7896
VM_EXIT_GROUP = "VM 保护出口"
VM_GATE_GROUP = "VM Claude 门禁"
VM_ISOLATED_PORT = 7895

CLAUDE_EXT_ID = "fcoeoabgfenejglbffodgkkbkcdhcgfn"
CHROME_EXT_STORAGE_FOLDERS = (
    "Local Extension Settings",
    "Sync Extension Settings",
    "Managed Extension Settings",
    "Session Extension Settings",
    "Storage/ext",
)
CLAUDE_DOMAINS = (
    "claude.ai",
    "claude.com",
    "claude.app",
    "anthropic.com",
    "claudeusercontent.com",
    "claudemcpcontent.com",
)
ANTHROPIC_NETS = (
    ipaddress.ip_network("160.79.104.0/23"),
    ipaddress.ip_network("198.18.1.0/27"),
)

# Shared non-identity items inside Claude Desktop data dir.
# NOTE: `claude_desktop_config.json`, `ccd-session-presets.json`, `scratch-workspaces` are intentionally
# EXCLUDED because they embed per-account/org UUIDs. Clean shared keys of `claude_desktop_config.json`
# (mcpServers, coworkUserFilesPath) are synced via shared-desktop-config.json.
SHARED_APP_SUPPORT_ITEMS = frozenset({
    "claude-code",
    "claude-code-spare",
    "uv-runtime",
    "worktree-dep-seed",
    "ca-bundle.pem",
    "terminal-shell-integration",
    "git-worktrees.json",
    "git-shadow",
    "side-session-notes",
    "Claude Extensions",
    "Claude Extensions Settings",
    "Extensions",
    "Extensions Update Cache",
    "dxt-staging",
})

EPHEMERAL_APP_SUPPORT_ITEMS = frozenset({
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
    "lockfile",
})

CLI_ISOLATED_REL_PATHS = (
    ".claude/.credentials.json",
    ".claude/credentials.json",
    ".claude/.claude.json",
    ".claude/statsig",
    ".claude/policy-limits.json",
    ".claude/policy-limits.json.signature.json",
    ".claude/policy-limits.json.signature-iat.json",
    ".claude/policy-limits.json.stamp.json",
    ".claude/remote-settings.json",
    ".claude/remote-settings.json.synced-at",
    ".config/claude/credentials.json",
)

CLI_JSON_SHARED_KEYS = ("projects", "optionAsMetaKeyInstalled", "appleTerminalBackupPath")
CLI_PROJECT_SHARED_SUBKEYS = (
    "allowedTools",
    "mcpContextUris",
    "mcpServers",
    "enabledMcpjsonServers",
    "disabledMcpjsonServers",
    "hasTrustDialogAccepted",
    "hasClaudeMdExternalIncludesApproved",
    "hasClaudeMdExternalIncludesWarningShown",
)
CLI_CRED_TARGETS = ("Claude Code-credentials", "Claude Code")
DESKTOP_CFG_SHARED_TOP_KEYS = ("mcpServers", "coworkUserFilesPath")

SESSION_STRIP_KEYS = (
    "bridgeSessionIds",
    "error",
    "errorAt",
    "errorRows",
    "priorErrorMark",
    "envScopeId",
    "lastTurnCutShort",
)

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)

DEFAULT_NODE_PRESETS = [
    {"id": "node_a", "ip": "203.0.113.10", "label": "示例固定节点 A（家宽）", "clashGroup": "Fixed-Node-A", "paymentSafe": True},
    {"id": "node_b", "ip": "198.51.100.20", "label": "示例固定节点 B（家宽）", "clashGroup": "Fixed-Node-B", "paymentSafe": True},
]

# Dynamic Claude Desktop paths (initialized via refresh_claude_data_paths)
APP_SUPPORT = ROAMING_APP_DATA / "Claude"
CONFIG_JSON = APP_SUPPORT / "config.json"
DESKTOP_CFG_JSON = APP_SUPPORT / "claude_desktop_config.json"
CCD_PRESETS_JSON = APP_SUPPORT / "ccd-session-presets.json"
SESS_ROOT = APP_SUPPORT / "claude-code-sessions"
CLAUDE_INSTALL_KIND = "unknown"  # "msix-claude-data" | "msix-localcache" | "classic" | "unknown"


def _candidate_score(path: Path) -> tuple:
    """Rank Claude Desktop data directory candidates by presence of active identity files & recency."""
    if not path.is_dir():
        return (0, 0.0)
    markers = ("config.json", "Local State", "ant-did", "Preferences", "claude_desktop_config.json")
    found = 0
    latest_mtime = 0.0
    for m in markers:
        fp = path / m
        if fp.is_file():
            found += 1
            try:
                latest_mtime = max(latest_mtime, fp.stat().st_mtime)
            except OSError:
                pass
    if (path / "Network/Cookies").is_file() or (path / "Cookies").is_file():
        found += 1
        try:
            fp = (path / "Network/Cookies") if (path / "Network/Cookies").is_file() else (path / "Cookies")
            latest_mtime = max(latest_mtime, fp.stat().st_mtime)
        except OSError:
            pass
    if found == 0:
        # Ignore empty migrated directories that only contain .user-data-left.*
        try:
            entries = [x.name for x in path.iterdir() if not x.name.startswith(".user-data-left")]
            if not entries:
                return (0, 0.0)
            latest_mtime = path.stat().st_mtime
        except OSError:
            return (0, 0.0)
        return (1, latest_mtime)
    return (10 + found, latest_mtime)


def detect_claude_app_support(local_app_data: Path = None, roaming_app_data: Path = None) -> tuple:
    """Auto-detect Claude Desktop data directory across MSIX Claude-Data, MSIX LocalCache, and Classic Roaming."""
    override = os.environ.get("CLAUDE_HOST_MGR_APP_SUPPORT")
    if override and local_app_data is None and roaming_app_data is None:
        return Path(override), "override"

    lad = local_app_data or LOCAL_APP_DATA
    rad = roaming_app_data or ROAMING_APP_DATA

    candidates = []
    # 1. MSIX v18+ migrated data dir: %LOCALAPPDATA%\Claude-Data\claude_*
    claude_data_root = lad / "Claude-Data"
    if claude_data_root.is_dir():
        try:
            for d in sorted(claude_data_root.iterdir()):
                if d.is_dir() and d.name.lower().startswith("claude_"):
                    candidates.append((d, "msix-claude-data"))
        except OSError:
            pass

    # 2. Classic MSIX dir: %LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude
    pkgs_root = lad / "Packages"
    if pkgs_root.is_dir():
        try:
            for d in sorted(pkgs_root.iterdir()):
                if d.is_dir() and d.name.lower().startswith("claude_"):
                    cand = d / "LocalCache/Roaming/Claude"
                    if cand.is_dir():
                        candidates.append((cand, "msix-localcache"))
        except OSError:
            pass

    # 3. Classic Squirrel / EXE dir: %APPDATA%\Claude
    classic = rad / "Claude"
    if classic.is_dir():
        candidates.append((classic, "classic"))

    best_path, best_kind, best_score = None, "classic", (0, 0.0)
    for cand_path, kind in candidates:
        sc = _candidate_score(cand_path)
        if sc > best_score:
            best_score = sc
            best_path = cand_path
            best_kind = kind

    if best_path is not None:
        return best_path, best_kind
    if candidates:
        return candidates[0]
    return classic, "classic"


def refresh_claude_data_paths() -> Path:
    global APP_SUPPORT, CONFIG_JSON, DESKTOP_CFG_JSON, CCD_PRESETS_JSON, SESS_ROOT, CLAUDE_INSTALL_KIND
    APP_SUPPORT, CLAUDE_INSTALL_KIND = detect_claude_app_support()
    CONFIG_JSON = APP_SUPPORT / "config.json"
    DESKTOP_CFG_JSON = APP_SUPPORT / "claude_desktop_config.json"
    CCD_PRESETS_JSON = APP_SUPPORT / "ccd-session-presets.json"
    SESS_ROOT = APP_SUPPORT / "claude-code-sessions"
    return APP_SUPPORT


refresh_claude_data_paths()


def _load_node_presets() -> list:
    """Load node presets from local user/repo JSON (gitignored) with sanitized example fallback."""
    here = Path(__file__).resolve().parent
    repo_root = here.parent.parent
    candidates = [
        VAULT_ROOT / "presets.json",
        repo_root / "shared/presets.local.json",
        here / "presets.local.json",
        repo_root / "shared/presets.example.json",
    ]
    for p in candidates:
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list) and data:
                    return data
            except Exception:
                pass
    return list(DEFAULT_NODE_PRESETS)


NODE_PRESETS = _load_node_presets()
PRESET_BY_IP = {}
for _p in NODE_PRESETS:
    if isinstance(_p, dict) and _p.get("ip") and _p["ip"] not in PRESET_BY_IP:
        PRESET_BY_IP[_p["ip"]] = _p
PRESET_BY_CLASH = {p["clashGroup"]: p for p in NODE_PRESETS if isinstance(p, dict) and p.get("clashGroup")}


def _resolve_preset(ip: str, clash_group=None):
    """Resolve preset by exact (clashGroup, ip) first so multiple routes sharing one IP stay distinct."""
    cg = (clash_group or "").strip() if isinstance(clash_group, str) else ""
    if cg:
        by_cg = PRESET_BY_CLASH.get(cg)
        if by_cg and (not ip or by_cg.get("ip") == ip):
            return by_cg
    if clash_group is None:
        return PRESET_BY_IP.get(ip)
    return None

APP_TOKEN = os.environ.get("CLAUDE_HOST_MGR_TOKEN") or secrets.token_hex(24)
_HERE = Path(__file__).resolve().parent
_UI_CANDIDATES = (
    _HERE / "ui.html",
    _HERE.parent / "ui.html",
    _HERE.parent / "shared/ui.html",
    _HERE.parent.parent / "shared/ui.html",
)
UI_HTML_PATH = next((p for p in _UI_CANDIDATES if p.is_file()), _HERE.parent.parent / "shared/ui.html")

STATE_LOCK = threading.RLock()
AX_STATUS = {"trusted": None, "lastScanAt": 0, "lastHitAt": 0, "lastNodes": 0, "lastTextCount": 0}
_IDB_CACHE = {}
_AUX_CACHE = {"chrome": (0.0, None), "mem": (0.0, None), "fw": (0.0, None)}
LAST_EGRESS_PROBE = {"ip": "", "loc": "", "colo": "", "ipv6Blocked": True, "ipv6": "", "probedAt": "", "ts": 0.0}
GUARD_RUNTIME = {
    "guardAlive": True,
    "clashRunning": False,
    "hasGate": False,
    "gateState": "UNKNOWN",
    "gateNow": "",
    "manualLock": False,
    "blockReason": "",
    "hostSelector": "",
    "hostChain": "",
    "hostChoices": [],
    "vmSelector": "",
    "vmGateState": "",
    "mcpSyncEnabled": False,
    "blockedEvents": 0,
    "lastCheckAt": 0.0,
}
MOCK_CLASH_STATE = {
    "selector": os.environ.get("CLAUDE_HOST_MGR_MOCK_CLASH_GROUP", "Fixed-Node-A"),
    "gate": "Claude-Chrome 保护出口",
    "ip": os.environ.get("CLAUDE_HOST_MGR_MOCK_EXIT_IP", "203.0.113.10"),
    "loc": os.environ.get("CLAUDE_HOST_MGR_MOCK_LOC", "US"),
    "ipv6": os.environ.get("CLAUDE_HOST_MGR_MOCK_IPV6", ""),
    "closedConns": 0,
    "vmClosedConns": 0,
}
NOTIFIED_EVENTS = set()


# ============================================================================
# Logging, File-Lock Retry & Utilities
# ============================================================================

def audit_log(event: str, detail: str = ""):
    """Append a structured timestamped line to rotating server.log (2 MiB x 3 backups, never raises or logs secrets)."""
    try:
        ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        clean_detail = " ".join(str(detail or "").splitlines()).strip()
        line = f"[{ts}] {event}" + (f" {clean_detail}" if clean_detail else "") + "\n"
        with _AUDIT_LOG_LOCK:
            AUDIT_LOG_DIR.mkdir(parents=True, exist_ok=True)
            if AUDIT_LOG_FILE.is_file() and AUDIT_LOG_FILE.stat().st_size >= AUDIT_LOG_MAX_BYTES:
                for idx in range(AUDIT_LOG_BACKUPS, 0, -1):
                    src = AUDIT_LOG_FILE if idx == 1 else AUDIT_LOG_DIR / f"server.log.{idx - 1}"
                    dst = AUDIT_LOG_DIR / f"server.log.{idx}"
                    if src.is_file():
                        for attempt in range(4):
                            try:
                                os.replace(str(src), str(dst))
                                break
                            except OSError as e:
                                if not _is_transient_win_lock(e) or attempt == 3:
                                    break
                                time.sleep(0.05)
            with AUDIT_LOG_FILE.open("a", encoding="utf-8") as fh:
                fh.write(line)
    except Exception:
        pass


def log_event(msg: str):
    parts = str(msg or "").split(":", 1)
    if len(parts) == 2 and parts[0].strip():
        audit_log(parts[0].strip(), parts[1].strip())
    else:
        audit_log("INFO", str(msg or ""))


def _is_transient_win_lock(err: BaseException) -> bool:
    if isinstance(err, PermissionError):
        return True
    if isinstance(err, OSError):
        winerr = getattr(err, "winerror", None)
        if winerr in (5, 32, 33, 145):  # ACCESS_DENIED, SHARING_VIOLATION, LOCK_VIOLATION, DIR_NOT_EMPTY
            return True
    return False


def safe_move_with_retry(src: Path, dst: Path, retries: int = 12, delay: float = 0.25):
    """Move file or directory with Windows Defender / transient handle-lock retry."""
    src_s, dst_s = str(src), str(dst)
    last_err = None
    for attempt in range(retries):
        try:
            shutil.move(src_s, dst_s)
            return
        except OSError as e:
            last_err = e
            if not _is_transient_win_lock(e) or attempt == retries - 1:
                raise
            time.sleep(min(delay * (1.25 ** attempt), 1.0))
    if last_err:
        raise last_err


def safe_remove_with_retry(path: Path, retries: int = 12, delay: float = 0.25):
    """Remove file or directory tree with Windows transient handle-lock retry."""
    last_err = None
    for attempt in range(retries):
        try:
            if not path.exists() and not path.is_symlink():
                return
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
            return
        except OSError as e:
            last_err = e
            if not _is_transient_win_lock(e) or attempt == retries - 1:
                raise
            time.sleep(min(delay * (1.25 ** attempt), 1.0))
    if last_err:
        raise last_err


def atomic_write_json(path: Path, data, retries: int = 8):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    last_err = None
    for attempt in range(retries):
        try:
            os.replace(tmp, path)
            return
        except OSError as e:
            last_err = e
            if not _is_transient_win_lock(e) or attempt == retries - 1:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            time.sleep(0.15 * (attempt + 1))
    if last_err:
        raise last_err


def read_json_safe(path: Path, default=None):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _can_open_exclusive(path: Path) -> bool:
    """Verify a file is not exclusively held by another process (Windows ShareMode=0 check)."""
    if not path.is_file():
        return True
    if IS_MOCK:
        if os.environ.get("CLAUDE_HOST_MGR_MOCK_COOKIE_LOCKED") == "1" and "cookies" in path.name.lower():
            return False
        return True
    if os.name == "nt":
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = wintypes.HANDLE
        GENERIC_READ = 0x80000000
        GENERIC_WRITE = 0x40000000
        OPEN_EXISTING = 3
        INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
        handle = k32.CreateFileW(str(path), GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
        if handle == INVALID_HANDLE_VALUE or handle == 0:
            return False
        k32.CloseHandle(handle)
        return True
    return True


def notify_windows(title: str, message: str, *, sound: str = ""):
    """Best-effort Windows Toast notification (non-blocking, silently skipped in mock mode)."""
    if IS_MOCK or os.environ.get("CLAUDE_HOST_MGR_NO_NOTIFY") == "1" or os.name != "nt":
        return
    t = (title or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("'", "''")
    m = (message or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("'", "''")
    audio = sound or ("ms-winsoundevent:Notification.Reminder" if "⛔" in (title or "") else "ms-winsoundevent:Notification.Default")
    a = audio.replace("'", "''")
    # Use PowerShell's registered AppUserModelID so Windows 10/11 always delivers the Toast without Start Menu registration.
    app_id = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe"
    ps = (
        "$ErrorActionPreference='SilentlyContinue';"
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;"
        "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument;"
        f"$xml.LoadXml('<toast><visual><binding template=\"ToastText02\"><text id=\"1\">{t}</text><text id=\"2\">{m}</text></binding></visual><audio src=\"{a}\"/></toast>');"
        "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml);"
        f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{app_id}').Show($toast)"
    )
    try:
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def is_claude_host(host: str) -> bool:
    h = (host or "").strip().lower().lstrip(".")
    return any(h == d or h.endswith("." + d) for d in CLAUDE_DOMAINS)


def is_anthropic_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return any(addr in net for net in ANTHROPIC_NETS)
    except ValueError:
        return False


def get_slot_ids(meta: dict) -> list:
    if not isinstance(meta, dict) or not isinstance(meta.get("slots"), dict):
        return []
    order = meta.get("slotOrder")
    slots = meta["slots"]
    if isinstance(order, list):
        ids = [s for s in order if s in slots]
        for k in slots:
            if k not in ids:
                ids.append(k)
        return ids
    return list(slots.keys())


def load_guard_persisted() -> dict:
    doc = read_json_safe(GUARD_STATE_FILE, {}) or {}
    return {
        "manualLock": bool(doc.get("manualLock", False)),
        "blockedEvents": int(doc.get("blockedEvents", 0)),
        "lastBlockType": str(doc.get("lastBlockType") or ""),
        "lastBlockReason": str(doc.get("lastBlockReason") or ""),
    }


def save_guard_persisted(manual_lock: bool, blocked_events: int, last_block_type: str = "", last_block_reason: str = ""):
    VAULT_ROOT.mkdir(parents=True, exist_ok=True)
    atomic_write_json(GUARD_STATE_FILE, {
        "manualLock": bool(manual_lock),
        "blockedEvents": int(blocked_events),
        "lastBlockType": str(last_block_type or ""),
        "lastBlockReason": str(last_block_reason or ""),
        "updatedAt": datetime.datetime.now().astimezone().isoformat(),
    })


class _FileSwitchLock:
    """Cross-process non-blocking lock using msvcrt.locking on Windows."""
    def __init__(self, path: Path):
        self.path = path
        self.fp = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fp = self.path.open("a+b")
        self.fp.seek(0)
        if self.path.stat().st_size == 0:
            self.fp.write(b"0")
            self.fp.flush()
            self.fp.seek(0)
        if msvcrt is not None:
            try:
                msvcrt.locking(self.fp.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                self.fp.close()
                self.fp = None
                raise RuntimeError("另一个切号操作正在进行中")
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fp is not None:
            try:
                if msvcrt is not None:
                    self.fp.seek(0)
                    msvcrt.locking(self.fp.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            try:
                self.fp.close()
            except OSError:
                pass
            self.fp = None


# ============================================================================
# Clash Party Discovery, Pure-Python Win32 Named Pipe HTTP Client & MCP UI Sync
# ============================================================================

def find_clash_party_dir() -> Path:
    """Locate Clash Party data directory (%APPDATA%\\mihomo-party or portable data\\)."""
    if IS_MOCK:
        return ROAMING_APP_DATA / "mihomo-party"
    candidates = [
        ROAMING_APP_DATA / "mihomo-party",
        ROAMING_APP_DATA / "clash-party",
    ]
    for c in candidates:
        if (c / "config.yaml").is_file():
            return c
    # Check portable install next to running Clash Party.exe
    for _, exe, _ in _enum_processes_win32():
        if exe and Path(exe).name.lower() in ("clash party.exe", "mihomo-party.exe"):
            port_data = Path(exe).parent / "data"
            if (port_data / "config.yaml").is_file():
                return port_data
    return candidates[0]


def _enum_named_pipes_win32() -> list:
    """Enumerate Windows \\\\.\\pipe\\* using pure ctypes FindFirstFileW/FindNextFileW."""
    if os.name != "nt":
        return []
    k32 = ctypes.windll.kernel32
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    class WIN32_FIND_DATAW(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("dwReserved0", wintypes.DWORD),
            ("dwReserved1", wintypes.DWORD),
            ("cFileName", wintypes.WCHAR * 260),
            ("cAlternateFileName", wintypes.WCHAR * 14),
        ]

    k32.FindFirstFileW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(WIN32_FIND_DATAW)]
    k32.FindFirstFileW.restype = wintypes.HANDLE
    k32.FindNextFileW.argtypes = [wintypes.HANDLE, ctypes.POINTER(WIN32_FIND_DATAW)]
    k32.FindNextFileW.restype = wintypes.BOOL
    k32.FindClose.argtypes = [wintypes.HANDLE]

    data = WIN32_FIND_DATAW()
    h = k32.FindFirstFileW(r"\\.\pipe\*", ctypes.byref(data))
    if h == INVALID_HANDLE_VALUE:
        return []
    out = []
    try:
        while True:
            out.append(r"\\.\pipe\\" + data.cFileName)
            if not k32.FindNextFileW(h, ctypes.byref(data)):
                break
    finally:
        k32.FindClose(h)
    return out


def parse_http_response_bytes(raw: bytes) -> tuple:
    """Parse HTTP/1.1 response bytes supporting Content-Length, Transfer-Encoding: chunked, and 204."""
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        return 0, "", raw.decode("utf-8", errors="replace")
    hdr_bytes = raw[:sep]
    body_bytes = raw[sep + 4:]
    hdr_lines = hdr_bytes.decode("latin-1", errors="replace").split("\r\n")
    status = 0
    if hdr_lines:
        m = re.match(r"HTTP/\d\.\d\s+(\d+)", hdr_lines[0])
        if m:
            status = int(m.group(1))
    headers = {}
    for ln in hdr_lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    if "chunked" in headers.get("transfer-encoding", "").lower():
        out = bytearray()
        pos = 0
        n = len(body_bytes)
        while pos < n:
            eol = body_bytes.find(b"\r\n", pos)
            if eol < 0:
                break
            sz_line = body_bytes[pos:eol].split(b";", 1)[0].strip()
            if not sz_line:
                pos = eol + 2
                continue
            try:
                sz = int(sz_line, 16)
            except ValueError:
                break
            pos = eol + 2
            if sz == 0:
                break
            out.extend(body_bytes[pos:pos + sz])
            pos += sz + 2
        return status, headers.get("content-type", ""), out.decode("utf-8", errors="replace")

    if "content-length" in headers:
        try:
            cl = int(headers["content-length"])
            body_bytes = body_bytes[:cl]
        except ValueError:
            pass
    return status, headers.get("content-type", ""), body_bytes.decode("utf-8", errors="replace")


def named_pipe_http_request(pipe_path: str, method: str, endpoint: str, body=None, secret: str = "", timeout_ms: int = 4000) -> tuple:
    """Send an HTTP/1.1 request over a Windows Named Pipe using ctypes CreateFileW/ReadFile/WriteFile."""
    if os.name != "nt":
        return False, "", "Named Pipe only supported on Windows"
    k32 = ctypes.windll.kernel32
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    ERROR_PIPE_BUSY = 231
    ERROR_BROKEN_PIPE = 109
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    k32.WaitNamedPipeW.restype = wintypes.BOOL
    k32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    k32.WriteFile.restype = wintypes.BOOL
    k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    k32.ReadFile.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]

    handle = INVALID_HANDLE_VALUE
    deadline = time.time() + (timeout_ms / 1000.0)
    while time.time() < deadline:
        handle = k32.CreateFileW(pipe_path, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, 0, None)
        if handle != INVALID_HANDLE_VALUE:
            break
        err = ctypes.get_last_error() or k32.GetLastError()
        if err == ERROR_PIPE_BUSY:
            k32.WaitNamedPipeW(pipe_path, 500)
            continue
        return False, "", f"CreateFileW({pipe_path}) failed WinError={err}"
    if handle == INVALID_HANDLE_VALUE:
        return False, "", f"Timeout connecting to pipe {pipe_path}"

    try:
        payload = b""
        hdr = f"{method} {endpoint} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        if secret:
            hdr += f"Authorization: Bearer {secret}\r\n"
        if body is not None:
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdr += f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
        hdr += "\r\n"
        req_bytes = hdr.encode("ascii") + payload

        total_written = 0
        while total_written < len(req_bytes):
            chunk = req_bytes[total_written:]
            written = wintypes.DWORD(0)
            ok = k32.WriteFile(handle, chunk, len(chunk), ctypes.byref(written), None)
            if not ok:
                return False, "", f"WriteFile failed WinError={k32.GetLastError()}"
            total_written += written.value

        resp = bytearray()
        buf = ctypes.create_string_buffer(16384)
        while True:
            read_n = wintypes.DWORD(0)
            ok = k32.ReadFile(handle, buf, 16384, ctypes.byref(read_n), None)
            if not ok:
                err = k32.GetLastError()
                if err == ERROR_BROKEN_PIPE:
                    break
                if resp:
                    break
                return False, "", f"ReadFile failed WinError={err}"
            if read_n.value == 0:
                break
            resp.extend(buf.raw[:read_n.value])

        status, _, body_text = parse_http_response_bytes(bytes(resp))
        if 200 <= status < 300:
            return True, body_text, ""
        return False, body_text, f"HTTP {status}: {body_text[:200]}"
    finally:
        k32.CloseHandle(handle)


def _read_yaml_scalar(path: Path, key: str) -> str:
    if not path.is_file():
        return ""
    try:
        pat = re.compile(rf"^{re.escape(key)}\s*:\s*(.+?)\s*$")
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = pat.match(line.strip())
            if m:
                return m.group(1).strip().strip("'\"")
    except OSError:
        pass
    return ""


def find_clash_ipc() -> dict:
    """Discover Mihomo IPC endpoint: Named Pipe (preferred) or TCP external-controller."""
    if IS_MOCK:
        return {"kind": "mock", "target": r"\\.\pipe\MihomoParty\mock-mihomo", "secret": ""}

    mp_dir = find_clash_party_dir()
    work_cfg = mp_dir / "work/config.yaml"
    mh_cfg = mp_dir / "mihomo.yaml"
    secret = _read_yaml_scalar(work_cfg, "secret") or _read_yaml_scalar(mh_cfg, "secret")

    # 1. Explicit external-controller-pipe in work/config.yaml
    pipe_cfg = _read_yaml_scalar(work_cfg, "external-controller-pipe")
    if pipe_cfg:
        full_pipe = pipe_cfg if pipe_cfg.startswith(r"\\.\pipe\\") else (r"\\.\pipe\\" + pipe_cfg.lstrip("\\"))
        return {"kind": "pipe", "target": full_pipe, "secret": secret}

    # 2. Live enumerated MihomoParty Named Pipes
    pipes = [p for p in _enum_named_pipes_win32() if "mihomo" in p.lower() and "helper" not in p.lower()]
    if pipes:
        # Prefer MihomoParty\mihomo-* pipes
        pipes.sort(key=lambda s: (0 if "mihomoparty" in s.lower() else 1, s), reverse=False)
        return {"kind": "pipe", "target": pipes[0], "secret": secret}

    # 3. Fallback TCP external-controller
    ext_ctrl = _read_yaml_scalar(work_cfg, "external-controller") or _read_yaml_scalar(mh_cfg, "external-controller")
    if ext_ctrl and ":" in ext_ctrl:
        if ext_ctrl.startswith(":"):
            ext_ctrl = "127.0.0.1" + ext_ctrl
        return {"kind": "tcp", "target": ext_ctrl, "secret": secret}

    return {}


def clash_api(ipc: dict, method: str, endpoint: str, body=None, timeout: int = 4) -> tuple:
    if IS_MOCK:
        return True, "{}", ""
    if not ipc or not ipc.get("target"):
        return False, "", "Clash IPC (Named Pipe / TCP) not found"

    if ipc["kind"] == "pipe":
        return named_pipe_http_request(
            ipc["target"], method, endpoint, body=body, secret=ipc.get("secret", ""), timeout_ms=timeout * 1000
        )

    # TCP external-controller fallback (strictly bypass system proxy!)
    url = f"http://{ipc['target']}{endpoint}"
    headers = {}
    if ipc.get("secret"):
        headers["Authorization"] = f"Bearer {ipc['secret']}"
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return True, resp.read().decode("utf-8", errors="replace"), ""
    except urllib.error.HTTPError as e:
        return False, "", f"HTTP {e.code}: {e.read().decode('utf-8', errors='replace')[:200]}"
    except Exception as e:
        return False, "", str(e)


def read_clash_party_mcp() -> tuple:
    """Read Clash Party built-in local MCP config (127.0.0.1:28765/mcp) for live UI refresh."""
    if IS_MOCK:
        return True, 28765, "mock-token"
    cfg_path = find_clash_party_dir() / "config.yaml"
    enabled, port, token = False, 28765, ""
    try:
        if not cfg_path.is_file():
            return False, 28765, ""
        for line in cfg_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if s.startswith("mcpEnabled:"):
                enabled = s.split(":", 1)[1].strip().lower() == "true"
            elif s.startswith("mcpPort:"):
                v = s.split(":", 1)[1].strip().strip("'\"")
                if v.isdigit():
                    port = int(v)
            elif s.startswith("mcpToken:"):
                token = s.split(":", 1)[1].strip().strip("'\"")
    except OSError:
        return False, 28765, ""
    return enabled, port, token


def clash_change_proxy_with_ui_sync(ipc: dict, group: str, target: str) -> tuple:
    """Switch proxy via Clash Party MCP (syncs Clash Party UI immediately) with Named Pipe fallback."""
    if IS_MOCK:
        if group == HOST_GATE_GROUP:
            MOCK_CLASH_STATE["gate"] = target
        elif group == HOST_EXIT_GROUP:
            MOCK_CLASH_STATE["selector"] = target
            p = PRESET_BY_CLASH.get(target)
            if p:
                MOCK_CLASH_STATE["ip"] = p["ip"]
        return True, ""

    mcp_on, mcp_port, mcp_token = read_clash_party_mcp()
    if mcp_on and mcp_token:
        rpc_body = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "call",
                "arguments": {
                    "method": "mihomoChangeProxy",
                    "args": [group, target],
                    "confirm": True,
                },
            },
        }, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{mcp_port}/mcp",
            data=rpc_body,
            headers={
                "Authorization": f"Bearer {mcp_token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=2.5) as resp:
                txt = resp.read().decode("utf-8", errors="replace")
                if resp.status == 200 and '"isError":true' not in txt:
                    return True, ""
        except Exception:
            pass

    enc = urllib.parse.quote(group, safe="")
    ok, _, err = clash_api(ipc, "PUT", f"/proxies/{enc}", {"name": target})
    return ok, err


def inspect_clash_host(ipc: dict) -> dict:
    if IS_MOCK:
        sel = MOCK_CLASH_STATE["selector"]
        gate = MOCK_CLASH_STATE["gate"]
        return {
            "ok": True,
            "hasGate": True,
            "gateNow": gate,
            "gateState": "BLOCKED" if gate == "REJECT" else "ALLOW",
            "hostSelector": sel,
            "hostChain": f"{HOST_EXIT_GROUP} -> {sel}",
            "hostChoices": [p["clashGroup"] for p in NODE_PRESETS if p.get("clashGroup")],
            "vmSelector": "",
            "vmGateState": "",
            "mcpSyncEnabled": True,
        }

    if not ipc or not ipc.get("target"):
        return {"ok": False, "error": "Clash Party 未运行"}
    ok, out, err = clash_api(ipc, "GET", "/proxies")
    if not ok:
        return {"ok": False, "error": f"Clash API 不可达: {err.strip()}"}
    proxies = json.loads(out).get("proxies", {})
    cc_grp = proxies.get(HOST_EXIT_GROUP)
    gate_grp = proxies.get(HOST_GATE_GROUP)
    vm_grp = proxies.get(VM_EXIT_GROUP)
    vm_gate = proxies.get(VM_GATE_GROUP)
    if not isinstance(cc_grp, dict):
        return {"ok": False, "error": f"未找到 {HOST_EXIT_GROUP}"}

    first_hop = cc_grp.get("now") or ""
    chain = [HOST_EXIT_GROUP]
    cur = first_hop
    seen = {HOST_EXIT_GROUP}
    while cur and cur not in seen:
        chain.append(cur)
        seen.add(cur)
        nxt = proxies.get(cur)
        if not isinstance(nxt, dict) or not nxt.get("now"):
            break
        cur = nxt.get("now")

    gate_now = gate_grp.get("now", "") if isinstance(gate_grp, dict) else ""
    vm_gate_now = vm_gate.get("now", "") if isinstance(vm_gate, dict) else ""
    mcp_on, _, mcp_tok = read_clash_party_mcp()
    return {
        "ok": True,
        "hasGate": isinstance(gate_grp, dict) and "REJECT" in (gate_grp.get("all") or []),
        "gateNow": gate_now,
        "gateState": "BLOCKED" if gate_now == "REJECT" else ("ALLOW" if gate_now else "MISSING"),
        "hostSelector": first_hop,
        "hostChain": " -> ".join(chain),
        "hostChoices": [c for c in (cc_grp.get("all") or []) if c not in ("DIRECT", "🎯 本地直连", "🎯 全球直连", "REJECT", "REJECT-DROP")],
        "vmSelector": vm_grp.get("now", "") if isinstance(vm_grp, dict) else "",
        "vmGateState": "BLOCKED" if vm_gate_now == "REJECT" else ("ALLOW" if vm_gate_now else ""),
        "mcpSyncEnabled": bool(mcp_on and mcp_tok),
    }


def _is_vm_connection(conn: dict) -> bool:
    """Strictly identify VM connections so Host operations NEVER disrupt any isolated VM!"""
    chains = conn.get("chains") or []
    meta = conn.get("metadata") or {}
    in_name = (meta.get("inboundName") or "").lower()
    in_port = str(meta.get("inboundPort") or "")
    return (
        VM_EXIT_GROUP in chains
        or VM_GATE_GROUP in chains
        or str(VM_ISOLATED_PORT) in in_name
        or in_port == str(VM_ISOLATED_PORT)
    )


def close_host_claude_connections(ipc: dict, drop_all_host_cc: bool = False) -> int:
    """Close ONLY Host Anthropic/Claude connections (or all Host Claude-Chrome on node switch). NEVER touches VM!"""
    if IS_MOCK:
        MOCK_CLASH_STATE["closedConns"] += 1
        return 1
    if not ipc or not ipc.get("target"):
        return 0
    ok, out, _ = clash_api(ipc, "GET", "/connections")
    if not ok:
        return 0
    conns = json.loads(out).get("connections") or []
    closed = 0
    for c in conns:
        cid = c.get("id")
        if not cid or _is_vm_connection(c):
            continue
        chains = c.get("chains") or []
        meta = c.get("metadata") or {}
        host = (meta.get("host") or "").lower()
        sniff = (meta.get("sniffHost") or "").lower()
        dst_ip = (meta.get("destinationIP") or "").strip()
        proc = (meta.get("process") or "").lower()
        ppath = (meta.get("processPath") or "").lower().replace("\\", "/")

        is_host_gate = HOST_GATE_GROUP in chains
        is_host_cc = HOST_EXIT_GROUP in chains
        is_ant = is_claude_host(host) or is_claude_host(sniff) or is_anthropic_ip(dst_ip)
        is_claude_proc = (
            proc in ("claude.exe", "claude", "cowork-svc.exe")
            or "/windowsapps/claude_" in ppath
            or "/anthropicclaude/" in ppath
            or "/claude-data/" in ppath
            or "/claude/claude-code" in ppath
        )
        is_chrome_proc = (
            proc == "chrome.exe"
            or "/google/chrome/application/" in ppath
        )

        should_close = is_host_gate or is_ant or is_claude_proc or (drop_all_host_cc and (is_host_cc or is_chrome_proc))
        if should_close:
            if clash_api(ipc, "DELETE", f"/connections/{cid}")[0]:
                closed += 1
    return closed


def set_host_gate_reject(ipc: dict) -> tuple:
    ok, err = clash_change_proxy_with_ui_sync(ipc, HOST_GATE_GROUP, "REJECT")
    closed = close_host_claude_connections(ipc, drop_all_host_cc=False)
    return ok, closed, err


def set_host_gate_allow(ipc: dict) -> tuple:
    return clash_change_proxy_with_ui_sync(ipc, HOST_GATE_GROUP, HOST_EXIT_GROUP)


def switch_host_selector(ipc: dict, target_group: str) -> tuple:
    ok, err = clash_change_proxy_with_ui_sync(ipc, HOST_EXIT_GROUP, target_group)
    if not ok:
        return False, 0, err
    closed = close_host_claude_connections(ipc, drop_all_host_cc=True)
    return True, closed, ""


def _find_curl_exe() -> str:
    sys_curl = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32/curl.exe"
    if sys_curl.is_file():
        return str(sys_curl)
    return shutil.which("curl.exe") or shutil.which("curl") or "curl.exe"


def probe_host_claude_egress(force: bool = False) -> dict:
    """Probe REAL live IPv4 & IPv6 block of 'Claude-Chrome 保护出口' strictly via 127.0.0.1:7896 (0 Anthropic calls!)."""
    global LAST_EGRESS_PROBE
    now = time.time()
    if not force and LAST_EGRESS_PROBE["ts"] and (now - LAST_EGRESS_PROBE["ts"]) < 12.0:
        return dict(LAST_EGRESS_PROBE)

    if IS_MOCK:
        ip = os.environ.get("CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE") or MOCK_CLASH_STATE["ip"]
        loc = os.environ.get("CLAUDE_HOST_MGR_MOCK_LOC", MOCK_CLASH_STATE["loc"])
        ipv6 = os.environ.get("CLAUDE_HOST_MGR_MOCK_IPV6", MOCK_CLASH_STATE["ipv6"])
        LAST_EGRESS_PROBE = {
            "ip": ip, "loc": loc, "colo": "MOCK",
            "ipv6Blocked": not bool(ipv6), "ipv6": ipv6,
            "probedAt": datetime.datetime.now().astimezone().isoformat(),
            "ts": now,
        }
        return dict(LAST_EGRESS_PROBE)

    curl = _find_curl_exe()
    # Keep minimal clean env (SystemRoot required for Windows Schannel/DNS) without HTTP_PROXY leakage!
    clean_env = {"SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"), "PATH": os.environ.get("SystemRoot", r"C:\Windows") + r"\System32"}

    ip, loc, colo = "", "", ""
    for trace_url, cto, mto in (
        ("https://www.cloudflare.com/cdn-cgi/trace", "5", "8"),
        ("https://1.1.1.1/cdn-cgi/trace", "5", "7"),
    ):
        try:
            r = subprocess.run(
                [
                    curl, "-q", "-4", "-fsS", "--noproxy", "",
                    "--proxy", f"socks5h://127.0.0.1:{HOST_PROBE_PORT}",
                    "--connect-timeout", cto, "--max-time", mto,
                    trace_url,
                ],
                capture_output=True, text=True, env=clean_env, timeout=int(mto) + 2,
                creationflags=CREATE_NO_WINDOW,
            )
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    if line.startswith("ip="):
                        ip = line[3:].strip()
                    elif line.startswith("loc="):
                        loc = line[4:].strip()
                    elif line.startswith("colo="):
                        colo = line[5:].strip()
                if ip:
                    break
        except Exception:
            pass

    if not ip:
        try:
            r2 = subprocess.run(
                [
                    curl, "-q", "-4", "-fsS", "--noproxy", "",
                    "--proxy", f"socks5h://127.0.0.1:{HOST_PROBE_PORT}",
                    "--connect-timeout", "4", "--max-time", "6",
                    "https://api.ipify.org",
                ],
                capture_output=True, text=True, env=clean_env, timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
            if r2.returncode == 0:
                ip = r2.stdout.strip()
        except Exception:
            pass

    ipv6 = ""
    try:
        r6 = subprocess.run(
            [
                curl, "-q", "-6", "-fsS", "--noproxy", "",
                "--proxy", f"socks5h://127.0.0.1:{HOST_PROBE_PORT}",
                "--connect-timeout", "2", "--max-time", "3",
                "https://api6.ipify.org",
            ],
            capture_output=True, text=True, env=clean_env, timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        if r6.returncode == 0:
            ipv6 = r6.stdout.strip()
    except Exception:
        pass

    LAST_EGRESS_PROBE = {
        "ip": ip, "loc": loc, "colo": colo,
        "ipv6Blocked": not bool(ipv6), "ipv6": ipv6,
        "probedAt": datetime.datetime.now().astimezone().isoformat(),
        "ts": time.time(),
    }
    return dict(LAST_EGRESS_PROBE)


def evaluate_host_gate(
    meta: dict,
    ipc: dict,
    probe: dict,
    clash_info: dict,
    *,
    allow_auto_unlock: bool = False,
    pre_blocked: bool = None,
) -> tuple:
    """Enforce fail-closed Host Anthropic blocking whenever 7896 egress != active slot's boundIP."""
    persisted = load_guard_persisted()
    manual_lock = persisted["manualLock"]
    blocked_events = persisted["blockedEvents"]

    if not clash_info.get("ok") or not clash_info.get("hasGate"):
        return "UNKNOWN", clash_info.get("error") or f"Clash 门禁（{HOST_GATE_GROUP}）未就绪，请先部署网络基座"

    if manual_lock:
        if clash_info["gateState"] != "BLOCKED":
            set_host_gate_reject(ipc)
        return "BLOCKED", "已手动开启宿主机 Anthropic 熔断锁"

    if not meta:
        return clash_info["gateState"], ""

    active_id = meta.get("activeSlot")
    slot_cfg = (meta.get("slots") or {}).get(active_id) or {}
    bound_ip = (slot_cfg.get("boundIP") or "").strip()
    slot_name = slot_cfg.get("name") or active_id or "当前槽位"
    if not bound_ip:
        return clash_info["gateState"], ""

    live_ip = probe.get("ip") or ""
    live_loc = probe.get("loc") or ""
    v6_ok = bool(probe.get("ipv6Blocked", True))

    mismatch = ""
    block_type = ""
    if live_loc == "CN":
        mismatch = f"检测到中国大陆直连 IP ({live_ip})"
        block_type = "mismatch"
    elif not live_ip:
        mismatch = f"宿主机 {HOST_PROBE_PORT} 出口节点探针超时/不可达"
        block_type = "timeout"
    elif not v6_ok:
        mismatch = f"检测到 IPv6 旁路泄漏 ({probe.get('ipv6')})"
        block_type = "mismatch"
    elif live_ip != bound_ip:
        mismatch = f"出口 IP 不匹配：当前 {live_ip} ≠【{slot_name}】绑定 {bound_ip}"
        block_type = "mismatch"

    if mismatch:
        # Use pre_blocked when caller preemptively locked REJECT during selector-change re-probe,
        # otherwise a freshly-triggered selector drift would look already-blocked and swallow notifications.
        was_blocked = (clash_info["gateState"] == "BLOCKED") if pre_blocked is None else bool(pre_blocked)
        set_host_gate_reject(ipc)
        reason_changed = (persisted["lastBlockReason"] != mismatch)
        if not was_blocked or reason_changed:
            if not was_blocked or (block_type == "mismatch" and reason_changed):
                blocked_events += 1
                notify_windows("⛔ 宿主机 Claude 门禁已自动拦截", f"{mismatch}，已阻断全部宿主机 Anthropic 请求！")
                audit_log(
                    "GATE_BLOCK",
                    f"type={block_type} slot={slot_name} liveIP={live_ip or 'none'} boundIP={bound_ip} "
                    f"chain={clash_info.get('hostChain', '')} events={blocked_events} reason={mismatch}",
                )
            save_guard_persisted(manual_lock, blocked_events, block_type, mismatch)
        return "BLOCKED", mismatch

    should_auto_unlock = allow_auto_unlock or (persisted["lastBlockType"] == "timeout" and not manual_lock)
    if should_auto_unlock and clash_info["gateState"] == "BLOCKED":
        was_timeout_lock = (persisted["lastBlockType"] == "timeout")
        was_mismatch_lock = (persisted["lastBlockType"] == "mismatch")
        set_host_gate_allow(ipc)
        save_guard_persisted(False, blocked_events, "", "")
        if was_timeout_lock:
            notify_windows("✅ 宿主机 Claude 门禁已自动恢复", f"7896 出口探针已恢复为 {live_ip}，已自动放行 Anthropic 通道")
            audit_log("GATE_AUTO_UNLOCK", f"from=timeout ip={live_ip} chain={clash_info.get('hostChain', '')}")
        elif was_mismatch_lock:
            notify_windows("✅ 宿主机 Claude 门禁已自动恢复", f"已切回绑定出口 {live_ip}，已自动放行 Anthropic 通道")
            audit_log("GATE_AUTO_UNLOCK", f"from=mismatch ip={live_ip} chain={clash_info.get('hostChain', '')}")
        return "ALLOW", ""
    if clash_info["gateState"] == "BLOCKED":
        return "BLOCKED", persisted["lastBlockReason"] or "宿主机门禁处于拦截状态（点右上角 🔓 放行）"
    if persisted["lastBlockReason"]:
        save_guard_persisted(False, blocked_events, "", "")
    return clash_info["gateState"], ""


def sync_guard_runtime(
    meta: dict = None,
    *,
    force_probe: bool = False,
    allow_auto_unlock: bool = False,
    pre_blocked: bool = None,
) -> dict:
    with STATE_LOCK:
        if meta is None:
            meta = read_json_safe(VAULT_META)
        ipc = find_clash_ipc()
        clash_info = inspect_clash_host(ipc)
        probe = probe_host_claude_egress(force=force_probe)
        gate_st, reason = evaluate_host_gate(
            meta,
            ipc,
            probe,
            clash_info,
            allow_auto_unlock=allow_auto_unlock,
            pre_blocked=pre_blocked,
        )
        if clash_info.get("ok"):
            clash_info = inspect_clash_host(ipc)
        persisted = load_guard_persisted()
        GUARD_RUNTIME.update({
            "guardAlive": True,
            "clashRunning": bool(clash_info.get("ok")),
            "hasGate": bool(clash_info.get("hasGate")),
            "gateState": clash_info.get("gateState") if clash_info.get("ok") else gate_st,
            "gateNow": clash_info.get("gateNow", ""),
            "manualLock": persisted["manualLock"],
            "blockReason": reason,
            "hostSelector": clash_info.get("hostSelector", ""),
            "hostChain": clash_info.get("hostChain", ""),
            "hostChoices": clash_info.get("hostChoices", []),
            "vmSelector": clash_info.get("vmSelector", ""),
            "vmGateState": clash_info.get("vmGateState", ""),
            "mcpSyncEnabled": bool(clash_info.get("mcpSyncEnabled")),
            "liveIP": probe.get("ip", ""),
            "liveLoc": probe.get("loc", ""),
            "liveColo": probe.get("colo", ""),
            "ipv6Blocked": bool(probe.get("ipv6Blocked", True)),
            "blockedEvents": persisted["blockedEvents"],
            "lastCheckAt": round(time.time(), 2),
        })
        return dict(GUARD_RUNTIME)


# ============================================================================
# Windows Defender Firewall (ClaudeGuard-AntiDirect), AutoSync & SysProxy Audit
# ============================================================================

def _is_service_running_win32(service_name: str) -> bool:
    if os.name != "nt":
        return False
    try:
        r = subprocess.run(
            ["sc.exe", "query", service_name],
            capture_output=True, text=True, timeout=3,
            creationflags=CREATE_NO_WINDOW,
        )
        return r.returncode == 0 and "RUNNING" in (r.stdout or "").upper()
    except Exception:
        return False


def _parse_registry_fw_rules(raw_values: list) -> dict:
    """Parse HKLM FirewallRules values (non-admin readable!) for ClaudeGuard-AntiDirect & Mihomo rules."""
    claude_block_v4 = False
    claude_block_v6 = False
    chrome_block_v4 = False
    chrome_block_v6 = False
    mihomo_inbound = False
    cg_count = 0
    for val in raw_values:
        if not isinstance(val, str):
            continue
        fields = {}
        ra4_cnt = 0
        ra6_cnt = 0
        for part in val.split("|"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k == "RA4":
                    ra4_cnt += 1
                elif k == "RA6":
                    ra6_cnt += 1
                else:
                    fields[k] = v
        if fields.get("Active", "").upper() != "TRUE":
            continue
        name = fields.get("Name", "")
        app = fields.get("App", "").lower()
        direction = fields.get("Dir", "").lower()
        action = fields.get("Action", "").lower()
        embed = fields.get("EmbedCtxt", "")
        in_cg = (ANTIDIRECT_RULE_GROUP.lower() in name.lower()) or (ANTIDIRECT_RULE_GROUP.lower() in embed.lower())
        if in_cg:
            cg_count += 1
            if direction == "out" and action == "block":
                if "chrome.exe" in app:
                    if ra4_cnt > 0:
                        chrome_block_v4 = True
                    if ra6_cnt > 0:
                        chrome_block_v6 = True
                elif "claude" in app:
                    if ra4_cnt > 0:
                        claude_block_v4 = True
                    if ra6_cnt > 0:
                        claude_block_v6 = True
        if direction == "in" and action == "allow" and ("mihomo" in app):
            mihomo_inbound = True
    return {
        "ruleCount": cg_count,
        "claudeBlockExternal": bool(claude_block_v4 and claude_block_v6),
        "chromeBlockExternal": bool(chrome_block_v4 and chrome_block_v6),
        "mihomoInboundAllow": mihomo_inbound,
    }


def inspect_host_firewall_health() -> dict:
    """Read-only non-admin audit of Windows Defender Firewall, ClaudeGuard-AntiDirect, AutoSync task & sysProxy."""
    if IS_MOCK:
        mock_bad = os.environ.get("CLAUDE_HOST_MGR_MOCK_FW_BAD") == "1"
        return {
            "platform": "windows",
            "mpsSvcRunning": not mock_bad,
            "profilesEnabled": not mock_bad,
            "ruleCount": 0 if mock_bad else 12,
            "claudeBlockExternal": not mock_bad,
            "chromeBlockExternal": not mock_bad,
            "mihomoInboundAllow": not mock_bad,
            "autoSyncTaskReady": not mock_bad,
            "hostsGuardCount": 0,
            "sysProxyEnabled": not mock_bad,
            "sysProxyServer": "" if mock_bad else "127.0.0.1:7890",
            "ok": not mock_bad,
            "summary": (
                "⚠️ Windows 防直连防火墙规则不完整"
                if mock_bad
                else "Windows 防火墙防直连正常（ClaudeGuard-AntiDirect 12 条规则 + 系统代理 127.0.0.1:7890）"
            ),
        }

    info = {
        "platform": "windows",
        "mpsSvcRunning": False,
        "profilesEnabled": False,
        "ruleCount": 0,
        "claudeBlockExternal": False,
        "chromeBlockExternal": False,
        "mihomoInboundAllow": False,
        "autoSyncTaskReady": False,
        "hostsGuardCount": 0,
        "sysProxyEnabled": False,
        "sysProxyServer": "",
        "ok": False,
        "summary": "",
    }
    if os.name != "nt" or winreg is None:
        return info

    info["mpsSvcRunning"] = _is_service_running_win32("MpsSvc")

    # 1. Domain/Private/Public profile enabled flags from Registry
    prof_ok = True
    for sub in ("DomainProfile", "StandardProfile", "PublicProfile"):
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                rf"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{sub}",
            ) as k:
                val, _ = winreg.QueryValueEx(k, "EnableFirewall")
                if int(val) != 1:
                    prof_ok = False
        except OSError:
            prof_ok = False
    info["profilesEnabled"] = prof_ok

    # 2. FirewallRules from Registry (works cleanly without Administrator privileges!)
    raw_rules = []
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        ) as k:
            idx = 0
            while True:
                try:
                    _, val, _ = winreg.EnumValue(k, idx)
                    if isinstance(val, str) and ("claudeguard" in val.lower() or "mihomo" in val.lower()):
                        raw_rules.append(val)
                    idx += 1
                except OSError:
                    break
    except OSError:
        pass
    parsed = _parse_registry_fw_rules(raw_rules)
    info.update(parsed)

    # 3. AutoSync scheduled task check (SYSTEM task raises PermissionError on stat or Access Denied on schtasks!)
    task_file = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32/Tasks" / ANTIDIRECT_TASK_NAME
    if ANTIDIRECT_PERSIST_SCRIPT.is_file():
        task_exists = False
        try:
            task_exists = task_file.exists()
        except PermissionError:
            task_exists = True
        except OSError:
            task_exists = False
        if task_exists:
            info["autoSyncTaskReady"] = True
        else:
            try:
                r = subprocess.run(
                    ["schtasks.exe", "/query", "/tn", ANTIDIRECT_TASK_NAME],
                    capture_output=True, text=True, timeout=3,
                    creationflags=CREATE_NO_WINDOW,
                )
                combined = ((r.stdout or "") + " " + (r.stderr or "")).lower()
                if r.returncode == 0 or "access is denied" in combined or "拒绝访问" in combined:
                    info["autoSyncTaskReady"] = True
            except Exception:
                pass

    # 4. System Proxy registry
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            en, _ = winreg.QueryValueEx(k, "ProxyEnable")
            srv, _ = winreg.QueryValueEx(k, "ProxyServer")
            info["sysProxyServer"] = str(srv or "")
            info["sysProxyEnabled"] = bool(int(en) == 1 and "7890" in info["sysProxyServer"])
    except OSError:
        pass

    # 5. hosts file check
    if WIN_HOSTS_PATH.is_file():
        try:
            in_blk = False
            cnt = 0
            for ln in WIN_HOSTS_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip()
                if s == "# BEGIN CLAUDE-GUARD":
                    in_blk = True
                elif s == "# END CLAUDE-GUARD":
                    in_blk = False
                elif in_blk and s.startswith("198.18.1."):
                    cnt += 1
            info["hostsGuardCount"] = cnt
        except OSError:
            pass

    info["ok"] = bool(
        info["mpsSvcRunning"]
        and info["profilesEnabled"]
        and info["claudeBlockExternal"]
        and info["chromeBlockExternal"]
        and info["sysProxyEnabled"]
    )
    if info["ok"]:
        info["summary"] = (
            f"Windows 防火墙防直连正常（{ANTIDIRECT_RULE_GROUP} {info['ruleCount']} 条规则"
            f" · Mihomo入站={'已放行' if info['mihomoInboundAllow'] else '待补'}"
            f" · 自动同步={'就绪' if info['autoSyncTaskReady'] else '未检出'}）"
        )
    elif not info["mpsSvcRunning"] or not info["profilesEnabled"]:
        info["summary"] = "⚠️ Windows Defender 防火墙未完全启用（请确保域/专用/公用均已开启）"
    elif not info["sysProxyEnabled"]:
        info["summary"] = "⚠️ Windows 系统代理未指向 127.0.0.1:7890（防直连严格模式下必须开启系统代理）"
    else:
        info["summary"] = f"⚠️ {ANTIDIRECT_RULE_GROUP} 规则不完整（请运行 claude-network-guard 一键开启防直连.bat）"
    return info


# ============================================================================
# Pure-Local 5h & 7d Quota Decoder (IndexedDB LevelDB .ldb + .log + plan-usage-history.json)
# ZERO remote calls to Anthropic!
# ============================================================================

def _snappy_uncompress(data: bytes) -> bytes:
    n = len(data)
    i = 0
    ulen = 0
    shift = 0
    while i < n:
        b = data[i]
        i += 1
        ulen |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    if ulen > 32 * 1024 * 1024:
        raise ValueError("uncompressed length too large")
    out = bytearray()
    while i < n:
        tag = data[i]
        i += 1
        t = tag & 0x03
        if t == 0:
            length = tag >> 2
            if length < 60:
                length += 1
            else:
                extra = length - 59
                if i + extra > n:
                    raise ValueError("truncated literal")
                length = int.from_bytes(data[i:i + extra], "little") + 1
                i += extra
            if i + length > n:
                raise ValueError("truncated literal body")
            out.extend(data[i:i + length])
            i += length
        else:
            if t == 1:
                length = ((tag >> 2) & 0x07) + 4
                if i >= n:
                    raise ValueError("truncated copy1")
                offset = ((tag & 0xE0) << 3) | data[i]
                i += 1
            elif t == 2:
                length = (tag >> 2) + 1
                if i + 2 > n:
                    raise ValueError("truncated copy2")
                offset = int.from_bytes(data[i:i + 2], "little")
                i += 2
            else:
                length = (tag >> 2) + 1
                if i + 4 > n:
                    raise ValueError("truncated copy4")
                offset = int.from_bytes(data[i:i + 4], "little")
                i += 4
            if offset <= 0 or offset > len(out):
                raise ValueError("bad offset")
            for _ in range(length):
                out.append(out[-offset])
    return bytes(out)


def _read_varint(buf: bytes, pos: int) -> tuple:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    return val, pos


def _iter_ldb_values(path: Path):
    try:
        raw = path.read_bytes()
    except OSError:
        return
    if len(raw) < 48 or raw[-8:] != b"\x57\xfb\x80\x8b\x24\x75\x47\xdb":
        return
    footer = raw[-48:]
    _, pos = _read_varint(footer, 0)
    _, pos = _read_varint(footer, pos)
    idx_off, pos = _read_varint(footer, pos)
    idx_sz, _ = _read_varint(footer, pos)

    def read_block(off, sz):
        if off + sz >= len(raw):
            return b""
        bdata = raw[off:off + sz]
        return _snappy_uncompress(bdata) if raw[off + sz] == 1 else bdata

    try:
        idx_block = read_block(idx_off, idx_sz)
        if len(idx_block) < 4:
            return
        n_restarts = struct.unpack("<I", idx_block[-4:])[0]
        limit = len(idx_block) - 4 - 4 * n_restarts
        p = 0
        while p < limit:
            _, p = _read_varint(idx_block, p)
            ns, p = _read_varint(idx_block, p)
            vl, p = _read_varint(idx_block, p)
            p += ns
            val = idx_block[p:p + vl]
            p += vl
            boff, vp = _read_varint(val, 0)
            bsz, _ = _read_varint(val, vp)
            try:
                blk = read_block(boff, bsz)
                if len(blk) < 4:
                    continue
                nr = struct.unpack("<I", blk[-4:])[0]
                lim2 = len(blk) - 4 - 4 * nr
                q = 0
                while q < lim2:
                    _, q = _read_varint(blk, q)
                    ns2, q = _read_varint(blk, q)
                    vl2, q = _read_varint(blk, q)
                    q += ns2
                    yield blk[q:q + vl2]
                    q += vl2
            except Exception:
                continue
    except Exception:
        return


def _iter_wal_values(path: Path):
    try:
        raw = path.read_bytes()
    except OSError:
        return
    block_size = 32768
    n = len(raw)
    acc = bytearray()
    block_start = 0
    while block_start < n:
        pos = block_start
        block_end = min(block_start + block_size, n)
        while pos + 7 <= block_end:
            length = struct.unpack("<H", raw[pos + 4:pos + 6])[0]
            rtype = raw[pos + 6]
            pos += 7
            if rtype == 0 or pos + length > block_end:
                break
            chunk = raw[pos:pos + length]
            pos += length
            if rtype == 1:
                yield from _extract_writebatch_values(chunk)
                acc.clear()
            elif rtype == 2:
                acc = bytearray(chunk)
            elif rtype == 3:
                acc.extend(chunk)
            elif rtype == 4:
                acc.extend(chunk)
                yield from _extract_writebatch_values(bytes(acc))
                acc.clear()
        block_start += block_size


def _extract_writebatch_values(batch: bytes):
    if len(batch) < 12:
        return
    pos = 12
    n = len(batch)
    while pos < n:
        tag = batch[pos]
        pos += 1
        klen, pos = _read_varint(batch, pos)
        pos += klen
        if tag == 1:
            vlen, pos = _read_varint(batch, pos)
            if pos + vlen <= n:
                yield batch[pos:pos + vlen]
            pos += vlen
        elif tag == 0:
            continue
        else:
            break


def _parse_iso_to_epoch(s: str):
    s = (s or "").strip()
    if not s or "T" not in s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        ts = dt.timestamp()
        return int(round(ts)) if 1_700_000_000 < ts < 2_200_000_000 else None
    except Exception:
        return None


def _decode_v8_number_or_ts(buf: bytes):
    if not buf:
        return None
    tag = buf[:1]
    if tag in (b"N", b"D") and len(buf) >= 9:
        val = struct.unpack("<d", buf[1:9])[0]
        if val == val:
            return val
    elif tag == b"I":
        zv, _ = _read_varint(buf, 1)
        return (zv >> 1) ^ -(zv & 1)
    elif tag == b'"':
        slen, p2 = _read_varint(buf, 1)
        if 8 <= slen <= 64 and p2 + slen <= len(buf):
            txt = buf[p2:p2 + slen].decode("utf-8", errors="ignore")
            return _parse_iso_to_epoch(txt)
    return None


def decode_indexeddb_resets(app_sup_dir: Path, force: bool = False) -> dict:
    """Decode exact 5h and 7d resets_at + utilization from Claude IndexedDB LevelDB (read-only, zero API)."""
    idb = app_sup_dir / "IndexedDB/https_claude.ai_0.indexeddb.leveldb"
    best = {"fh": None, "sd": None}
    if not idb.is_dir():
        return best

    file_stats = []
    for p in idb.iterdir():
        if p.is_file() and p.suffix in (".ldb", ".log"):
            try:
                st = p.stat()
                file_stats.append((st.st_mtime, p.name, st.st_mtime_ns, st.st_size, p))
            except OSError:
                continue
    file_stats.sort(key=lambda x: (x[0], x[1]))
    sig = tuple((x[1], x[2], x[3]) for x in file_stats)
    cache_key = str(app_sup_dir)
    now_t = time.time()
    cached = _IDB_CACHE.get(cache_key)
    if not force and cached is not None:
        if cached["sig"] == sig or (now_t - cached["ts"] < 45.0):
            return cached["res"]

    files = [x[4] for x in file_stats]
    for f in files:
        try:
            f_mtime = f.stat().st_mtime
        except OSError:
            continue
        seq_idx = 0
        vals = _iter_wal_values(f) if f.suffix == ".log" else _iter_ldb_values(f)
        for v in vals:
            seq_idx += 1
            if not v or len(v) < 16:
                continue

            decoded_bufs = []
            for mm in re.finditer(b"\xff[\x0e-\x24]\x02", v):
                try:
                    u = _snappy_uncompress(v[mm.end():])
                    if b"resets_at" in u:
                        decoded_bufs.append(u)
                except Exception:
                    continue
            if not decoded_bufs and b"resets_at" in v:
                decoded_bufs.append(v)

            for decoded in decoded_bufs:
                for m in re.finditer(b"resets_at", decoded):
                    before = decoded[max(0, m.start() - 120):m.start()]
                    after = decoded[m.end():m.end() + 96]
                    lbls = re.findall(b"(5h|7d_opus|7d_sonnet|7d|five_hour|seven_day)", before)
                    if not lbls:
                        continue
                    lbl = lbls[-1].decode()
                    if lbl in ("5h", "five_hour"):
                        bucket = "fh"
                    elif lbl in ("7d", "seven_day"):
                        bucket = "sd"
                    else:
                        continue

                    ts_val = _decode_v8_number_or_ts(after)
                    if not isinstance(ts_val, (int, float)):
                        continue
                    if 1_700_000_000_000 < ts_val < 2_200_000_000_000:
                        ts_val = ts_val / 1000.0
                    if not (1_700_000_000 < ts_val < 2_200_000_000):
                        continue

                    pct = None
                    um = re.search(b"utilization([NI].{1,8})", after, re.S) or re.search(b"utilization([NI].{1,8})", before[-64:], re.S)
                    if um:
                        uv = _decode_v8_number_or_ts(um.group(1))
                        if isinstance(uv, (int, float)):
                            if 0.0 <= uv <= 1.5 and um.group(1)[:1] == b"N":
                                pct = round(min(100.0, uv * 100.0), 1)
                            elif 0.0 <= uv <= 100.0:
                                pct = round(float(uv), 1)

                    ts_int = int(round(ts_val))
                    rank = (int(f_mtime), 1 if f.suffix == ".log" else 0, seq_idx, ts_int, pct if pct is not None else -1.0)
                    prev = best[bucket]
                    if prev is None or rank > prev["rank"]:
                        best[bucket] = {"resetsAt": ts_int, "pct": pct, "rank": rank}

    res_out = {
        "fh": {"resetsAt": best["fh"]["resetsAt"], "pct": best["fh"]["pct"], "mtime": best["fh"]["rank"][0]} if best["fh"] else None,
        "sd": {"resetsAt": best["sd"]["resetsAt"], "pct": best["sd"]["pct"], "mtime": best["sd"]["rank"][0]} if best["sd"] else None,
    }
    _IDB_CACHE[cache_key] = {"sig": sig, "ts": time.time(), "res": res_out}
    return res_out


def decode_plan_usage_history(app_sup_dir: Path, org_uuid: str = "") -> dict:
    """Read latest fh/sd percentages from plan-usage-history.json (NEVER fabricates fake 7d reset dates!)."""
    doc = read_json_safe(app_sup_dir / "plan-usage-history.json", {})
    samples = doc.get("samples") if isinstance(doc, dict) else None
    if not isinstance(samples, list) or not samples:
        return {}
    if org_uuid:
        filtered = [s for s in samples if isinstance(s, dict) and s.get("org") == org_uuid]
        if filtered:
            samples = filtered
    else:
        last_org = next((s.get("org") for s in reversed(samples) if isinstance(s, dict) and s.get("org")), "")
        if last_org:
            samples = [s for s in samples if isinstance(s, dict) and s.get("org") == last_org]

    valid = [s for s in samples if isinstance(s, dict) and isinstance(s.get("u"), dict) and ("fh" in s["u"] or "sd" in s["u"])]
    if not valid:
        return {}

    latest = valid[-1]
    u = latest["u"]
    t_ms = int(latest.get("t") or 0)
    sample_at = int(t_ms / 1000) if t_ms else 0
    return {
        "org": latest.get("org") or "",
        "fhPct": u.get("fh"),
        "sdPct": u.get("sd"),
        "sampleAt": sample_at,
        "isStale": bool(sample_at and (time.time() - sample_at) > 1800),
    }


# ============================================================================
# Zero-Network Claude Desktop UI Quota Parser (Paste / UI Automation / Calibration)
# ============================================================================

_WD_MAP = {
    "mon": 0, "monday": 0, "周一": 0, "星期一": 0,
    "tue": 1, "tues": 1, "tuesday": 1, "周二": 1, "星期二": 1,
    "wed": 2, "wednesday": 2, "周三": 2, "星期三": 2,
    "thu": 3, "thur": 3, "thurs": 3, "thursday": 3, "周四": 3, "星期四": 3,
    "fri": 4, "friday": 4, "周五": 4, "星期五": 4,
    "sat": 5, "saturday": 5, "周六": 5, "星期六": 5,
    "sun": 6, "sunday": 6, "周日": 6, "周天": 6, "星期日": 6, "星期天": 6,
}
_MON_MAP = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "sept": 9, "oct": 10, "nov": 11, "dec": 12,
}


def _to_24h(hour: int, minute: int, ampm: str):
    ap = (ampm or "").strip().lower()
    if ap == "pm" and hour < 12:
        hour += 12
    elif ap == "am" and hour == 12:
        hour = 0
    if 0 <= hour <= 23 and 0 <= minute <= 59:
        return hour, minute
    return None


def _parse_reset_phrase_to_epoch(phrase: str, now_dt: datetime.datetime = None):
    if not phrase:
        return None
    if now_dt is None:
        now_dt = datetime.datetime.now().astimezone()
    s = re.sub(r"\s+", " ", phrase.strip())

    if re.search(r"under a minute|不到\s*1\s*分", s, re.I):
        return int((now_dt + datetime.timedelta(seconds=60)).timestamp())
    if re.search(r"(?:resets?\s+(?:in\s+)?\d+\s*(?:(?:d(?:ays?)?|h(?:rs?|ours?)?|m(?:ins?|inutes?)?)\b|天|小时|分)|\bin\s+\d+\s*(?:d(?:ays?)?|h(?:rs?|ours?)?|m(?:ins?|inutes?)?)\b|后重置|后刷新)", s, re.I):
        days = int(m.group(1)) if (m := re.search(r"(\d+)\s*(?:d(?:ays?)?\b|天)", s, re.I)) else 0
        hrs = int(m.group(1)) if (m := re.search(r"(\d+)\s*(?:h(?:rs?|ours?)?\b|小时)", s, re.I)) else 0
        mins = int(m.group(1)) if (m := re.search(r"(\d+)\s*(?:m(?:ins?|inutes?)?\b|分)", s, re.I)) else 0
        if days or hrs or mins:
            target = now_dt + datetime.timedelta(days=days, hours=hrs, minutes=mins)
            target = target.replace(second=0, microsecond=0)
            return int(target.timestamp())

    m_md = re.search(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+(\d{1,2})(?:\s*(?:,|at)\s*|\s+)(\d{1,2})(?::(\d{2}))?\s*(am|pm)?\b", s, re.I)
    if m_md:
        mon = _MON_MAP.get(m_md.group(1).lower()[:4]) or _MON_MAP.get(m_md.group(1).lower()[:3])
        day = int(m_md.group(2))
        hm = _to_24h(int(m_md.group(3)), int(m_md.group(4) or 0), m_md.group(5) or "")
        if mon and hm:
            try:
                cand = now_dt.replace(month=mon, day=day, hour=hm[0], minute=hm[1], second=0, microsecond=0)
                if (cand - now_dt).total_seconds() < -180 * 86400:
                    cand = cand.replace(year=cand.year + 1)
                return int(cand.timestamp())
            except ValueError:
                pass
    m_cn_md = re.search(r"(\d{1,2})\s*月\s*(\d{1,2})\s*[日号]\s*(\d{1,2}):(\d{2})", s)
    if m_cn_md:
        mon, day = int(m_cn_md.group(1)), int(m_cn_md.group(2))
        hm = _to_24h(int(m_cn_md.group(3)), int(m_cn_md.group(4)), "")
        if 1 <= mon <= 12 and hm:
            try:
                cand = now_dt.replace(month=mon, day=day, hour=hm[0], minute=hm[1], second=0, microsecond=0)
                if (cand - now_dt).total_seconds() < -180 * 86400:
                    cand = cand.replace(year=cand.year + 1)
                return int(cand.timestamp())
            except ValueError:
                pass

    m_wd = re.search(
        r"(?:\b(mon(?:day)?|tue(?:s(?:day)?)?|wed(?:nesday)?|thu(?:r(?:s(?:day)?)?)?|fri(?:day)?|sat(?:urday)?|sun(?:day)?)\b|(周[一二三四五六日天]|星期[一二三四五六日天]))"
        r"[\s,·]*(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?",
        s, re.I,
    )
    if m_wd:
        wk_tok = (m_wd.group(1) or m_wd.group(2) or "").lower()
        target_wd = _WD_MAP.get(wk_tok)
        hm = _to_24h(int(m_wd.group(3)), int(m_wd.group(4) or 0), m_wd.group(5) or "")
        if target_wd is not None and hm:
            delta_days = (target_wd - now_dt.weekday()) % 7
            cand = (now_dt + datetime.timedelta(days=delta_days)).replace(hour=hm[0], minute=hm[1], second=0, microsecond=0)
            if cand.timestamp() <= now_dt.timestamp() - 60:
                cand += datetime.timedelta(days=7)
            return int(cand.timestamp())

    m_tm = re.search(r"(?:at\s+|重置于\s*)?(\d{1,2}):(\d{2})\s*(am|pm)?\b", s, re.I)
    if not m_tm:
        m_tm = re.search(r"(?:at\s+|resets?\s+)(\d{1,2})\s*(am|pm)\b", s, re.I)
        hm = _to_24h(int(m_tm.group(1)), 0, m_tm.group(2)) if m_tm else None
    else:
        hm = _to_24h(int(m_tm.group(1)), int(m_tm.group(2)), m_tm.group(3) or "")
    if hm:
        cand = now_dt.replace(hour=hm[0], minute=hm[1], second=0, microsecond=0)
        if cand.timestamp() <= now_dt.timestamp() - 60:
            cand += datetime.timedelta(days=1)
        return int(cand.timestamp())

    return None


def parse_claude_ui_texts(texts: list, now_dt: datetime.datetime = None) -> dict:
    if now_dt is None:
        now_dt = datetime.datetime.now().astimezone()
    tokens = []
    for t in texts or []:
        if not isinstance(t, str):
            continue
        for line in t.splitlines():
            s = re.sub(r"\s+", " ", line).strip()
            if s:
                tokens.append(s)
    if not tokens:
        return {}

    def is_fh_header(s: str) -> bool:
        sl = s.lower()
        return any(k in sl for k in ("5-hour", "5 hour", "current session", "5 小时", "5小时", "当前会话"))

    def is_sd_header(s: str) -> bool:
        sl = s.lower()
        if any(k in sl for k in ("sonnet", "opus", "haiku", "extra usage", "cowork", "oauth")):
            return False
        return any(k in sl for k in ("weekly · all models", "weekly · all", "all models", "weekly limit", "current week", "7 天", "一周", "所有模型", "每周"))

    def is_other_section(s: str) -> bool:
        sl = s.lower()
        return any(k in sl for k in ("weekly · sonnet", "weekly · opus", "sonnet only", "opus only", "extra usage", "see all", "learn more"))

    out = {}
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        bucket = "fh" if is_fh_header(tok) else ("sd" if is_sd_header(tok) else None)
        if bucket:
            chunk = [tok]
            for j in range(i + 1, min(n, i + 6)):
                nxt = tokens[j]
                if is_fh_header(nxt) or is_sd_header(nxt) or is_other_section(nxt):
                    break
                chunk.append(nxt)
            joined = " | ".join(chunk)
            pct = None
            pm = re.search(r"\b(\d{1,3}(?:\.\d+)?)\s*%", joined)
            if pm:
                pv = float(pm.group(1))
                if 0.0 <= pv <= 100.0:
                    pct = round(pv, 1)

            resets_at = None
            for seg in chunk:
                if re.search(r"reset|重置|刷新", seg, re.I):
                    ts = _parse_reset_phrase_to_epoch(seg, now_dt=now_dt)
                    if ts:
                        resets_at = ts
                        break
            if resets_at is None and re.search(
                r"reset|重置|刷新|周[一二三四五六日天]|星期|\b(?:mon|tue|wed|thu|fri|sat|sun|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\b|\d{1,2}\s*月\s*\d{1,2}",
                joined, re.I,
            ):
                resets_at = _parse_reset_phrase_to_epoch(joined, now_dt=now_dt)

            if resets_at is not None:
                now_epoch = int(now_dt.timestamp())
                max_ahead = 19800 if bucket == "fh" else 626400  # 5h30m for 5h; 7d6h for 7d
                if resets_at > now_epoch + max_ahead or resets_at < now_epoch - 600:
                    resets_at = None

            if pct is not None or resets_at is not None:
                cur = out.get(bucket) or {}
                if pct is not None:
                    cur["pct"] = pct
                if resets_at is not None:
                    cur["resetsAt"] = resets_at
                out[bucket] = cur
        i += 1
    return out


def _load_ui_quota_cache() -> dict:
    return read_json_safe(UI_QUOTA_CACHE_FILE, {}) or {}


def _save_ui_quota_entry(acct_uuid: str, parsed: dict) -> bool:
    if not parsed or (not parsed.get("fh") and not parsed.get("sd")):
        return False
    now = int(time.time())
    key = acct_uuid or "__live__"
    cache = _load_ui_quota_cache()
    prev = dict(cache.get(key) or {})
    changed = False

    for b, pk, rk in (("fh", "fhPct", "fhResetsAt"), ("sd", "sdPct", "sdResetsAt")):
        info = parsed.get(b)
        if not info:
            continue
        if "pct" in info and prev.get(pk) != info["pct"]:
            prev[pk] = info["pct"]
            changed = True
        if "resetsAt" in info:
            old_r = prev.get(rk)
            new_r = int(info["resetsAt"])
            if old_r is None or abs(new_r - int(old_r)) > 90:
                prev[rk] = new_r
                changed = True
        prev[f"{b}CapturedAt"] = now

    prev["capturedAt"] = now
    cache[key] = prev
    VAULT_ROOT.mkdir(parents=True, exist_ok=True)
    atomic_write_json(UI_QUOTA_CACHE_FILE, cache)

    meta = read_json_safe(VAULT_META)
    if meta:
        aid = meta.get("activeSlot")
        if aid in (meta.get("slots") or {}):
            s_acct = meta["slots"][aid].get("accountUuid") or ""
            if not s_acct or not acct_uuid or s_acct == acct_uuid:
                meta["slots"][aid]["uiQuota"] = dict(prev)
                atomic_write_json(VAULT_META, meta)
    return changed


def extract_session_limit_error(app_sup_dir: Path, acct_uuid: str = "") -> dict:
    sroot = app_sup_dir / "claude-code-sessions"
    if not sroot.is_dir():
        return {}
    pattern = f"{acct_uuid}/*/local_*.json" if acct_uuid else "*/*/local_*.json"
    latest_err = ""
    latest_ts = 0
    for p in sroot.glob(pattern):
        d = read_json_safe(p)
        if not isinstance(d, dict):
            continue
        err = d.get("error")
        if isinstance(err, str) and ("limit" in err.lower() or "resets" in err.lower()):
            ts = int(d.get("errorAt") or d.get("lastActivityAt") or int(p.stat().st_mtime * 1000))
            if ts >= latest_ts:
                latest_ts = ts
                latest_err = err
    return {"errorText": latest_err, "errorAt": int(latest_ts / 1000) if latest_ts else 0} if latest_err else {}


def detect_org_uuid_for_app_support(app_sup_dir: Path, acct_uuid: str = "") -> str:
    sroot = app_sup_dir / "claude-code-sessions"
    if acct_uuid and (sroot / acct_uuid).is_dir():
        orgs = sorted([p for p in (sroot / acct_uuid).iterdir() if p.is_dir()], key=lambda x: x.stat().st_mtime, reverse=True)
        if orgs:
            return orgs[0].name
    cfg = read_json_safe(app_sup_dir / "config.json", {}) or {}
    ssh_ans = cfg.get("sshTransportFlagLastAnswer")
    if isinstance(ssh_ans, dict) and ssh_ans.get("orgUuid"):
        if not acct_uuid or ssh_ans.get("accountUuid") == acct_uuid:
            return ssh_ans["orgUuid"]
    doc = read_json_safe(app_sup_dir / "plan-usage-history.json", {})
    samples = doc.get("samples") if isinstance(doc, dict) else []
    for s in reversed(samples or []):
        if isinstance(s, dict) and s.get("org"):
            return s["org"]
    return ""


def collect_slot_quota(slot_id: str, slot_cfg: dict, is_active: bool) -> dict:
    app_dir = APP_SUPPORT if is_active else (VAULT_ROOT / "slots" / slot_id / "app_support")
    acct_uuid = (read_json_safe(app_dir / "config.json", {}) or {}).get("lastKnownAccountUuid") or slot_cfg.get("accountUuid") or ""
    org_uuid = detect_org_uuid_for_app_support(app_dir, acct_uuid)

    idb = decode_indexeddb_resets(app_dir) if app_dir.is_dir() else {"fh": None, "sd": None}
    hist = decode_plan_usage_history(app_dir, org_uuid) if app_dir.is_dir() else {}
    err_info = extract_session_limit_error(app_dir, acct_uuid) if app_dir.is_dir() else {}
    saved = slot_cfg.get("quotaSnapshot") or {}
    manual = slot_cfg.get("manualQuota") or {}
    ui_cache_all = _load_ui_quota_cache()
    ui_q = dict(slot_cfg.get("uiQuota") or {})
    cached_by_acct = ui_cache_all.get(acct_uuid) or (ui_cache_all.get("__live__") if is_active else None) or {}
    if cached_by_acct.get("capturedAt", 0) >= ui_q.get("capturedAt", 0):
        ui_q = dict(cached_by_acct)

    now = int(time.time())
    hist_ts = int(hist.get("sampleAt") or 0)
    manual_ts = int(manual.get("updatedAt") or 0)

    def resolve_bucket(b: str, pct_key: str, rst_key: str, roll_days: int = 0):
        candidates_pct = []
        candidates_rst = []

        if idb.get(b):
            its = int(idb[b].get("mtime") or 0)
            idb_rst = int(idb[b]["resetsAt"]) if idb[b].get("resetsAt") else 0
            if idb_rst and idb_rst <= now:
                its = min(its, idb_rst)
            if idb_rst:
                candidates_rst.append((its, 3, idb_rst, "indexeddb"))
            if idb[b].get("pct") is not None:
                candidates_pct.append((its, 3, float(idb[b]["pct"]), "indexeddb"))

        ui_ts = int(ui_q.get(f"{b}CapturedAt") or ui_q.get("capturedAt") or 0)
        if ui_ts:
            if ui_q.get(rst_key):
                ur = int(ui_q[rst_key])
                if not (b == "fh" and ur > ui_ts + 19800):
                    candidates_rst.append((ui_ts, 4, ur, "claude_ui"))
            if ui_q.get(pct_key) is not None:
                candidates_pct.append((ui_ts, 4, float(ui_q[pct_key]), "claude_ui"))

        if hist.get(pct_key) is not None and hist_ts:
            candidates_pct.append((hist_ts, 1, float(hist[pct_key]), "usage_history"))

        if manual_ts:
            if manual.get(rst_key):
                mr = int(manual[rst_key])
                if roll_days:
                    while mr <= now - 60:
                        mr += roll_days * 86400
                candidates_rst.append((manual_ts, 5, mr, "manual"))
            if manual.get(pct_key) is not None:
                candidates_pct.append((manual_ts, 5, float(manual[pct_key]), "manual"))

        saved_ts = int(saved.get(f"{b}ObservedAt") or saved.get("updatedAt") or 0)
        if saved.get(rst_key) and not candidates_rst:
            saved_rst_ts = int(saved.get("updatedAt") or 0)
            saved_rst = int(saved[rst_key])
            if saved_rst <= now:
                saved_rst_ts = min(saved_rst_ts, saved_rst)
            candidates_rst.append((saved_rst_ts, 0, saved_rst, saved.get(f"{b}Source") or "snapshot"))
        if saved.get(pct_key) is not None and not candidates_pct:
            candidates_pct.append((saved_ts, 0, float(saved[pct_key]), saved.get(f"{b}Source") or "snapshot"))

        resets_at, rst_src, rst_ts = None, "none", 0
        if candidates_rst:
            rst_ts, _, resets_at, rst_src = max(candidates_rst, key=lambda x: (x[0], x[1]))

        pct, pct_src, pct_ts = None, "none", 0
        if candidates_pct:
            pct_ts, _, pct, pct_src = max(candidates_pct, key=lambda x: (x[0], x[1]))

        src = rst_src if rst_src != "none" else pct_src
        if pct_src != "none" and pct_ts > rst_ts:
            src = pct_src
        elif pct_src in ("claude_ui", "indexeddb", "manual") and pct_ts >= rst_ts:
            src = pct_src
        return pct, pct_ts, pct_src, resets_at, rst_ts, rst_src, src, max(pct_ts, rst_ts)

    fh_pct, fh_pct_ts, fh_pct_src, fh_resets, fh_rst_ts, fh_rst_src, fh_source, fh_ts = resolve_bucket("fh", "fhPct", "fhResetsAt", roll_days=0)
    sd_pct, sd_pct_ts, sd_pct_src, sd_resets, sd_rst_ts, sd_rst_src, sd_source, sd_ts = resolve_bucket("sd", "sdPct", "sdResetsAt", roll_days=7)

    if fh_resets and now < fh_resets:
        err_txt = (err_info.get("errorText") or "").lower()
        err_at = int(err_info.get("errorAt") or 0)
        if "5-hour limit" in err_txt and err_at and err_at > (fh_resets - 18000):
            if fh_pct is None or fh_pct < 100.0:
                fh_pct = 100.0

    fh_refreshed = False
    if fh_resets and now >= fh_resets:
        orig_fh_resets = fh_resets
        fh_newer_than_reset = (
            fh_pct is not None
            and fh_pct_ts > fh_resets
            and fh_pct_ts > fh_rst_ts
        )
        if fh_newer_than_reset and fh_pct > 0 and (now - fh_pct_ts) < 18000:
            # Fresh active 5h usage sampled after an old expired reset timestamp:
            # keep live percentage and drop the stale historical fhResetsAt.
            fh_resets = None
            fh_source = fh_pct_src
        else:
            fh_refreshed = True
            fh_pct = 0.0
            if fh_newer_than_reset and (now - orig_fh_resets) >= 1800:
                fh_resets = None
                fh_source = fh_pct_src
            ev_key = f"5h:{slot_id}:{orig_fh_resets}"
            if slot_cfg.get("initialized") and ev_key not in NOTIFIED_EVENTS and (now - orig_fh_resets) < 1800:
                NOTIFIED_EVENTS.add(ev_key)
                notify_windows("宿主机 Claude 额度已刷新", f"【{slot_cfg.get('name') or slot_id}】的 5 小时额度已刷新归零！")
    elif not fh_resets and fh_pct is not None and fh_pct > 0 and fh_pct_ts and (now - fh_pct_ts) >= 18000:
        # No known future 5h reset, and the last non-zero 5h sample is >= 5h old:
        # a 5-hour window cannot remain active for >= 5h without newer samples.
        fh_refreshed = True
        fh_pct = 0.0

    sd_refreshed = False
    if sd_resets and now >= sd_resets:
        last_sd_reset = sd_resets
        while sd_resets <= now:
            last_sd_reset = sd_resets
            sd_resets += 7 * 86400
        sd_in_current_cycle = (
            sd_pct is not None
            and sd_pct_ts > last_sd_reset
            and (sd_pct_ts > sd_rst_ts or sd_pct_src != sd_rst_src)
        )
        if sd_in_current_cycle:
            sd_refreshed = False
            if sd_pct_ts > sd_rst_ts:
                sd_source = sd_pct_src
        else:
            sd_refreshed = True
            ev_key = f"7d:{slot_id}:{last_sd_reset}"
            if slot_cfg.get("initialized") and ev_key not in NOTIFIED_EVENTS and (now - last_sd_reset) < 3600:
                NOTIFIED_EVENTS.add(ev_key)
                notify_windows("宿主机 Claude 一周额度已刷新", f"【{slot_cfg.get('name') or slot_id}】的 7 天周额度已刷新！")
            sd_pct = 0.0
    elif sd_resets and now < sd_resets and sd_pct is not None and sd_pct_ts:
        cycle_start = sd_resets - 7 * 86400
        if sd_pct_ts < cycle_start:
            sd_refreshed = True
            sd_pct = 0.0

    return {
        "orgUuid": org_uuid,
        "fhPct": round(float(fh_pct), 1) if fh_pct is not None else None,
        "fhResetsAt": fh_resets,
        "fhRefreshed": fh_refreshed,
        "fhSource": fh_source,
        "fhObservedAt": fh_ts,
        "sdPct": round(float(sd_pct), 1) if sd_pct is not None else None,
        "sdResetsAt": sd_resets,
        "sdRefreshed": sd_refreshed,
        "sdSource": sd_source,
        "sdObservedAt": sd_ts,
        "limitError": err_info.get("errorText", ""),
        "sampleAt": hist_ts,
        "histStale": bool(hist.get("isStale")),
        "updatedAt": now,
    }


# ============================================================================
# Hardened Windows Process Enumeration, WM_CLOSE Graceful Quit & MSIX/EXE Launch
# ============================================================================

def _enum_processes_win32() -> list:
    """Fast pure-ctypes enumeration of (pid, full_image_path_or_exe_name) on Windows."""
    if os.name != "nt":
        return []
    k32 = ctypes.windll.kernel32
    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]

    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        return []
    out = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        ok = k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            exe_name = entry.szExeFile
            full_path = exe_name
            if pid > 4:
                hp = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if hp:
                    try:
                        buf_len = wintypes.DWORD(1024)
                        buf = ctypes.create_unicode_buffer(1024)
                        if k32.QueryFullProcessImageNameW(hp, 0, buf, ctypes.byref(buf_len)):
                            full_path = buf.value
                    finally:
                        k32.CloseHandle(hp)
            out.append((pid, full_path, exe_name))
            ok = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return out


def _post_wm_close_to_pids(target_pids: set) -> int:
    """Send WM_CLOSE to all visible/top-level windows owned by target_pids."""
    if os.name != "nt" or not target_pids:
        return 0
    user32 = ctypes.windll.user32
    WM_CLOSE = 0x0010
    sent = [0]

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def enum_cb(hwnd, _lparam):
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if int(pid.value) in target_pids:
            if user32.IsWindowVisible(hwnd) or user32.GetWindow(hwnd, 4) == 0:
                user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
                sent[0] += 1
        return True

    user32.EnumWindows(enum_cb, 0)
    return sent[0]


def _is_excluded_claude_cmdline(path_or_cmd: str) -> bool:
    """Exclude our own manager binary AND Chrome's persistent chrome-native-host.exe bridge."""
    if not path_or_cmd or not path_or_cmd.strip():
        return True
    norm = path_or_cmd.replace("\\", "/")
    nl = norm.lower()
    if any(tok in norm for tok in ("ClaudeHostAccountManager", "ClaudeAccountManager", "Claude 账号管家")):
        return True
    if "/claude-nativehost/" in nl or "/contents/helpers/chrome-native-host" in nl:
        return True
    first_tok = norm.strip().strip('"').split()[0]
    base = os.path.basename(first_tok).lower()
    if base in ("chrome-native-host", "chrome-native-host.exe", "cowork-svc", "cowork-svc.exe"):
        return True
    return False


def _is_claude_process(full_path: str, exe_name: str = "") -> bool:
    if _is_excluded_claude_cmdline(full_path) or (exe_name and _is_excluded_claude_cmdline(exe_name)):
        return False
    norm = (full_path or "").replace("\\", "/").lower()
    base = (exe_name or os.path.basename(norm)).lower()
    if base in ("claude.exe", "claude"):
        return True
    if any(marker in norm for marker in (
        "/windowsapps/claude_",
        "/anthropicclaude/",
        "/claude-data/",
        "/roaming/claude/claude-code",
        "/localcache/roaming/claude/claude-code",
    )):
        return True
    return False


def get_claude_pids() -> list:
    if IS_MOCK:
        return [99999] if os.environ.get("CLAUDE_HOST_MGR_MOCK_CLAUDE_RUNNING") == "1" else []
    me = os.getpid()
    pids = []
    for pid, full_path, exe_name in _enum_processes_win32():
        if pid <= 4 or pid == me:
            continue
        if _is_claude_process(full_path, exe_name):
            pids.append(pid)
    return sorted(set(pids))


def is_claude_running() -> bool:
    return bool(get_claude_pids())


def get_chrome_pids() -> list:
    if IS_MOCK:
        return [88888] if os.environ.get("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING") == "1" else []
    pids = []
    for pid, full_path, exe_name in _enum_processes_win32():
        if pid <= 4:
            continue
        base = (exe_name or os.path.basename(full_path or "")).lower()
        if base == "chrome.exe":
            pids.append(pid)
    return sorted(set(pids))


def is_chrome_running() -> bool:
    return bool(get_chrome_pids())


def check_active_claude_work() -> dict:
    if IS_MOCK:
        if os.environ.get("CLAUDE_HOST_MGR_MOCK_BUSY") == "1":
            return {"busy": True, "recentJsonlSec": 2, "workerProcs": 8, "reason": "模拟检测到后台代理正在写入"}
        return {"busy": False, "recentJsonlSec": None, "workerProcs": 0, "reason": ""}

    now = time.time()
    recent_sec = None
    if PROJECTS_ROOT.is_dir():
        for jl in PROJECTS_ROOT.glob("*/*.jsonl"):
            try:
                age = now - jl.stat().st_mtime
                if age < 20.0 and (recent_sec is None or age < recent_sec):
                    recent_sec = round(age, 1)
            except OSError:
                continue

    worker_procs = 0
    for _, full_path, _ in _enum_processes_win32():
        norm = (full_path or "").replace("\\", "/").lower()
        if "/claude-code" in norm and "claude.exe" in norm:
            worker_procs += 1

    busy = (recent_sec is not None) or (worker_procs >= 4)
    reasons = []
    if recent_sec is not None:
        reasons.append(f"最近 {recent_sec} 秒有对话写入")
    if worker_procs >= 4:
        reasons.append(f"检测到 {worker_procs} 个活跃 claude-code 子进程")
    return {
        "busy": busy,
        "recentJsonlSec": recent_sec,
        "workerProcs": worker_procs,
        "reason": "，".join(reasons),
    }


def quit_claude_desktop_cleanly() -> bool:
    """Gracefully close Claude Desktop (WM_CLOSE -> 5s -> taskkill /F /T) and hard-assert zero PIDs + unlocked files."""
    if IS_MOCK:
        if os.environ.get("CLAUDE_HOST_MGR_MOCK_STUBBORN_CLAUDE") == "1":
            raise RuntimeError("模拟 Claude 进程拒绝退出，已保持门禁拦截并中止切号")
        return os.environ.get("CLAUDE_HOST_MGR_MOCK_CLAUDE_RUNNING") == "1"

    pids = get_claude_pids()
    if not pids:
        return False

    _post_wm_close_to_pids(set(pids))
    for _ in range(20):
        if not get_claude_pids():
            time.sleep(0.5)
            return True
        time.sleep(0.25)

    for pid in get_claude_pids():
        subprocess.run(
            ["taskkill.exe", "/F", "/T", "/PID", str(pid)],
            capture_output=True, timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
    for _ in range(16):
        if not get_claude_pids():
            time.sleep(0.5)
            return True
        time.sleep(0.25)

    rem = get_claude_pids()
    if rem:
        raise RuntimeError(f"宿主机 Claude Desktop 仍在运行 (PID: {rem})，已保持 Anthropic 拦截并中止切号；请手动退出后重试")
    return True


def _can_access_chrome_dir() -> bool:
    """Verify Chrome User Data directory is accessible (readable/listable) when present."""
    if not CHROME_USER_DATA.exists():
        return True
    try:
        list(CHROME_USER_DATA.iterdir())
        return True
    except OSError:
        return False


def _assert_chrome_cookies_unlocked():
    """Hard-verify every Chrome profile's Cookies SQLite DB is completely unlocked before mutation."""
    if not CHROME_USER_DATA.is_dir():
        return
    for prof in sorted(CHROME_USER_DATA.iterdir()):
        if not prof.is_dir() or (prof.name != "Default" and not prof.name.startswith("Profile ")):
            continue
        for cdb in (prof / "Network/Cookies", prof / "Cookies"):
            if not cdb.is_file():
                continue
            unlocked = False
            for _ in range(12):
                if _can_open_exclusive(cdb):
                    unlocked = True
                    break
                time.sleep(0.25)
            if not unlocked:
                raise RuntimeError(f"Chrome Cookie 文件仍被占用锁定 ({prof.name}\\{cdb.name})，已拒绝带锁操作 SQLite 并中止切号")


def quit_chrome_cleanly() -> bool:
    """Gracefully exit Chrome (WM_CLOSE -> 5s -> non-force taskkill -> 4s), hard-assert 0 PIDs & unlocked Cookies!"""
    if IS_MOCK:
        if os.environ.get("CLAUDE_HOST_MGR_MOCK_STUBBORN_CHROME") == "1":
            raise RuntimeError("模拟 Chrome 拒绝退出，已中止切号（绝不带锁操作 SQLite）")
        was_running = (os.environ.get("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING") == "1")
        if was_running:
            os.environ.pop("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING", None)
        _assert_chrome_cookies_unlocked()
        return was_running

    pids = get_chrome_pids()
    if not pids:
        _assert_chrome_cookies_unlocked()
        return False

    _post_wm_close_to_pids(set(pids))
    for _ in range(20):
        if not get_chrome_pids():
            time.sleep(0.4)
            _assert_chrome_cookies_unlocked()
            return True
        time.sleep(0.25)

    # Gently ask remaining tray/background chrome.exe instances to exit (NO /F so session restore stays clean!)
    subprocess.run(
        ["taskkill.exe", "/IM", "chrome.exe"],
        capture_output=True, timeout=5,
        creationflags=CREATE_NO_WINDOW,
    )
    for _ in range(16):
        if not get_chrome_pids():
            time.sleep(0.4)
            _assert_chrome_cookies_unlocked()
            return True
        time.sleep(0.25)

    rem = get_chrome_pids()
    raise RuntimeError(f"Chrome 仍有 {len(rem)} 个进程未退出 (PID: {rem[:5]})，为防止 SQLite 锁损坏已中止切号；请手动关闭 Chrome 后重试")


def _detect_claude_msix_aumid() -> str:
    """Detect Claude Desktop MSIX AUMID (e.g. Claude_pzs8sxrjxfjjc!Claude) via AppxManifest.xml."""
    if IS_MOCK or os.name != "nt":
        return ""
    try:
        ps = (
            "$p = Get-AppxPackage -Name '*Claude*' -ErrorAction SilentlyContinue | Select-Object -First 1;"
            "if ($p) {"
            "  $m = Join-Path $p.InstallLocation 'AppxManifest.xml';"
            "  if (Test-Path $m) {"
            "    [xml]$x = Get-Content $m -Encoding UTF8;"
            "    $app = $x.Package.Applications.Application | Where-Object { $_.Id -match '^Claude$' } | Select-Object -First 1;"
            "    if (-not $app) { $app = $x.Package.Applications.Application | Select-Object -First 1 }"
            "    if ($app) { Write-Output ($p.PackageFamilyName + '!' + $app.Id) }"
            "  }"
            "}"
        )
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        out = (r.stdout or "").strip()
        if "!" in out:
            return out
    except Exception:
        pass
    # Fast fallback from Packages directory name
    pkgs_root = LOCAL_APP_DATA / "Packages"
    if pkgs_root.is_dir():
        for d in pkgs_root.iterdir():
            if d.is_dir() and d.name.lower().startswith("claude_"):
                return f"{d.name}!Claude"
    return ""


def _find_classic_claude_exe() -> str:
    for cand in (
        LOCAL_APP_DATA / "AnthropicClaude/Claude.exe",
        LOCAL_APP_DATA / "Programs/Claude/Claude.exe",
        Path(r"C:\Program Files\Claude\Claude.exe"),
        Path(r"C:\Program Files (x86)\Claude\Claude.exe"),
    ):
        if cand.is_file():
            return str(cand)
    return ""


def launch_claude_desktop():
    if IS_MOCK or os.name != "nt":
        return
    aumid = _detect_claude_msix_aumid()
    if aumid:
        subprocess.Popen(
            ["explorer.exe", f"shell:AppsFolder\\{aumid}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS,
        )
        return
    exe = _find_classic_claude_exe()
    if exe:
        subprocess.Popen(
            [exe],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS,
        )


def _find_chrome_exe() -> str:
    for cand in (
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        LOCAL_APP_DATA / "Google/Chrome/Application/chrome.exe",
    ):
        if cand.is_file():
            return str(cand)
    return ""


def launch_chrome():
    if IS_MOCK or os.name != "nt":
        return
    exe = _find_chrome_exe()
    if exe:
        subprocess.Popen(
            [exe],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS,
        )


# ============================================================================
# Host Multi-Profile Chrome Leak Guard (DPAPI/ABE Safe — Local State Untouched!)
# ============================================================================

def close_chrome_claude_tabs() -> dict:
    """Windows note: Chrome lacks AppleScript tab close; Gate REJECT cuts Anthropic immediately and syncChromeExt gracefully restarts Chrome."""
    return {"chromeRunning": is_chrome_running(), "closedTabs": 0, "error": ""}


def inspect_chrome_claude_extension() -> dict:
    """Inspect ALL Chrome profiles (Default, Profile 1..N) for Claude extension & Cookies.
    Gracefully handles Windows Chrome exclusive lock on Network\\Cookies without ever failing /api/state!
    """
    info = {
        "chromeRunning": is_chrome_running(),
        "extensionInstalled": False,
        "hasExtensionData": False,
        "claudeCookieCount": 0,
        "cookiesLocked": False,
        "profilesWithExt": [],
        "profilesDetail": [],
        "permissionDenied": False,
        "warning": "",
    }
    if CHROME_USER_DATA.exists() and not _can_access_chrome_dir():
        info["permissionDenied"] = True
        info["warning"] = "无法读取 Chrome 数据目录（权限不足或被安全软件拦截）；开启 Chrome 隔离时切号将被安全中止以防串号。"
        return info
    try:
        if not CHROME_USER_DATA.is_dir():
            return info
        profiles = sorted(CHROME_USER_DATA.iterdir())
    except OSError:
        info["permissionDenied"] = True
        info["warning"] = "无法读取 Chrome 数据目录（权限不足或被安全软件拦截）；开启 Chrome 隔离时切号将被安全中止以防串号。"
        return info

    for prof in profiles:
        try:
            if not prof.is_dir() or (prof.name != "Default" and not prof.name.startswith("Profile ")):
                continue
            p_ext = (prof / "Extensions" / CLAUDE_EXT_ID).is_dir()
            p_ext_data = False
            for folder in CHROME_EXT_STORAGE_FOLDERS:
                d = prof / folder / CLAUDE_EXT_ID
                if d.is_dir() and any(d.iterdir()):
                    p_ext_data = True
            p_cookies = 0
            p_locked = False
            for cdb in (prof / "Network/Cookies", prof / "Cookies"):
                if not cdb.is_file():
                    continue
                try:
                    # Windows Chrome exclusively locks Network\Cookies while running -> fast fail without blocking!
                    if not IS_MOCK and info["chromeRunning"] and not _can_open_exclusive(cdb):
                        p_locked = True
                        info["cookiesLocked"] = True
                        continue
                    con = sqlite3.connect(f"{cdb.resolve().as_uri()}?mode=ro", uri=True, timeout=0.5)
                    try:
                        p_cookies += sum(
                            n for h, n in con.execute("SELECT host_key, COUNT(*) FROM cookies GROUP BY host_key")
                            if is_claude_host(h)
                        )
                    finally:
                        con.close()
                except (sqlite3.Error, OSError):
                    p_locked = True
                    info["cookiesLocked"] = True
            if p_ext:
                info["extensionInstalled"] = True
                info["profilesWithExt"].append(prof.name)
            if p_ext_data:
                info["hasExtensionData"] = True
            info["claudeCookieCount"] += p_cookies
            if p_ext or p_ext_data or p_cookies > 0 or p_locked:
                info["profilesDetail"].append({
                    "profile": prof.name,
                    "extInstalled": p_ext,
                    "extData": p_ext_data,
                    "cookies": p_cookies,
                    "locked": p_locked,
                })
        except OSError:
            continue

    if info["cookiesLocked"]:
        info["warning"] = "Chrome 正在运行，Windows 独占锁定了 Network\\Cookies（不影响状态监控；切号开启隔离时会自动优雅退出 Chrome 并校验解锁）。"
    return info


def _is_claude_origin_dirname(name: str) -> bool:
    nl = (name or "").lower()
    if CLAUDE_EXT_ID in nl:
        return True
    return any(d.replace(".", "_") in nl or d in nl for d in CLAUDE_DOMAINS)


def save_chrome_claude_ext_state(slot_dir: Path):
    _assert_chrome_cookies_unlocked()
    ext_vault = slot_dir / "chrome_ext"
    if ext_vault.exists():
        safe_remove_with_retry(ext_vault)
    if not CHROME_USER_DATA.is_dir():
        return

    for prof in sorted(CHROME_USER_DATA.iterdir()):
        if not prof.is_dir() or (prof.name != "Default" and not prof.name.startswith("Profile ")):
            continue
        pv = ext_vault / prof.name
        for folder in CHROME_EXT_STORAGE_FOLDERS:
            src = prof / folder / CLAUDE_EXT_ID
            if src.exists():
                dst = pv / folder / CLAUDE_EXT_ID
                dst.parent.mkdir(parents=True, exist_ok=True)
                safe_move_with_retry(src, dst)

        idb_dir = prof / "IndexedDB"
        if idb_dir.is_dir():
            for ch in list(idb_dir.iterdir()):
                if _is_claude_origin_dirname(ch.name):
                    dst = pv / "IndexedDB" / ch.name
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    safe_move_with_retry(ch, dst)

        for cdb in (prof / "Cookies", prof / "Network/Cookies"):
            if not cdb.is_file():
                continue
            con = sqlite3.connect(str(cdb), timeout=5)
            try:
                cols = [r[1] for r in con.execute("PRAGMA table_info('cookies')")]
                hosts = [h for (h,) in con.execute("SELECT DISTINCT host_key FROM cookies") if is_claude_host(h)]
                if hosts:
                    rows = []
                    for h in hosts:
                        for row in con.execute("SELECT * FROM cookies WHERE host_key = ?", (h,)):
                            rows.append([
                                {"__b64__": x.hex()} if isinstance(x, (bytes, bytearray)) else x
                                for x in row
                            ])
                    cname = "network-cookies.json" if cdb.parent.name == "Network" else "cookies.json"
                    atomic_write_json(pv / cname, {"columns": cols, "rows": rows})
                    with con:
                        con.executemany("DELETE FROM cookies WHERE host_key = ?", [(h,) for h in hosts])
            finally:
                con.close()


def restore_chrome_claude_ext_state(slot_dir: Path, is_fresh_slot: bool):
    _assert_chrome_cookies_unlocked()
    ext_vault = slot_dir / "chrome_ext"
    if not CHROME_USER_DATA.is_dir():
        return

    for prof in sorted(CHROME_USER_DATA.iterdir()):
        if not prof.is_dir() or (prof.name != "Default" and not prof.name.startswith("Profile ")):
            continue
        for folder in CHROME_EXT_STORAGE_FOLDERS:
            cur = prof / folder / CLAUDE_EXT_ID
            if cur.exists():
                safe_remove_with_retry(cur)
        idb_dir = prof / "IndexedDB"
        if idb_dir.is_dir():
            for ch in list(idb_dir.iterdir()):
                if _is_claude_origin_dirname(ch.name):
                    safe_remove_with_retry(ch)
        for cdb in (prof / "Cookies", prof / "Network/Cookies"):
            if not cdb.is_file():
                continue
            con = sqlite3.connect(str(cdb), timeout=5)
            try:
                hosts = [h for (h,) in con.execute("SELECT DISTINCT host_key FROM cookies") if is_claude_host(h)]
                if hosts:
                    with con:
                        con.executemany("DELETE FROM cookies WHERE host_key = ?", [(h,) for h in hosts])
            finally:
                con.close()

        if is_fresh_slot:
            continue
        pv = ext_vault / prof.name
        if not pv.is_dir():
            continue
        for folder in CHROME_EXT_STORAGE_FOLDERS:
            src = pv / folder / CLAUDE_EXT_ID
            if src.exists():
                dst = prof / folder / CLAUDE_EXT_ID
                dst.parent.mkdir(parents=True, exist_ok=True)
                safe_move_with_retry(src, dst)
        saved_idb = pv / "IndexedDB"
        if saved_idb.is_dir():
            idb_dir.mkdir(parents=True, exist_ok=True)
            for ch in list(saved_idb.iterdir()):
                dst = idb_dir / ch.name
                if dst.exists():
                    safe_remove_with_retry(dst)
                safe_move_with_retry(ch, dst)

        for cdb, cname in ((prof / "Cookies", "cookies.json"), (prof / "Network/Cookies", "network-cookies.json")):
            if not cdb.is_file():
                continue
            saved = read_json_safe(pv / cname)
            if not isinstance(saved, dict) or not saved.get("rows"):
                continue
            cols = saved["columns"]
            placeholders = ",".join("?" for _ in cols)
            col_sql = ",".join(f'"{c}"' for c in cols)
            con = sqlite3.connect(str(cdb), timeout=5)
            try:
                cur_cols = [r[1] for r in con.execute("PRAGMA table_info('cookies')")]
                if cur_cols == cols:
                    with con:
                        for row in saved["rows"]:
                            vals = [
                                bytes.fromhex(x["__b64__"]) if isinstance(x, dict) and "__b64__" in x else x
                                for x in row
                            ]
                            con.execute(f"INSERT OR REPLACE INTO cookies ({col_sql}) VALUES ({placeholders})", vals)
            finally:
                con.close()


# ============================================================================
# Windows Credential Manager (advapi32.dll) for Claude Code CLI Isolation
# ============================================================================

class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", wintypes.FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


def _wincred_enum_claude() -> list:
    if os.name != "nt":
        return []
    adv = ctypes.windll.advapi32
    adv.CredEnumerateW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(_CREDENTIALW)))]
    adv.CredEnumerateW.restype = wintypes.BOOL
    adv.CredFree.argtypes = [ctypes.c_void_p]

    count = wintypes.DWORD(0)
    creds_ptr = ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))()
    entries = []
    if not adv.CredEnumerateW("Claude Code*", 0, ctypes.byref(count), ctypes.byref(creds_ptr)):
        return []
    try:
        for i in range(count.value):
            c = creds_ptr[i].contents
            tname = c.TargetName or ""
            if not any(tname == p or tname.startswith(p) for p in CLI_CRED_TARGETS):
                continue
            blob = bytes(c.CredentialBlob[:c.CredentialBlobSize]) if c.CredentialBlob and c.CredentialBlobSize else b""
            entries.append({
                "target": tname,
                "type": int(c.Type),
                "persist": int(c.Persist),
                "username": c.UserName or "",
                "blobHex": blob.hex(),
            })
    finally:
        adv.CredFree(creds_ptr)
    return entries


def _wincred_delete(target: str, cred_type: int = 1):
    if os.name != "nt":
        return
    adv = ctypes.windll.advapi32
    adv.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    adv.CredDeleteW.restype = wintypes.BOOL
    adv.CredDeleteW(target, cred_type, 0)


def _wincred_write(ent: dict):
    if os.name != "nt":
        return
    adv = ctypes.windll.advapi32
    adv.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
    adv.CredWriteW.restype = wintypes.BOOL
    blob = bytes.fromhex(ent.get("blobHex") or "")
    buf = (ctypes.c_ubyte * len(blob))(*blob) if blob else None
    c = _CREDENTIALW()
    c.Type = int(ent.get("type") or 1)  # CRED_TYPE_GENERIC = 1
    c.TargetName = ent["target"]
    c.UserName = ent.get("username") or os.environ.get("USERNAME", "claude")
    c.Persist = int(ent.get("persist") or 2)  # CRED_PERSIST_LOCAL_MACHINE = 2
    c.CredentialBlobSize = len(blob)
    c.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)) if buf else None
    adv.CredWriteW(ctypes.byref(c), 0)


def save_cli_credentials(cli_dir: Path):
    kc_file = cli_dir / "wincred.json"
    if IS_MOCK:
        mock_kc = HOME / ".mock-wincred.json"
        if mock_kc.is_file():
            safe_move_with_retry(mock_kc, kc_file)
        elif kc_file.exists():
            safe_remove_with_retry(kc_file)
        return
    entries = _wincred_enum_claude()
    for ent in entries:
        _wincred_delete(ent["target"], ent.get("type", 1))
    if entries:
        atomic_write_json(kc_file, {"entries": entries})
    elif kc_file.exists():
        safe_remove_with_retry(kc_file)


def restore_cli_credentials(cli_dir: Path, is_fresh_slot: bool):
    kc_file = cli_dir / "wincred.json"
    if IS_MOCK:
        mock_kc = HOME / ".mock-wincred.json"
        if mock_kc.exists():
            safe_remove_with_retry(mock_kc)
        if not is_fresh_slot and kc_file.is_file():
            safe_move_with_retry(kc_file, mock_kc)
        return
    for ent in _wincred_enum_claude():
        _wincred_delete(ent["target"], ent.get("type", 1))
    if is_fresh_slot:
        return
    doc = read_json_safe(kc_file, {}) or {}
    for ent in doc.get("entries", []):
        if ent.get("target"):
            _wincred_write(ent)


# ============================================================================
# Vault Save / Restore, Multi-Account Residue Trimming & Session Sync
# ============================================================================

def detect_live_account_uuid() -> str:
    cfg = read_json_safe(CONFIG_JSON, {})
    acct = cfg.get("lastKnownAccountUuid")
    return acct if isinstance(acct, str) and acct else ""


_EMAIL_CACHE = {}
_EMAIL_BYTES_RE = re.compile(rb"[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}")
_EMAIL_IGNORE_DOMAINS = (
    "anthropic.com", "claude.ai", "claude.com", "sentry.io", "intercom.io",
    "cloudflare.com", "example.com", "w3.org", "github.com", "npmjs.org",
)
_EMAIL_IGNORE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".svg", ".js", ".css", ".mjs", ".map")


def detect_live_account_email(app_sup_dir: Path = None, acct_uuid: str = "") -> str:
    if app_sup_dir is None:
        app_sup_dir = APP_SUPPORT
    cli_doc = read_json_safe(CLI_JSON, {}) or {}
    oa = cli_doc.get("oauthAccount")
    if isinstance(oa, dict):
        em = oa.get("emailAddress")
        oa_uuid = oa.get("accountUuid") or ""
        if isinstance(em, str) and "@" in em and (not acct_uuid or not oa_uuid or oa_uuid == acct_uuid):
            return em.strip()

    idb_dir = app_sup_dir / "IndexedDB/https_claude.ai_0.indexeddb.leveldb"
    if not idb_dir.is_dir():
        return ""
    files = sorted(
        [p for p in idb_dir.iterdir() if p.is_file() and p.suffix in (".log", ".ldb")],
        key=lambda x: x.stat().st_mtime_ns,
        reverse=True,
    )
    sig = tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in files[:12])
    ckey = str(idb_dir)
    cached = _EMAIL_CACHE.get(ckey)
    if cached and cached[0] == sig:
        return cached[1]

    found = ""
    for fp in files[:12]:
        try:
            if fp.stat().st_size > 12 * 1024 * 1024:
                continue
            raw = fp.read_bytes()
        except OSError:
            continue
        for m in _EMAIL_BYTES_RE.findall(raw):
            cand = m.decode("utf-8", "ignore").strip()
            cl = cand.lower()
            if cl.endswith(_EMAIL_IGNORE_EXTS):
                continue
            dom = cl.rsplit("@", 1)[-1]
            if any(dom == ign or dom.endswith("." + ign) for ign in _EMAIL_IGNORE_DOMAINS):
                continue
            if len(cl.split("@", 1)[0]) < 2:
                continue
            found = cand
            break
        if found:
            break
    _EMAIL_CACHE[ckey] = (sig, found)
    return found


def _scrub_desktop_config_dict(doc: dict, keep_acct_uuid: str, keep_org_uuid: str) -> tuple:
    if not isinstance(doc, dict):
        return doc, 0
    cleaned = json.loads(json.dumps(doc))
    removed = 0
    prefs = cleaned.get("preferences")
    if isinstance(prefs, dict):
        if keep_org_uuid and "keptLaunchLatchedOrganization" in prefs:
            if prefs["keptLaunchLatchedOrganization"] != keep_org_uuid:
                prefs["keptLaunchLatchedOrganization"] = keep_org_uuid
                removed += 1
        for pk in list(prefs.keys()):
            if pk.endswith("ByAccount") and isinstance(prefs[pk], dict) and keep_acct_uuid:
                for aid in list(prefs[pk].keys()):
                    if aid != keep_acct_uuid:
                        prefs[pk].pop(aid, None)
                        removed += 1
        ep = prefs.get("epitaxyPrefs")
        if isinstance(ep, dict):
            dcs = ep.get("dframe-code-sections")
            if isinstance(dcs, dict) and keep_acct_uuid:
                for k in list(dcs.keys()):
                    if not k.startswith(keep_acct_uuid + "/"):
                        dcs.pop(k, None)
                        removed += 1
            for ek in list(ep.keys()):
                if ek == "dframe-code-sections":
                    continue
                found = UUID_RE.findall(ek)
                if found:
                    keep_set = {x.lower() for x in (keep_acct_uuid, keep_org_uuid) if x}
                    if any(u.lower() not in keep_set for u in found):
                        ep.pop(ek, None)
                        removed += 1
    return cleaned, removed


def trim_legacy_org_residue(keep_acct_uuid: str, keep_org_uuid: str) -> dict:
    """Trim non-active org/account residue with full backup under .claude-account-vault\\trash-backup\\."""
    summary = {
        "usageSamplesRemoved": 0,
        "configKeysRemoved": 0,
        "desktopConfigKeysRemoved": 0,
        "presetAccountsRemoved": 0,
        "legacySessionsArchived": 0,
    }
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = TRASH_BACKUP_ROOT / f"host-claude-org-trim-{stamp}"

    def backup_file(src: Path, name: str):
        backup_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, backup_dir / name)

    # 1. Trim plan-usage-history.json
    puh = APP_SUPPORT / "plan-usage-history.json"
    if keep_org_uuid and puh.is_file():
        doc = read_json_safe(puh)
        if isinstance(doc, dict) and isinstance(doc.get("samples"), list):
            before = len(doc["samples"])
            kept = [s for s in doc["samples"] if isinstance(s, dict) and s.get("org") == keep_org_uuid]
            if len(kept) < before:
                backup_file(puh, "plan-usage-history.json.before")
                doc["samples"] = kept
                tmp = puh.with_name(f".plan-usage-history.trim.{os.getpid()}.tmp")
                tmp.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
                os.replace(tmp, puh)
                summary["usageSamplesRemoved"] = before - len(kept)

    # 2. Trim retired org dxt:allowlist* keys from config.json
    if keep_org_uuid and CONFIG_JSON.is_file():
        cfg = read_json_safe(CONFIG_JSON)
        if isinstance(cfg, dict):
            rm = [k for k in cfg.keys() if k.startswith("dxt:allowlist") and keep_org_uuid not in k]
            if rm:
                backup_file(CONFIG_JSON, "config.json.before")
                for k in rm:
                    cfg.pop(k, None)
                atomic_write_json(CONFIG_JSON, cfg)
                summary["configKeysRemoved"] = len(rm)

    # 3. Trim retired account/org UUIDs from claude_desktop_config.json
    if keep_acct_uuid and DESKTOP_CFG_JSON.is_file():
        cdc = read_json_safe(DESKTOP_CFG_JSON)
        if isinstance(cdc, dict):
            cleaned, rm_cnt = _scrub_desktop_config_dict(cdc, keep_acct_uuid, keep_org_uuid)
            if rm_cnt > 0:
                backup_file(DESKTOP_CFG_JSON, "claude_desktop_config.json.before")
                atomic_write_json(DESKTOP_CFG_JSON, cleaned)
                summary["desktopConfigKeysRemoved"] = rm_cnt

    # 4. Trim retired account UUIDs from ccd-session-presets.json
    if keep_acct_uuid and CCD_PRESETS_JSON.is_file():
        presets_doc = read_json_safe(CCD_PRESETS_JSON)
        if isinstance(presets_doc, dict) and isinstance(presets_doc.get("byAccount"), dict):
            by_acct = presets_doc["byAccount"]
            rm_accts = [aid for aid in list(by_acct.keys()) if aid != keep_acct_uuid]
            if rm_accts:
                backup_file(CCD_PRESETS_JSON, "ccd-session-presets.json.before")
                for aid in rm_accts:
                    by_acct.pop(aid, None)
                atomic_write_json(CCD_PRESETS_JSON, presets_doc)
                summary["presetAccountsRemoved"] = len(rm_accts)

    # 5. Archive non-active UUID folders under claude-code-sessions
    if keep_acct_uuid and SESS_ROOT.is_dir():
        for child in sorted(SESS_ROOT.iterdir()):
            if child.is_dir() and child.name != keep_acct_uuid:
                LEGACY_SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
                dst = LEGACY_SESSIONS_DIR / child.name
                if dst.exists():
                    dst = LEGACY_SESSIONS_DIR / f"{child.name}-{time.time_ns()}"
                safe_move_with_retry(child, dst)
                summary["legacySessionsArchived"] += 1

    return summary


def _save_shared_desktop_cfg_fields():
    if not DESKTOP_CFG_JSON.is_file():
        return
    doc = read_json_safe(DESKTOP_CFG_JSON)
    if not isinstance(doc, dict):
        return
    shared = dict(read_json_safe(SHARED_DESKTOP_CFG, {}) or {})
    changed = False
    for k in DESKTOP_CFG_SHARED_TOP_KEYS:
        if k in doc and shared.get(k) != doc[k]:
            shared[k] = doc[k]
            changed = True
    if changed or (shared and not SHARED_DESKTOP_CFG.is_file()):
        atomic_write_json(SHARED_DESKTOP_CFG, shared)


def _merge_shared_desktop_cfg_into_live(is_fresh_slot: bool):
    shared = read_json_safe(SHARED_DESKTOP_CFG, {}) or {}
    if not shared:
        return
    if is_fresh_slot or not DESKTOP_CFG_JSON.is_file():
        fresh = {k: shared[k] for k in DESKTOP_CFG_SHARED_TOP_KEYS if k in shared}
        if fresh:
            atomic_write_json(DESKTOP_CFG_JSON, fresh)
        return
    doc = read_json_safe(DESKTOP_CFG_JSON)
    if not isinstance(doc, dict):
        return
    changed = False
    for k in DESKTOP_CFG_SHARED_TOP_KEYS:
        if k in shared and doc.get(k) != shared[k]:
            doc[k] = shared[k]
            changed = True
    if changed:
        atomic_write_json(DESKTOP_CFG_JSON, doc)


def save_active_slot_to_disk(slot_dir: Path, include_chrome_ext: bool = False):
    slot_dir.mkdir(parents=True, exist_ok=True)
    _save_shared_desktop_cfg_fields()

    app_dst = slot_dir / "app_support"
    if app_dst.exists():
        safe_remove_with_retry(app_dst)
    app_dst.mkdir(parents=True, exist_ok=True)

    if APP_SUPPORT.is_dir():
        for item in list(APP_SUPPORT.iterdir()):
            if item.name in SHARED_APP_SUPPORT_ITEMS:
                continue
            if item.name in EPHEMERAL_APP_SUPPORT_ITEMS:
                try:
                    safe_remove_with_retry(item, retries=3, delay=0.1)
                except OSError:
                    pass
                continue
            # Special handling for logs\ to keep chrome-native-host.log untouched (open handle!)
            if item.name.lower() == "logs" and item.is_dir():
                logs_dst = app_dst / item.name
                for lp in list(item.iterdir()):
                    if lp.name.lower() == "chrome-native-host.log":
                        continue
                    logs_dst.mkdir(parents=True, exist_ok=True)
                    safe_move_with_retry(lp, logs_dst / lp.name)
                continue
            safe_move_with_retry(item, app_dst / item.name)

    # Isolate ~/.claude.json & CLI credential/policy files while sharing clean project trusts
    cli_dir = slot_dir / "cli"
    if cli_dir.exists():
        safe_remove_with_retry(cli_dir)
    cli_dir.mkdir(parents=True, exist_ok=True)
    if CLI_JSON.is_file():
        doc = read_json_safe(CLI_JSON)
        if isinstance(doc, dict):
            shared_cur = read_json_safe(SHARED_CLI_PROJECTS, {}) or {}
            merged = dict(shared_cur.get("projects") or {})
            if isinstance(doc.get("projects"), dict):
                for pp, pv in doc["projects"].items():
                    if isinstance(pv, dict):
                        cp = {k: pv[k] for k in CLI_PROJECT_SHARED_SUBKEYS if k in pv}
                        if cp:
                            merged[pp] = cp
            shared_out = {"projects": merged}
            for k in CLI_JSON_SHARED_KEYS:
                if k != "projects" and k in doc:
                    shared_out[k] = doc[k]
            atomic_write_json(SHARED_CLI_PROJECTS, shared_out)
        safe_move_with_retry(CLI_JSON, cli_dir / "dot-claude.json")

    rel_store = cli_dir / "files"
    for rel in CLI_ISOLATED_REL_PATHS:
        src = HOME / rel
        if src.exists() or src.is_symlink():
            dst = rel_store / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            safe_move_with_retry(src, dst)
    save_cli_credentials(cli_dir)

    if include_chrome_ext:
        save_chrome_claude_ext_state(slot_dir)


def restore_slot_from_disk(slot_dir: Path, is_fresh_slot: bool, include_chrome_ext: bool = False):
    APP_SUPPORT.mkdir(parents=True, exist_ok=True)
    for existing in list(APP_SUPPORT.iterdir()):
        if existing.name in SHARED_APP_SUPPORT_ITEMS:
            continue
        if existing.name.lower() == "logs" and existing.is_dir():
            for lp in list(existing.iterdir()):
                if lp.name.lower() == "chrome-native-host.log":
                    continue
                safe_remove_with_retry(lp)
            continue
        safe_remove_with_retry(existing)

    if not is_fresh_slot:
        src_app = slot_dir / "app_support"
        if src_app.is_dir():
            for item in list(src_app.iterdir()):
                if item.name in SHARED_APP_SUPPORT_ITEMS or item.name in EPHEMERAL_APP_SUPPORT_ITEMS:
                    continue
                if item.name.lower() == "logs" and item.is_dir():
                    logs_live = APP_SUPPORT / item.name
                    logs_live.mkdir(parents=True, exist_ok=True)
                    for lp in list(item.iterdir()):
                        if lp.name.lower() == "chrome-native-host.log":
                            continue
                        tgt = logs_live / lp.name
                        if tgt.exists():
                            safe_remove_with_retry(tgt)
                        safe_move_with_retry(lp, tgt)
                    continue
                safe_move_with_retry(item, APP_SUPPORT / item.name)

    _merge_shared_desktop_cfg_into_live(is_fresh_slot=is_fresh_slot)

    if CLI_JSON.exists() or CLI_JSON.is_symlink():
        safe_remove_with_retry(CLI_JSON)
    for rel in CLI_ISOLATED_REL_PATHS:
        p = HOME / rel
        if p.exists() or p.is_symlink():
            safe_remove_with_retry(p)

    cli_dir = slot_dir / "cli"
    shared_cli = read_json_safe(SHARED_CLI_PROJECTS, {}) or {}
    saved_dot = cli_dir / "dot-claude.json"
    if not is_fresh_slot and saved_dot.is_file():
        safe_move_with_retry(saved_dot, CLI_JSON)
        doc = read_json_safe(CLI_JSON)
        if isinstance(doc, dict) and isinstance(shared_cli.get("projects"), dict):
            cur_p = dict(doc.get("projects") or {})
            changed = False
            for pk, pv in shared_cli["projects"].items():
                if pk not in cur_p:
                    cur_p[pk] = pv
                    changed = True
            if changed:
                doc["projects"] = cur_p
                atomic_write_json(CLI_JSON, doc)
    elif is_fresh_slot and shared_cli:
        fresh = {k: shared_cli[k] for k in CLI_JSON_SHARED_KEYS if k in shared_cli}
        if fresh:
            atomic_write_json(CLI_JSON, fresh)

    if not is_fresh_slot:
        rel_store = cli_dir / "files"
        if rel_store.is_dir():
            for rel in CLI_ISOLATED_REL_PATHS:
                src = rel_store / rel
                if src.exists() or src.is_symlink():
                    dst = HOME / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    safe_move_with_retry(src, dst)
    restore_cli_credentials(cli_dir, is_fresh_slot=is_fresh_slot)

    if include_chrome_ext:
        restore_chrome_claude_ext_state(slot_dir, is_fresh_slot=is_fresh_slot)


def _encode_project_dir(cwd: str) -> str:
    return re.sub(r"[^A-Za-z0-9-]", "-", cwd)


def _has_matching_jsonl(cwd: str, cli_sid: str) -> bool:
    if not cli_sid:
        return False
    if cwd and (PROJECTS_ROOT / _encode_project_dir(cwd) / f"{cli_sid}.jsonl").is_file():
        return True
    return any(PROJECTS_ROOT.glob(f"*/{cli_sid}.jsonl"))


def _freshness_key(d: dict, mtime: float) -> tuple:
    return (max(int(d.get("lastActivityAt") or 0), int(d.get("lastTurnEdgeAt") or 0)), int(mtime * 1000))


def _sanitize_session(d: dict) -> dict:
    c = dict(d)
    for k in SESSION_STRIP_KEYS:
        c.pop(k, None)
    if "startedFromEnvironmentId" in c:
        c["startedFromEnvironmentId"] = None
    return c


def _find_org_dir(sroot: Path, acct_uuid: str):
    if not acct_uuid or not (sroot / acct_uuid).is_dir():
        return None
    orgs = sorted([p for p in (sroot / acct_uuid).iterdir() if p.is_dir()], key=lambda x: x.stat().st_mtime, reverse=True)
    return orgs[0] if orgs else None


def sync_sessions_into_live_slot(meta: dict) -> dict:
    active_id = meta.get("activeSlot")
    live_acct = detect_live_account_uuid()
    res = {"ready": False, "synced": [], "archivedSynced": [], "alreadyLatest": 0}
    if not live_acct:
        return res
    target_dir = _find_org_dir(SESS_ROOT, live_acct)
    if not target_dir:
        return res
    res["ready"] = True

    latest_by_sid = {}

    def scan(sdir: Path, src_label: str, is_target: bool):
        if not sdir or not sdir.is_dir():
            return
        for p in sdir.glob("local_*.json"):
            d = read_json_safe(p)
            if not isinstance(d, dict):
                continue
            sid = d.get("sessionId") or p.stem
            st = p.stat()
            key = _freshness_key(d, st.st_mtime)
            prev = latest_by_sid.get(sid)
            if prev is None or key > prev["key"] or (key == prev["key"] and is_target):
                latest_by_sid[sid] = {"sid": sid, "path": p, "stat": st, "data": d, "key": key, "src": src_label, "is_target": is_target}

    scan(target_dir, active_id or "active", True)
    for sid_slot in get_slot_ids(meta):
        if sid_slot == active_id:
            continue
        scfg = meta["slots"][sid_slot]
        sroot = VAULT_ROOT / "slots" / sid_slot / "app_support/claude-code-sessions"
        o_uuid = scfg.get("accountUuid") or (read_json_safe(VAULT_ROOT / "slots" / sid_slot / "app_support/config.json", {}) or {}).get("lastKnownAccountUuid") or ""
        o_org = _find_org_dir(sroot, o_uuid)
        if o_org:
            scan(o_org, scfg.get("name") or sid_slot, False)

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_dir = TRASH_BACKUP_ROOT / f"host-claude-session-sync-{stamp}"
    backup_created = False

    for sid in sorted(latest_by_sid.keys()):
        rec = latest_by_sid[sid]
        d = rec["data"]
        cwd = d.get("cwd") or ""
        is_arch = bool(d.get("isArchived"))
        dst = target_dir / rec["path"].name
        if rec["is_target"]:
            if not is_arch:
                res["alreadyLatest"] += 1
            continue
        if not cwd or not Path(cwd).exists() or not _has_matching_jsonl(cwd, d.get("cliSessionId")):
            continue
        if is_arch and not dst.exists():
            continue
        clean = _sanitize_session(d)
        if dst.is_file():
            if not backup_created:
                backup_dir.mkdir(parents=True, exist_ok=True)
                backup_created = True
            shutil.copy2(dst, backup_dir / dst.name)
        tmp = dst.with_name(dst.name + ".sync.tmp")
        tmp.write_text(json.dumps(clean, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, dst)
        os.utime(dst, (rec["stat"].st_atime, rec["stat"].st_mtime))
        entry = {"title": clean.get("title") or sid, "cwd": cwd, "fromSlot": rec["src"]}
        if is_arch:
            res["archivedSynced"].append(entry)
        else:
            res["synced"].append(entry)
    return res


def count_shared_memories() -> dict:
    total = 0
    proj_dirs = 0
    jsonl_count = 0
    if PROJECTS_ROOT.is_dir():
        for mdir in PROJECTS_ROOT.glob("*/memory"):
            if mdir.is_dir():
                files = [p for p in mdir.glob("*.md") if p.name != "MEMORY.md"]
                if files:
                    proj_dirs += 1
                    total += len(files)
        jsonl_count = sum(1 for _ in PROJECTS_ROOT.glob("*/*.jsonl"))
    return {
        "memoryFiles": total,
        "projectDirs": proj_dirs,
        "jsonlCount": jsonl_count,
        "hasGlobalClaudeMd": (CLAUDE_DIR / "CLAUDE.md").is_file(),
    }


def detect_host_residue_preview() -> dict:
    live_acct = detect_live_account_uuid()
    live_org = detect_org_uuid_for_app_support(APP_SUPPORT, live_acct)
    extra_sessions = 0
    if live_acct and SESS_ROOT.is_dir():
        extra_sessions = sum(1 for p in SESS_ROOT.iterdir() if p.is_dir() and p.name != live_acct)
    extra_orgs = 0
    puh = read_json_safe(APP_SUPPORT / "plan-usage-history.json", {}) or {}
    if live_org and isinstance(puh.get("samples"), list):
        orgs = {s.get("org") for s in puh["samples"] if isinstance(s, dict) and s.get("org")}
        extra_orgs = len([o for o in orgs if o != live_org])
    cdc = read_json_safe(DESKTOP_CFG_JSON, {}) or {}
    _, cdc_extra = _scrub_desktop_config_dict(cdc, live_acct, live_org) if live_acct else ({}, 0)
    extra_presets = 0
    presets_doc = read_json_safe(CCD_PRESETS_JSON, {}) or {}
    if live_acct and isinstance(presets_doc.get("byAccount"), dict):
        extra_presets = sum(1 for aid in presets_doc["byAccount"].keys() if aid != live_acct)
    return {
        "extraSessionAccounts": extra_sessions,
        "extraUsageOrgs": extra_orgs,
        "extraDesktopConfigKeys": cdc_extra,
        "extraPresetAccounts": extra_presets,
    }


# ============================================================================
# High-Level Operations (HTTP API)
# ============================================================================

def build_full_state(force_probe: bool = False) -> dict:
    with STATE_LOCK:
        meta = read_json_safe(VAULT_META)
        guard = sync_guard_runtime(meta, force_probe=force_probe, allow_auto_unlock=False)
        probe = dict(LAST_EGRESS_PROBE)
        now_t = time.time()

        c_ts, c_val = _AUX_CACHE["chrome"]
        if force_probe or c_val is None or (now_t - c_ts) >= 20.0:
            chrome_ext = inspect_chrome_claude_extension()
            _AUX_CACHE["chrome"] = (now_t, chrome_ext)
        else:
            chrome_ext = c_val

        m_ts, m_val = _AUX_CACHE["mem"]
        if force_probe or m_val is None or (now_t - m_ts) >= 30.0:
            mem = count_shared_memories()
            _AUX_CACHE["mem"] = (now_t, mem)
        else:
            mem = m_val

        f_ts, f_val = _AUX_CACHE["fw"]
        if force_probe or f_val is None or (now_t - f_ts) >= 30.0:
            fw = inspect_host_firewall_health()
            _AUX_CACHE["fw"] = (now_t, fw)
        else:
            fw = f_val

        claude_running = is_claude_running()

        if meta is None:
            live_acct = detect_live_account_uuid()
            live_org = detect_org_uuid_for_app_support(APP_SUPPORT, live_acct)
            live_email = detect_live_account_email(APP_SUPPORT, live_acct) if live_acct else ""
            live_label = live_email.split("@", 1)[0] if live_email and "@" in live_email else ""
            live_quota = collect_slot_quota(
                "live",
                {"name": live_label or "当前账号", "initialized": bool(live_acct), "accountUuid": live_acct, "quotaSnapshot": {}, "manualQuota": {}},
                is_active=True,
            )
            return {
                "initialized": False,
                "mode": "host",
                "platform": "windows",
                "claudeInstallKind": CLAUDE_INSTALL_KIND,
                "appSupportDir": str(APP_SUPPORT),
                "liveAccountUuid": live_acct,
                "liveOrgUuid": live_org,
                "liveAccountEmail": live_email,
                "liveAccountLabel": live_label,
                "liveQuota": live_quota,
                "residuePreview": detect_host_residue_preview(),
                "claudeRunning": claude_running,
                "egressProbe": probe,
                "hostGuard": guard,
                "firewall": fw,
                "chromeExt": chrome_ext,
                "memories": mem,
                "presets": NODE_PRESETS,
                "axStatus": dict(AX_STATUS),
                "now": int(time.time()),
            }

        active_id = meta["activeSlot"]
        live_acct = detect_live_account_uuid()
        if live_acct and meta["slots"][active_id].get("accountUuid") != live_acct:
            meta["slots"][active_id]["accountUuid"] = live_acct
            meta["slots"][active_id]["initialized"] = True
            atomic_write_json(VAULT_META, meta)

        slot_ids = get_slot_ids(meta)
        slots_out = {}
        for sid in slot_ids:
            cfg = meta["slots"][sid]
            quota = collect_slot_quota(sid, cfg, is_active=(sid == active_id))
            slots_out[sid] = {
                "id": sid,
                "name": cfg.get("name") or sid,
                "active": (sid == active_id),
                "initialized": bool(cfg.get("initialized")),
                "accountUuid": cfg.get("accountUuid") or "",
                "boundIP": cfg.get("boundIP") or "",
                "boundClashGroup": cfg.get("boundClashGroup") or "",
                "boundLabel": cfg.get("boundLabel") or "",
                "lastUsedAt": cfg.get("lastUsedAt") or "",
                "quota": quota,
            }

        active_bound_ip = meta["slots"][active_id].get("boundIP") or ""
        effective_ip = probe.get("ip") or guard.get("liveIP") or ""
        ip_matches = bool(active_bound_ip) and (effective_ip == active_bound_ip) and probe.get("loc") != "CN" and bool(probe.get("ipv6Blocked", True))

        cur_settings = dict(meta.get("settings") or {})
        cur_settings.setdefault("syncChromeExt", False)
        cur_settings.setdefault("syncSessionsOnSwitch", False)

        return {
            "initialized": True,
            "mode": "host",
            "platform": "windows",
            "claudeInstallKind": CLAUDE_INSTALL_KIND,
            "appSupportDir": str(APP_SUPPORT),
            "activeSlot": active_id,
            "slotOrder": slot_ids,
            "settings": cur_settings,
            "slots": slots_out,
            "claudeRunning": claude_running,
            "ipMatchesActiveSlot": ip_matches,
            "egressProbe": probe,
            "hostGuard": guard,
            "firewall": fw,
            "chromeExt": chrome_ext,
            "memories": mem,
            "presets": NODE_PRESETS,
            "axStatus": dict(AX_STATUS),
            "now": int(time.time()),
        }


def api_init_vault(body: dict) -> dict:
    with STATE_LOCK:
        s1_name = (body.get("slot1Name") or "宿主机号1").strip()
        s2_name = (body.get("slot2Name") or "宿主机号2").strip()
        s1_ip = (body.get("slot1IP") or "").strip()
        s2_ip = (body.get("slot2IP") or "").strip()
        if not s1_ip or not s2_ip:
            raise ValueError("请为两个槽位都绑定固定出口 IP")

        p1 = _resolve_preset(s1_ip, body.get("slot1ClashGroup") if "slot1ClashGroup" in body else None)
        p2 = _resolve_preset(s2_ip, body.get("slot2ClashGroup") if "slot2ClashGroup" in body else None)
        live_acct = detect_live_account_uuid()
        live_org = detect_org_uuid_for_app_support(APP_SUPPORT, live_acct)
        trim_res = {}
        if live_acct and not is_claude_running():
            trim_res = trim_legacy_org_residue(live_acct, live_org)

        meta = {
            "schemaVersion": 2,
            "mode": "host",
            "platform": "windows",
            "createdAt": datetime.datetime.now().astimezone().isoformat(),
            "activeSlot": "slot1",
            "slotOrder": ["slot1", "slot2"],
            "settings": {
                "syncChromeExt": bool(body.get("syncChromeExt", False)),
                "syncSessionsOnSwitch": bool(body.get("syncSessionsOnSwitch", False)),
            },
            "slots": {
                "slot1": {
                    "name": s1_name,
                    "initialized": bool(live_acct),
                    "accountUuid": live_acct,
                    "boundIP": s1_ip,
                    "boundClashGroup": body.get("slot1ClashGroup") or (p1["clashGroup"] if p1 else ""),
                    "boundLabel": body.get("slot1Label") or (p1["label"] if p1 else f"自定义节点 ({s1_ip})"),
                    "lastUsedAt": datetime.datetime.now().astimezone().isoformat(),
                    "quotaSnapshot": {},
                    "manualQuota": {},
                },
                "slot2": {
                    "name": s2_name,
                    "initialized": False,
                    "accountUuid": "",
                    "boundIP": s2_ip,
                    "boundClashGroup": body.get("slot2ClashGroup") or (p2["clashGroup"] if p2 else ""),
                    "boundLabel": body.get("slot2Label") or (p2["label"] if p2 else f"自定义节点 ({s2_ip})"),
                    "lastUsedAt": "",
                    "quotaSnapshot": {},
                    "manualQuota": {},
                },
            },
        }
        VAULT_ROOT.mkdir(parents=True, exist_ok=True)
        (VAULT_ROOT / "slots/slot1").mkdir(parents=True, exist_ok=True)
        (VAULT_ROOT / "slots/slot2").mkdir(parents=True, exist_ok=True)
        atomic_write_json(VAULT_META, meta)
        save_guard_persisted(False, load_guard_persisted()["blockedEvents"])
        log_event(f"INIT_VAULT: slot1={s1_name}({s1_ip}), slot2={s2_name}({s2_ip})")
        return {"ok": True, "trimSummary": trim_res, "state": build_full_state(force_probe=True)}


def api_switch_slot(body: dict) -> dict:
    with STATE_LOCK:
        meta = read_json_safe(VAULT_META)
        if not meta:
            raise ValueError("宿主机配置仓尚未初始化")
        target_slot = body.get("targetSlot")
        if target_slot not in (meta.get("slots") or {}):
            raise ValueError("无效的目标槽位")
        cur_slot = meta["activeSlot"]
        if cur_slot == target_slot:
            raise ValueError("当前已经处于该槽位")

        force = bool(body.get("force", False))
        sync_chrome_ext = bool(body.get("syncChromeExt", meta.get("settings", {}).get("syncChromeExt", False)))
        sync_sessions_on_switch = bool(body.get("syncSessionsOnSwitch", meta.get("settings", {}).get("syncSessionsOnSwitch", False)))
        steps = []

        # Step 1: Active agent / write protection
        if not force:
            busy_info = check_active_claude_work()
            if busy_info["busy"]:
                return {"ok": False, "needsConfirm": True, "activeWork": busy_info, "steps": steps}
        steps.append({"step": "检查后台活跃代理", "ok": True, "detail": "无阻塞活跃写入（或已确认强制退出）"})

        # Step 2: Chrome Fail-Closed guard — abort BEFORE mutating vault/Clash if Chrome dir is inaccessible,
        # chrome.exe refuses to exit, or Network\Cookies remains locked!
        chrome_was_reopened = False
        if sync_chrome_ext:
            if not _can_access_chrome_dir():
                audit_log("SWITCH_ABORT", f"from={cur_slot} to={target_slot} reason=inaccessible_chrome_dir")
                raise RuntimeError(
                    "已开启「隔离 Chrome 插件/Cookie」，但无法访问 Chrome 数据目录（权限不足或被安全软件拦截）。"
                    "为防旧号 Chrome 插件与 Cookie 在新出口 IP 串号，已中止本次切号！请检查目录权限，或明确关闭「隔离 Chrome 插件」开关后再切换。"
                )
            if is_chrome_running() and not force:
                return {
                    "ok": False,
                    "needsConfirm": True,
                    "activeWork": {"busy": True, "reason": "已开启「同步隔离 Chrome Claude 插件与 Cookie」，需要优雅退出并重开 Chrome（保留其他网站登录态与标签页），确认继续吗？"},
                    "steps": steps,
                }
            chrome_was_reopened = quit_chrome_cleanly()
            if is_chrome_running():
                audit_log("SWITCH_ABORT", f"from={cur_slot} to={target_slot} reason=chrome_quit_failed")
                raise RuntimeError(
                    "检测到 chrome.exe 仍在运行未能完全退出（请检查系统托盘后台进程或手动关闭全部 Chrome 窗口后重试）。"
                    "为防带锁损坏 Network\\Cookies 或旧号插件后台串线，已中止本次切号！"
                )
            _assert_chrome_cookies_unlocked()
            audit_log("SWITCH_START", f"from={cur_slot} to={target_slot} syncChrome={sync_chrome_ext} syncSessions={sync_sessions_on_switch} force={force}")
            steps.append({
                "step": "Chrome 优雅退出与文件解锁校验",
                "ok": True,
                "detail": "已确认零 chrome.exe 进程且 Network\\Cookies 完全解锁（切完自动重开，保留其他网站）" if chrome_was_reopened else "Chrome 未运行，Network\\Cookies 已解锁就绪",
            })
        else:
            audit_log("SWITCH_START", f"from={cur_slot} to={target_slot} syncChrome={sync_chrome_ext} syncSessions={sync_sessions_on_switch} force={force}")
            steps.append({
                "step": "Chrome 防漏提示",
                "ok": True,
                "detail": "未开启 Chrome 插件/Cookie 隔离（门禁 REJECT 会立即拦截 Chrome 中所有 Anthropic 请求）",
            })

        # Step 3: Fail-Closed FIRST — Lock '宿主机 Claude 门禁' -> REJECT & drop ONLY Host Anthropic connections
        ipc = find_clash_ipc()
        clash_info = inspect_clash_host(ipc)
        if not clash_info.get("ok") or not clash_info.get("hasGate"):
            raise RuntimeError(f"宿主机 Clash 门禁（{HOST_GATE_GROUP}）未就绪，已拒绝切号！请确认 Clash Party 运行且门禁已生效")

        lock_ok, closed_cnt, lock_err = set_host_gate_reject(ipc)
        if not lock_ok:
            raise RuntimeError(f"无法开启宿主机 Anthropic 拦截 (REJECT): {lock_err}，已中止切号")
        steps.append({
            "step": "先开启宿主机 Anthropic 熔断拦截 (REJECT)",
            "ok": True,
            "detail": f"已将「{HOST_GATE_GROUP}」切至 REJECT，断开 {closed_cnt} 条宿主机旧 Anthropic 连接",
        })

        # Step 4: Quit Claude Desktop cleanly & hard-assert ZERO Claude processes remain!
        quit_claude_desktop_cleanly()
        rem_pids = get_claude_pids()
        if rem_pids:
            raise RuntimeError(f"检测到宿主机 Claude 进程仍存活 ({rem_pids})，已保持 REJECT 拦截并中止切号")
        steps.append({
            "step": "彻底退出宿主机 Claude Desktop 并校验零残留进程",
            "ok": True,
            "detail": "已通过 Win32 进程枚举确认全部 Claude 进程归零（自动忽略 Chrome 常驻 chrome-native-host.exe）",
        })

        # Step 5: Snapshot outgoing quota + trim residue + atomic vault swap (with lock retry & rollback!)
        src_cfg = meta["slots"][cur_slot]
        dst_cfg = meta["slots"][target_slot]
        VAULT_ROOT.mkdir(parents=True, exist_ok=True)
        with _FileSwitchLock(LOCK_FILE):
            if TX_FILE.is_file():
                raise RuntimeError("检测到上次切换残留事务锁，请先检查配置仓状态")

            live_acct = detect_live_account_uuid()
            if live_acct:
                src_cfg["accountUuid"] = live_acct
                src_cfg["initialized"] = True
                live_org = detect_org_uuid_for_app_support(APP_SUPPORT, live_acct)
                trim_legacy_org_residue(live_acct, live_org)
            src_cfg["quotaSnapshot"] = collect_slot_quota(cur_slot, src_cfg, is_active=True)

            src_dir = VAULT_ROOT / "slots" / cur_slot
            dst_dir = VAULT_ROOT / "slots" / target_slot
            is_fresh = not (dst_dir / "app_support/config.json").is_file()

            atomic_write_json(TX_FILE, {"state": "swapping", "from": cur_slot, "to": target_slot, "at": time.time()})
            saved_src = False
            try:
                save_active_slot_to_disk(src_dir, include_chrome_ext=sync_chrome_ext)
                saved_src = True
                restore_slot_from_disk(dst_dir, is_fresh_slot=is_fresh, include_chrome_ext=sync_chrome_ext)
                meta["activeSlot"] = target_slot
                dst_acct = detect_live_account_uuid()
                if dst_acct:
                    dst_cfg["accountUuid"] = dst_acct
                    dst_cfg["initialized"] = True
                dst_cfg["lastUsedAt"] = datetime.datetime.now().astimezone().isoformat()
                atomic_write_json(VAULT_META, meta)
                TX_FILE.unlink(missing_ok=True)
            except BaseException as exc:
                log_event(f"SWITCH_ROLLBACK: {type(exc).__name__}: {exc}")
                if saved_src:
                    if not is_fresh:
                        dst_app = dst_dir / "app_support"
                        dst_app.mkdir(parents=True, exist_ok=True)
                        for item in list(APP_SUPPORT.iterdir()):
                            if item.name not in SHARED_APP_SUPPORT_ITEMS and item.name not in EPHEMERAL_APP_SUPPORT_ITEMS:
                                back = dst_app / item.name
                                if not back.exists():
                                    safe_move_with_retry(item, back)
                    restore_slot_from_disk(src_dir, is_fresh_slot=False, include_chrome_ext=sync_chrome_ext)
                    meta["activeSlot"] = cur_slot
                    atomic_write_json(VAULT_META, meta)
                    TX_FILE.unlink(missing_ok=True)
                raise

        steps.append({
            "step": f"宿主机配置仓原子切换（{src_cfg['name']} → {dst_cfg['name']}）",
            "ok": True,
            "detail": "首次纯净初始化（待登录一次，零他号 UUID 残留）" if is_fresh else "免清理原样恢复专属登录态、Cookie 与设备 ID",
        })

        if sync_sessions_on_switch:
            sync_res = sync_sessions_into_live_slot(meta)
            steps.append({
                "step": "对齐共享记忆与历史会话（仅供回看）",
                "ok": True,
                "detail": (
                    f"已同步 {len(sync_res['synced'])} 个活跃会话（已是最新 {sync_res['alreadyLatest']} 个）；续聊建议点 + New"
                    if sync_res["ready"]
                    else "目标槽位首次登录并点一下 </> Code 后，点「同步会话」即可拉齐"
                ),
            })
        else:
            steps.append({
                "step": "跳过自动同步历史会话",
                "ok": True,
                "detail": "已关闭切号自动导入会话（各槽位会话彼此独立，共享记忆文件不受影响）",
            })

        # Step 6: Switch Host Clash 'Claude-Chrome 保护出口' via MCP (Named Pipe fallback) & drop old conns
        save_guard_persisted(False, load_guard_persisted()["blockedEvents"])
        target_grp = (dst_cfg.get("boundClashGroup") or "").strip()
        clash_info = inspect_clash_host(ipc)
        if target_grp and target_grp in clash_info.get("hostChoices", []) and clash_info.get("hostSelector") != target_grp:
            sw_ok, sw_closed, sw_err = switch_host_selector(ipc, target_grp)
            if not sw_ok:
                steps.append({"step": f"切换 Clash「{HOST_EXIT_GROUP}」", "ok": False, "detail": sw_err})
            else:
                time.sleep(0.4 if not IS_MOCK else 0.0)
                steps.append({
                    "step": f"联动切换 Clash「{HOST_EXIT_GROUP}」→ {target_grp}",
                    "ok": True,
                    "detail": f"已切换出口节点（MCP/Named Pipe），并清理 {sw_closed} 条宿主机旧连接",
                })
        else:
            same_grp = bool(target_grp and clash_info.get("hostSelector") == target_grp)
            sw_closed = close_host_claude_connections(ipc, drop_all_host_cc=(not same_grp))
            steps.append({
                "step": f"核对 Clash「{HOST_EXIT_GROUP}」",
                "ok": True,
                "detail": (
                    f"同出口无需切换：{clash_info.get('hostChain')}（已清理 {sw_closed} 条 Anthropic 旧连接，保留 Chrome 其他网页）"
                    if same_grp
                    else f"当前策略组：{clash_info.get('hostChain')}（已清理 {sw_closed} 条宿主机旧连接）"
                ),
            })

        # Step 7: Live 127.0.0.1:7896 IPv4 + loc != CN + IPv6 block verification!
        probe = probe_host_claude_egress(force=True)
        bound_ip = (dst_cfg.get("boundIP") or "").strip()
        ip_ok = (
            bool(bound_ip)
            and probe.get("ip") == bound_ip
            and probe.get("loc") != "CN"
            and bool(probe.get("ipv6Blocked", True))
        )
        if not ip_ok:
            set_host_gate_reject(ipc)
            audit_log(
                "SWITCH_BLOCKED",
                f"from={cur_slot} to={target_slot} liveIP={probe.get('ip') or 'none'} "
                f"loc={probe.get('loc')} v6Blocked={probe.get('ipv6Blocked')} boundIP={bound_ip}",
            )
            steps.append({
                "step": "7896 真实出口 IP 核验（已拦截！）",
                "ok": False,
                "detail": f"当前实测 {probe.get('ip') or '不可达'} (loc={probe.get('loc')}, IPv6阻断={probe.get('ipv6Blocked')}) ≠ 绑定 {bound_ip}；已保持 REJECT 拦截，禁止启动 Claude！",
            })
            return {
                "ok": False,
                "blocked": True,
                "isFreshSlot": is_fresh,
                "steps": steps,
                "state": build_full_state(force_probe=False),
            }

        steps.append({
            "step": "7896 真实出口 IP 核验通过",
            "ok": True,
            "detail": f"实测出口 {probe['ip']} ({probe.get('loc')}) == 绑定 IP，IPv6 已阻断",
        })

        # Step 8: Unlock '宿主机 Claude 门禁' -> 'Claude-Chrome 保护出口' & Launch Claude Desktop (+ Chrome if closed)
        un_ok, un_err = set_host_gate_allow(ipc)
        if not un_ok:
            audit_log("SWITCH_BLOCKED", f"from={cur_slot} to={target_slot} reason=unlock_failed err={un_err}")
            steps.append({"step": "解除宿主机门禁拦截", "ok": False, "detail": un_err})
            return {"ok": False, "blocked": True, "isFreshSlot": is_fresh, "steps": steps, "state": build_full_state(force_probe=False)}

        launch_claude_desktop()
        if chrome_was_reopened:
            launch_chrome()
        audit_log(
            "SWITCH_OK",
            f"from={cur_slot}({src_cfg['name']}) to={target_slot}({dst_cfg['name']}) "
            f"ip={probe['ip']} loc={probe.get('loc')} syncChrome={sync_chrome_ext} fresh={is_fresh}",
        )
        steps.append({"step": "安全放行并打开宿主机 Claude Desktop", "ok": True, "detail": f"已切换至【{dst_cfg['name']}】并解除门禁拦截"})
        return {"ok": True, "blocked": False, "isFreshSlot": is_fresh, "steps": steps, "state": build_full_state(force_probe=False)}


def api_safe_launch_claude() -> dict:
    with STATE_LOCK:
        meta = read_json_safe(VAULT_META)
        if not meta:
            raise ValueError("宿主机配置仓尚未初始化")
        active_id = meta["activeSlot"]
        cfg = meta["slots"][active_id]
        bound_ip = (cfg.get("boundIP") or "").strip()

        ipc = find_clash_ipc()
        clash_info = inspect_clash_host(ipc)
        if not clash_info.get("ok") or not clash_info.get("hasGate"):
            return {"ok": False, "blocked": True, "msg": "Clash 门禁未就绪，禁止打开 Claude！", "state": build_full_state(force_probe=False)}

        save_guard_persisted(False, load_guard_persisted()["blockedEvents"])
        probe = probe_host_claude_egress(force=True)
        ip_ok = bool(bound_ip) and probe.get("ip") == bound_ip and probe.get("loc") != "CN" and bool(probe.get("ipv6Blocked", True))
        if not ip_ok:
            set_host_gate_reject(ipc)
            return {
                "ok": False,
                "blocked": True,
                "msg": f"出口 IP 不匹配（实测 {probe.get('ip') or '不可达'} ≠ 绑定 {bound_ip}），已保持 REJECT 拦截并禁止打开 Claude！",
                "state": build_full_state(force_probe=False),
            }

        set_host_gate_allow(ipc)
        launch_claude_desktop()
        return {"ok": True, "blocked": False, "msg": f"7896 核验通过（{probe['ip']}），已放行并打开 Claude Desktop", "state": build_full_state(force_probe=False)}


def api_gate_lock() -> dict:
    with STATE_LOCK:
        persisted = load_guard_persisted()
        save_guard_persisted(True, persisted["blockedEvents"], "manual", "已手动开启宿主机 Anthropic 熔断锁")
        ipc = find_clash_ipc()
        clash_info = inspect_clash_host(ipc)
        if not clash_info.get("ok") or not clash_info.get("hasGate"):
            return {"ok": False, "msg": "Clash 未运行或未配置宿主机 Claude 门禁", "state": build_full_state(force_probe=False)}
        ok, closed, err = set_host_gate_reject(ipc)
        audit_log("GATE_MANUAL_LOCK", f"ok={ok} closed={closed} err={err}")
        msg = f"已开启宿主机 Anthropic 全量拦截（切断 {closed} 条旧连接）" if ok else f"熔断失败: {err}"
        return {"ok": ok, "msg": msg, "state": build_full_state(force_probe=False)}


def api_gate_unlock(auto_switch: bool = False) -> dict:
    with STATE_LOCK:
        meta = read_json_safe(VAULT_META)
        if not meta:
            raise ValueError("配置仓尚未初始化")
        active_id = meta["activeSlot"]
        cfg = meta["slots"][active_id]
        save_guard_persisted(False, load_guard_persisted()["blockedEvents"])

        ipc = find_clash_ipc()
        clash_info = inspect_clash_host(ipc)
        if not clash_info.get("ok") or not clash_info.get("hasGate"):
            return {"ok": False, "msg": "Clash 未运行或未配置宿主机 Claude 门禁", "state": build_full_state(force_probe=False)}

        if auto_switch:
            target_grp = (cfg.get("boundClashGroup") or "").strip()
            set_host_gate_reject(ipc)
            if target_grp and target_grp in clash_info.get("hostChoices", []) and clash_info.get("hostSelector") != target_grp:
                sw_ok, _, sw_err = switch_host_selector(ipc, target_grp)
                if not sw_ok:
                    return {"ok": False, "msg": f"切换 Clash 节点失败: {sw_err}", "state": build_full_state(force_probe=False)}
                time.sleep(0.4 if not IS_MOCK else 0.0)
            else:
                close_host_claude_connections(ipc, drop_all_host_cc=True)

        guard = sync_guard_runtime(meta, force_probe=True, allow_auto_unlock=True)
        ok = (guard.get("gateState") == "ALLOW")
        audit_log("GATE_MANUAL_UNLOCK", f"ok={ok} autoSwitch={auto_switch} ip={guard.get('liveIP')} reason={guard.get('blockReason')}")
        msg = f"7896 出口核验通过 ({guard.get('liveIP')})，已放行宿主机 Claude 门禁" if ok else f"核验未通过，继续拦截：{guard.get('blockReason')}"
        return {"ok": ok, "msg": msg, "state": build_full_state(force_probe=False)}


def api_realign_chrome_slot(body: dict) -> dict:
    """Safely archive current Chrome Claude extension/IDB/Claude-domain cookies to saveCurrentToSlot
    and restore restoreFromSlot (default activeSlot). Fail-closed: requires accessible Chrome dir,
    0 running chrome.exe processes, and unlocked Network\\Cookies SQLite files.
    """
    with STATE_LOCK:
        meta = read_json_safe(VAULT_META)
        if not meta:
            raise ValueError("配置仓尚未初始化")
        slots = meta.get("slots") or {}
        save_to = (body.get("saveCurrentToSlot") or "").strip()
        restore_from = (body.get("restoreFromSlot") or meta.get("activeSlot") or "").strip()
        if save_to and save_to not in slots:
            raise ValueError(f"无效的归位目标槽位：{save_to}")
        if restore_from not in slots:
            raise ValueError(f"无效的恢复槽位：{restore_from}")
        if save_to and save_to == restore_from:
            raise ValueError("归位槽位与恢复槽位不能相同")
        if not _can_access_chrome_dir():
            raise RuntimeError(
                "无法访问 Chrome 数据目录（权限不足或被安全软件拦截），已拒绝执行对齐；请检查目录权限后重试。"
            )
        if is_chrome_running():
            raise RuntimeError("检测到 Chrome 仍在运行！请先完全退出全部 Google Chrome 窗口（含系统托盘后台 chrome.exe 进程），再点击对齐。")
        _assert_chrome_cookies_unlocked()

        VAULT_ROOT.mkdir(parents=True, exist_ok=True)
        with _FileSwitchLock(LOCK_FILE):
            if save_to:
                save_dir = VAULT_ROOT / "slots" / save_to
                save_dir.mkdir(parents=True, exist_ok=True)
                save_chrome_claude_ext_state(save_dir)
            restore_dir = VAULT_ROOT / "slots" / restore_from
            has_saved_ext = (restore_dir / "chrome_ext").is_dir()
            restore_chrome_claude_ext_state(restore_dir, is_fresh_slot=(not has_saved_ext))

        _AUX_CACHE["chrome"] = (0.0, None)
        audit_log("CHROME_REALIGN", f"savedTo={save_to or 'none'} restoredFrom={restore_from} restoredExisting={has_saved_ext}")
        save_label = slots[save_to]["name"] if save_to else ""
        restore_label = slots[restore_from]["name"]
        if save_to:
            msg = (
                f"已将原 Chrome 中的 Claude 插件与 Cookie 归位至【{save_label}】，"
                + (f"并恢复【{restore_label}】专属数据到 Chrome" if has_saved_ext else f"并清空 Chrome 以迎接【{restore_label}】首次登录")
            )
        else:
            msg = (
                f"已将【{restore_label}】的 Chrome 插件与 Cookie 恢复到 Chrome"
                if has_saved_ext
                else f"已清理 Chrome 中旧 Claude 插件与 Cookie（【{restore_label}】可重新登录）"
            )
        return {
            "ok": True,
            "savedTo": save_to,
            "restoredFrom": restore_from,
            "restoredExisting": has_saved_ext,
            "msg": msg,
            "state": build_full_state(force_probe=False),
        }


# ============================================================================
# Continuous Background Drift Guard + Quota Reset Alert Loop (2s / 45s)
# ============================================================================

def _guard_monitor_step(last_chain: str, last_probe_ts: float, last_quota_ts: float) -> tuple:
    now = time.time()
    with STATE_LOCK:
        meta = read_json_safe(VAULT_META)
        ipc = find_clash_ipc()
        clash_info = inspect_clash_host(ipc)
        cur_chain = clash_info.get("hostChain", "")
        selector_changed = bool(last_chain and cur_chain and cur_chain != last_chain)
        pre_blocked = (clash_info.get("gateState") == "BLOCKED")

        if selector_changed and meta and clash_info.get("hasGate"):
            # Fail-closed immediately when user/anything changes Claude-Chrome 保护出口 while we re-probe!
            audit_log("SELECTOR_DRIFT", f"from='{last_chain}' to='{cur_chain}' preBlocked={pre_blocked}")
            active_id = meta.get("activeSlot")
            if (meta.get("slots") or {}).get(active_id, {}).get("boundIP"):
                set_host_gate_reject(ipc)

        need_probe = clash_info.get("ok") and (not last_probe_ts or selector_changed or (now - last_probe_ts >= 45.0))
        if need_probe:
            persisted = load_guard_persisted()
            probe = probe_host_claude_egress(force=True)
            # Pure-timeout debounce only: real wrong IP / CN / IPv6 leak or selector_changed still blocks with 0 delay!
            if not probe.get("ip") and not selector_changed and not pre_blocked:
                delays = (0.0, 0.0) if IS_MOCK else PROBE_TIMEOUT_RETRY_DELAYS
                for attempt, delay in enumerate(delays, 1):
                    audit_log(
                        "PROBE_TIMEOUT_RETRY",
                        f"attempt={attempt}/{len(delays)} wait={delay}s chain={cur_chain}",
                    )
                    if delay > 0:
                        time.sleep(delay)
                    probe = probe_host_claude_egress(force=True)
                    if probe.get("ip"):
                        audit_log(
                            "PROBE_TIMEOUT_RECOVERED",
                            f"attempt={attempt}/{len(delays)} ip={probe.get('ip')} loc={probe.get('loc')} chain={cur_chain}",
                        )
                        break
            sync_guard_runtime(
                meta,
                force_probe=False,
                allow_auto_unlock=(selector_changed and not persisted["manualLock"]),
                pre_blocked=pre_blocked if selector_changed else None,
            )
            last_probe_ts = time.time()
            last_chain = cur_chain
        elif clash_info.get("ok"):
            sync_guard_runtime(meta, force_probe=False, allow_auto_unlock=False)
            if cur_chain:
                last_chain = cur_chain

        if meta and (now - last_quota_ts >= 25.0):
            aid = meta["activeSlot"]
            for sid in get_slot_ids(meta):
                collect_slot_quota(sid, meta["slots"][sid], is_active=(sid == aid))
            last_quota_ts = now
    return last_chain, last_probe_ts, last_quota_ts


def guard_monitor_loop():
    last_chain = ""
    last_probe_ts = 0.0
    last_quota_ts = 0.0
    while True:
        try:
            last_chain, last_probe_ts, last_quota_ts = _guard_monitor_step(
                last_chain, last_probe_ts, last_quota_ts
            )
        except Exception as e:
            log_event(f"GUARD_LOOP_ERR: {type(e).__name__}: {e}")
        time.sleep(2.0)


# ============================================================================
# HTTP Server (127.0.0.1 + X-App-Token CSRF Protection)
# ============================================================================

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _safe_write(self, data: bytes):
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _send_json(self, code: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self._safe_write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass

    def _check_token(self) -> bool:
        if (self.headers.get("X-App-Token") or "") == APP_TOKEN:
            return True
        self._send_json(403, {"ok": False, "error": "Invalid token"})
        return False

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 1024 * 1024))
        return json.loads(raw.decode("utf-8")) if raw else {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        try:
            if parsed.path in ("/", "/index.html"):
                qs = urllib.parse.parse_qs(parsed.query)
                if qs.get("token", [""])[0] != APP_TOKEN:
                    self._send_json(403, {"ok": False, "error": "Missing or invalid token"})
                    return
                html = UI_HTML_PATH.read_text(encoding="utf-8").replace("__APP_TOKEN__", APP_TOKEN)
                raw = html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self._safe_write(raw)
                return

            if not self._check_token():
                return

            if parsed.path == "/api/state":
                qs = urllib.parse.parse_qs(parsed.query)
                force_p = qs.get("probe", ["0"])[0] == "1"
                self._send_json(200, build_full_state(force_probe=force_p))
                return

            self._send_json(404, {"ok": False, "error": "Not found"})
        except Exception as e:
            self._send_json(500, {"ok": False, "error": f"{type(e).__name__}: {e}"})

    def do_POST(self):
        if not self._check_token():
            return
        parsed = urllib.parse.urlparse(self.path)
        try:
            body = self._read_json_body()
            if parsed.path == "/api/init":
                self._send_json(200, api_init_vault(body))
            elif parsed.path == "/api/switch":
                self._send_json(200, api_switch_slot(body))
            elif parsed.path == "/api/sync-sessions":
                with STATE_LOCK:
                    meta = read_json_safe(VAULT_META)
                    if not meta:
                        raise ValueError("配置仓尚未初始化")
                    was_run = quit_claude_desktop_cleanly()
                    live_acct = detect_live_account_uuid()
                    if live_acct:
                        aid = meta["activeSlot"]
                        meta["slots"][aid]["accountUuid"] = live_acct
                        meta["slots"][aid]["initialized"] = True
                        atomic_write_json(VAULT_META, meta)
                    res = sync_sessions_into_live_slot(meta)
                    if was_run and not body.get("noLaunch"):
                        launch_claude_desktop()
                    self._send_json(200, {"ok": True, "sync": res, "state": build_full_state(force_probe=False)})
            elif parsed.path == "/api/gate/lock":
                self._send_json(200, api_gate_lock())
            elif parsed.path == "/api/gate/unlock":
                self._send_json(200, api_gate_unlock(auto_switch=bool(body.get("autoSwitch"))))
            elif parsed.path == "/api/chrome/realign":
                self._send_json(200, api_realign_chrome_slot(body))
            elif parsed.path == "/api/probe":
                self._send_json(200, {"ok": True, "state": build_full_state(force_probe=True)})
            elif parsed.path == "/api/claude/launch":
                self._send_json(200, api_safe_launch_claude())
            elif parsed.path == "/api/slot/update":
                with STATE_LOCK:
                    meta = read_json_safe(VAULT_META)
                    if not meta:
                        raise ValueError("配置仓尚未初始化")
                    sid = body.get("slotId")
                    if sid not in (meta.get("slots") or {}):
                        raise ValueError("无效槽位")
                    new_ip = (body.get("boundIP") or "").strip()
                    if not new_ip:
                        raise ValueError("固定 IP 不能为空")
                    req_cg = body.get("boundClashGroup") if "boundClashGroup" in body else None
                    p = _resolve_preset(new_ip, req_cg)
                    meta["slots"][sid]["name"] = (body.get("name") or meta["slots"][sid]["name"]).strip()
                    meta["slots"][sid]["boundIP"] = new_ip
                    meta["slots"][sid]["boundClashGroup"] = (
                        (req_cg or "").strip() if req_cg is not None else (p["clashGroup"] if p else "")
                    )
                    meta["slots"][sid]["boundLabel"] = (
                        (body.get("boundLabel") or "").strip() or (p["label"] if p else f"自定义节点 ({new_ip})")
                    )
                    atomic_write_json(VAULT_META, meta)
                    self._send_json(200, {"ok": True, "state": build_full_state(force_probe=True)})
            elif parsed.path == "/api/slot/add":
                with STATE_LOCK:
                    meta = read_json_safe(VAULT_META)
                    if not meta:
                        raise ValueError("配置仓尚未初始化")
                    existing = get_slot_ids(meta)
                    if len(existing) >= 6:
                        raise ValueError("最多支持 6 个账号槽位")
                    new_ip = (body.get("boundIP") or "").strip()
                    if not new_ip:
                        raise ValueError("请为新槽位绑定固定 IP")
                    idx = len(existing) + 1
                    while f"slot{idx}" in meta["slots"]:
                        idx += 1
                    sid = f"slot{idx}"
                    req_cg = body.get("boundClashGroup") if "boundClashGroup" in body else None
                    p = _resolve_preset(new_ip, req_cg)
                    meta["slots"][sid] = {
                        "name": (body.get("name") or f"账号{idx}").strip(),
                        "initialized": False,
                        "accountUuid": "",
                        "boundIP": new_ip,
                        "boundClashGroup": (req_cg or "").strip() if req_cg is not None else (p["clashGroup"] if p else ""),
                        "boundLabel": (body.get("boundLabel") or "").strip() or (p["label"] if p else f"自定义节点 ({new_ip})"),
                        "lastUsedAt": "",
                        "quotaSnapshot": {},
                        "manualQuota": {},
                    }
                    meta["slotOrder"] = existing + [sid]
                    (VAULT_ROOT / "slots" / sid).mkdir(parents=True, exist_ok=True)
                    atomic_write_json(VAULT_META, meta)
                    self._send_json(200, {"ok": True, "slotId": sid, "state": build_full_state(force_probe=False)})
            elif parsed.path == "/api/quota/ingest-ui":
                with STATE_LOCK:
                    if "axTrusted" in body:
                        AX_STATUS["trusted"] = bool(body["axTrusted"])
                    if "nodesVisited" in body:
                        AX_STATUS["lastNodes"] = int(body["nodesVisited"] or 0)
                    if body.get("debug"):
                        AX_STATUS["debug"] = str(body["debug"])[:120]
                    AX_STATUS["lastScanAt"] = int(time.time())
                    texts = body.get("texts") or []
                    if isinstance(texts, str):
                        texts = [texts]
                    AX_STATUS["lastTextCount"] = len(texts)
                    parsed_ui = parse_claude_ui_texts(texts)
                    updated = False
                    if parsed_ui:
                        live_acct = detect_live_account_uuid()
                        updated = _save_ui_quota_entry(live_acct, parsed_ui)
                        AX_STATUS["lastHitAt"] = int(time.time())
                    self._send_json(200, {
                        "ok": True,
                        "parsed": parsed_ui,
                        "updated": updated,
                        "state": build_full_state(force_probe=False) if (updated or body.get("returnState")) else None,
                    })
            elif parsed.path == "/api/slot/calibrate":
                with STATE_LOCK:
                    meta = read_json_safe(VAULT_META)
                    paste_txt = (body.get("pasteText") or "").strip()
                    parsed_paste = parse_claude_ui_texts([paste_txt]) if paste_txt else {}
                    fh_rst = body.get("fhResetsAt") or (parsed_paste.get("fh") or {}).get("resetsAt")
                    sd_rst = body.get("sdResetsAt") or (parsed_paste.get("sd") or {}).get("resetsAt")
                    fh_pct = body.get("fhPct") if body.get("fhPct") is not None else (parsed_paste.get("fh") or {}).get("pct")
                    sd_pct = body.get("sdPct") if body.get("sdPct") is not None else (parsed_paste.get("sd") or {}).get("pct")

                    if not meta or body.get("slotId") == "live":
                        if body.get("clear"):
                            if UI_QUOTA_CACHE_FILE.exists():
                                UI_QUOTA_CACHE_FILE.unlink()
                        else:
                            entry = {}
                            if fh_pct is not None or fh_rst is not None:
                                entry["fh"] = {}
                                if fh_pct is not None:
                                    entry["fh"]["pct"] = float(fh_pct)
                                if fh_rst is not None:
                                    entry["fh"]["resetsAt"] = int(fh_rst)
                            if sd_pct is not None or sd_rst is not None:
                                entry["sd"] = {}
                                if sd_pct is not None:
                                    entry["sd"]["pct"] = float(sd_pct)
                                if sd_rst is not None:
                                    entry["sd"]["resetsAt"] = int(sd_rst)
                            if entry:
                                _save_ui_quota_entry(detect_live_account_uuid(), entry)
                        self._send_json(200, {"ok": True, "parsed": parsed_paste, "state": build_full_state(force_probe=False)})
                        return

                    sid = body.get("slotId")
                    if sid not in (meta.get("slots") or {}):
                        raise ValueError("无效槽位")
                    mq = dict(meta["slots"][sid].get("manualQuota") or {})
                    if body.get("clear"):
                        mq = {}
                    else:
                        if fh_rst:
                            mq["fhResetsAt"] = int(fh_rst)
                        if sd_rst:
                            mq["sdResetsAt"] = int(sd_rst)
                        if fh_pct is not None and fh_pct != "":
                            mq["fhPct"] = round(float(fh_pct), 1)
                        if sd_pct is not None and sd_pct != "":
                            mq["sdPct"] = round(float(sd_pct), 1)
                        mq["updatedAt"] = int(time.time())
                    meta["slots"][sid]["manualQuota"] = mq
                    atomic_write_json(VAULT_META, meta)
                    self._send_json(200, {"ok": True, "parsed": parsed_paste, "state": build_full_state(force_probe=False)})
            elif parsed.path == "/api/slot/reset":
                with STATE_LOCK:
                    meta = read_json_safe(VAULT_META)
                    if not meta:
                        raise ValueError("配置仓尚未初始化")
                    sid = body.get("slotId")
                    if sid not in (meta.get("slots") or {}):
                        raise ValueError("无效槽位")
                    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                    trash_dst = TRASH_BACKUP_ROOT / f"host-vault-reset-{sid}-{stamp}"
                    trash_dst.mkdir(parents=True, exist_ok=True)
                    slot_dir = VAULT_ROOT / "slots" / sid
                    if meta["activeSlot"] == sid:
                        quit_claude_desktop_cleanly()
                        save_active_slot_to_disk(trash_dst, include_chrome_ext=False)
                        restore_slot_from_disk(slot_dir, is_fresh_slot=True, include_chrome_ext=False)
                    else:
                        if slot_dir.exists():
                            safe_move_with_retry(slot_dir, trash_dst / sid)
                        slot_dir.mkdir(parents=True, exist_ok=True)
                    meta["slots"][sid]["initialized"] = False
                    meta["slots"][sid]["accountUuid"] = ""
                    meta["slots"][sid]["quotaSnapshot"] = {}
                    atomic_write_json(VAULT_META, meta)
                    self._send_json(200, {"ok": True, "trashDir": str(trash_dst), "state": build_full_state(force_probe=False)})
            elif parsed.path == "/api/settings":
                with STATE_LOCK:
                    meta = read_json_safe(VAULT_META)
                    if not meta:
                        raise ValueError("配置仓尚未初始化")
                    st = dict(meta.get("settings") or {})
                    if "syncChromeExt" in body:
                        st["syncChromeExt"] = bool(body["syncChromeExt"])
                    if "syncSessionsOnSwitch" in body:
                        st["syncSessionsOnSwitch"] = bool(body["syncSessionsOnSwitch"])
                    meta["settings"] = st
                    atomic_write_json(VAULT_META, meta)
                    self._send_json(200, {"ok": True, "state": build_full_state(force_probe=False)})
            else:
                self._send_json(404, {"ok": False, "error": "Unknown endpoint"})
        except Exception as err:
            self._send_json(400, {"ok": False, "error": str(err)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0, help="Port to bind on 127.0.0.1 (0 = ephemeral)")
    args = parser.parse_args()

    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    actual_port = srv.server_address[1]
    meta_boot = read_json_safe(VAULT_META) or {}
    audit_log(
        "STARTUP",
        f"port={actual_port} activeSlot={meta_boot.get('activeSlot') or 'uninitialized'} presets={len(NODE_PRESETS)} kind={CLAUDE_INSTALL_KIND}",
    )
    if not IS_MOCK or os.environ.get("CLAUDE_HOST_MGR_MOCK_BG") == "1":
        t = threading.Thread(target=guard_monitor_loop, daemon=True)
        t.start()
    print(f"READY {actual_port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
