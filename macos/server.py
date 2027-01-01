#!/usr/bin/python3
"""Host Mac Claude Account Manager — Local 127.0.0.1 Backend Engine + Direct Clash Gate & Drift Guard.

Key Guarantees (ZERO remote Anthropic API calls, ZERO VM interference):
1. Direct Host Clash Party Gate ('宿主机 Claude 门禁': 'Claude-Chrome 保护出口' / 'REJECT') &
   dedicated local egress probe (127.0.0.1:7896 -> sub-rule 'host-claude-egress').
   - Switches Clash via Clash Party built-in MCP (127.0.0.1:28765/mcp) so Clash Party UI highlights
     refresh immediately, with automatic Unix socket fallback.
   - Continuous 2s selector watch + 45s live 7896 IPv4/IPv6 drift probe; auto-locks to REJECT & drops
     ONLY Host Anthropic/Claude connections (strictly skipping all VM 7895 / VM 保护出口 / VM Claude 门禁 connections!).
2. Hardened Process & FD Isolation:
   - 5-layer path-independent Claude Desktop detection (SingletonLock + Bundle ID + pgrep), explicitly
     excluding Chrome's persistent `chrome-native-host` helper so Chrome being open never blocks switching!
   - Strict Fail-Closed order: Lock REJECT & drop host Anthropic conns -> Quit Claude -> Hard assert 0 PIDs ->
     Atomic vault swap -> Switch Clash node -> Live 7896 IPv4/loc/IPv6 verification -> Unlock -> Launch Claude.
3. Strict Per-Slot Isolation + Shared Memories/Sessions:
   - Isolates `config.json`, `Cookies`, `IndexedDB`, `ant-did`, `Local State`, `plan-usage-history.json`,
     `claude-code-sessions/<uuid>`, `claude_desktop_config.json` (syncing ONLY clean mcpServers/coworkUserFilesPath
     so multi-account UUIDs never leak across slots!), macOS defaults plist (`defaults export/delete/import`),
     extra Library caches/logs (preserving open `chrome-native-host.log` fd), and `~/.claude.json` / CLI credentials.
   - Keeps `Claude Safe Storage` Keychain untouched, keeps `~/.claude/projects/` memories & `.jsonl` shared,
     and auto-trims historical multi-account residue (with ~/.Trash backups).
4. Pure-Local 4-Layer Quota Engine (0 remote Anthropic traffic):
   - Full-offset Blink IndexedDB Snappy decoder (.ldb + .log WAL) with expired-entry timestamp cap & mtime cache,
     AXObserver + clipboard Vision OCR ingest, `plan-usage-history.json` (pct only, never fabricates dates),
     session 5h-limit 100% override, and manual paste/calibration.
5. Host Multi-Profile Chrome Leak Guard + LuLu Firewall & /etc/hosts CLAUDE-GUARD Live Audit.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import argparse
import datetime
import fcntl
import ipaddress
import json
import os
import plistlib
import re
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

os.umask(0o077)

IS_MOCK = "CLAUDE_HOST_MGR_MOCK_HOME" in os.environ
HOME = Path(os.environ.get("CLAUDE_HOST_MGR_MOCK_HOME") or str(Path.home()))
LIB = HOME / "Library"
APP_SUPPORT = LIB / "Application Support/Claude"
CONFIG_JSON = APP_SUPPORT / "config.json"
DESKTOP_CFG_JSON = APP_SUPPORT / "claude_desktop_config.json"
CCD_PRESETS_JSON = APP_SUPPORT / "ccd-session-presets.json"
SESS_ROOT = APP_SUPPORT / "claude-code-sessions"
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
AUDIT_LOG_DIR = (VAULT_ROOT / "logs") if IS_MOCK else (LIB / "Logs/ClaudeHostAccountManager")
AUDIT_LOG_FILE = AUDIT_LOG_DIR / "server.log"
AUDIT_LOG_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per file
AUDIT_LOG_BACKUPS = 3
_AUDIT_LOG_LOCK = threading.Lock()
PROBE_TIMEOUT_RETRY_DELAYS = (2.5, 2.5)

CLASH_PARTY_CFG = Path.home() / "Library/Application Support/mihomo-party/config.yaml"
LULU_PREFS_PLIST = Path("/Library/Objective-See/LuLu/preferences.plist")
LULU_RULES_PLIST = Path("/Library/Objective-See/LuLu/rules.plist")
ETC_HOSTS_PATH = Path("/etc/hosts")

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

# Shared non-identity items inside ~/Library/Application Support/Claude.
# NOTE: Both `claude_desktop_config.json` AND `ccd-session-presets.json` are intentionally EXCLUDED from
# this whitelist because they embed per-account UUIDs (`byAccount`, `keptLaunchLatchedOrganization`,
# `*ByAccount`, `epitaxyPrefs.*.<uuid>`). Instead, clean non-identity keys of `claude_desktop_config.json`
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
})

EXTRA_LIB_GLOBS = (
    ("Caches", "Caches/com.anthropic.claudefordesktop*"),
    ("HTTPStorages", "HTTPStorages/com.anthropic.claudefordesktop*"),
    ("WebKit", "WebKit/com.anthropic.claudefordesktop*"),
    ("SavedState", "Saved Application State/com.anthropic.claudefordesktop*"),
)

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
CLI_KEYCHAIN_SERVICES = ("Claude Code-credentials", "Claude Code")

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


def _load_node_presets() -> list:
    """Load node presets from local user/repo JSON (gitignored) with sanitized example fallback."""
    here = Path(__file__).resolve().parent
    candidates = [
        VAULT_ROOT / "presets.json",
        here.parent / "shared/presets.local.json",
        here / "presets.local.json",
        here.parent / "shared/presets.example.json",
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
PRESET_BY_IP = {p["ip"]: p for p in NODE_PRESETS}
PRESET_BY_CLASH = {p["clashGroup"]: p for p in NODE_PRESETS if p.get("clashGroup")}

APP_TOKEN = os.environ.get("CLAUDE_HOST_MGR_TOKEN") or secrets.token_hex(24)
_LOCAL_UI = Path(__file__).resolve().parent / "ui.html"
UI_HTML_PATH = _LOCAL_UI if _LOCAL_UI.is_file() else (Path(__file__).resolve().parent.parent / "shared/ui.html")
STATE_LOCK = threading.RLock()
AX_STATUS = {"trusted": None, "lastScanAt": 0, "lastHitAt": 0, "lastNodes": 0, "lastTextCount": 0}
_IDB_CACHE = {}
_AUX_CACHE = {"chrome": (0.0, None), "mem": (0.0, None), "lulu": (0.0, None)}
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
# Utilities
# ============================================================================

def atomic_write_json(path: Path, data: dict, mode: int = 0o600):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.chmod(mode)
    os.replace(tmp, path)


def read_json_safe(path: Path, default=None):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def audit_log(event: str, detail: str = ""):
    """Append a structured timestamped line to rotating server.log (never raises or logs secrets)."""
    try:
        ts = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
        clean_detail = " ".join(str(detail or "").splitlines()).strip()
        line = f"[{ts}] {event}" + (f" {clean_detail}" if clean_detail else "") + "\n"
        with _AUDIT_LOG_LOCK:
            AUDIT_LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
            if AUDIT_LOG_FILE.is_file() and AUDIT_LOG_FILE.stat().st_size >= AUDIT_LOG_MAX_BYTES:
                for idx in range(AUDIT_LOG_BACKUPS, 0, -1):
                    src = AUDIT_LOG_FILE if idx == 1 else AUDIT_LOG_DIR / f"server.log.{idx - 1}"
                    dst = AUDIT_LOG_DIR / f"server.log.{idx}"
                    if src.is_file():
                        os.replace(str(src), str(dst))
            with AUDIT_LOG_FILE.open("a", encoding="utf-8") as fh:
                fh.write(line)
            try:
                os.chmod(AUDIT_LOG_FILE, 0o600)
            except OSError:
                pass
    except Exception:
        pass


def notify_macos(title: str, message: str, *, sound: str = ""):
    if IS_MOCK or os.environ.get("CLAUDE_HOST_MGR_NO_NOTIFY") == "1":
        return
    t = title.replace("\\", "\\\\").replace('"', '\\"')
    m = message.replace("\\", "\\\\").replace('"', '\\"')
    snd = sound or ("Basso" if "⛔" in title else "Glass")
    s = snd.replace("\\", "\\\\").replace('"', '\\"')
    subprocess.run(
        ["/usr/bin/osascript", "-e", f'display notification "{m}" with title "{t}" sound name "{s}"'],
        capture_output=True,
    )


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
    VAULT_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write_json(GUARD_STATE_FILE, {
        "manualLock": bool(manual_lock),
        "blockedEvents": int(blocked_events),
        "lastBlockType": str(last_block_type or ""),
        "lastBlockReason": str(last_block_reason or ""),
        "updatedAt": datetime.datetime.now().astimezone().isoformat(),
    }, mode=0o600)


# ============================================================================
# Direct Host Clash Party Gate, MCP UI Sync & 7896 Live Egress Probe
# ============================================================================

def find_clash_socket():
    if IS_MOCK:
        return Path("/tmp/mock-mihomo.sock")
    socks = [
        p for p in sorted(Path("/tmp").glob("mihomo-party-*.sock"), key=lambda x: x.stat().st_mtime, reverse=True)
        if "helper" not in p.name
    ]
    return socks[0] if socks else None


def clash_api(sock: Path, method: str, endpoint: str, body=None, timeout: int = 4):
    if IS_MOCK:
        return True, "{}", ""
    if not sock:
        return False, "", "Clash socket not found"
    cmd = [
        "/usr/bin/curl", "--fail", "-sS", "--max-time", str(timeout),
        "--unix-socket", str(sock), "-X", method, f"http://localhost{endpoint}",
    ]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "--data-binary", json.dumps(body)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode == 0, r.stdout, r.stderr


def read_clash_party_mcp() -> tuple:
    """Read Clash Party built-in local MCP config (127.0.0.1:28765/mcp) for live UI refresh."""
    if IS_MOCK:
        return True, 28765, "mock-token"
    enabled, port, token = False, 28765, ""
    try:
        if not CLASH_PARTY_CFG.is_file():
            return False, 28765, ""
        for line in CLASH_PARTY_CFG.read_text(encoding="utf-8", errors="ignore").splitlines():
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


def clash_change_proxy_with_ui_sync(sock: Path, group: str, target: str) -> tuple:
    """Switch proxy via Clash Party MCP (syncs Clash Party UI immediately) with Unix socket fallback."""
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
        }, ensure_ascii=False)
        r = subprocess.run(
            [
                "/usr/bin/curl", "-fsS", "--max-time", "3",
                "-X", "POST", f"http://127.0.0.1:{mcp_port}/mcp",
                "-H", f"Authorization: Bearer {mcp_token}",
                "-H", "Content-Type: application/json",
                "-H", "Accept: application/json, text/event-stream",
                "--data-binary", rpc_body,
            ],
            capture_output=True, text=True,
        )
        if r.returncode == 0 and '"isError":true' not in (r.stdout or ""):
            return True, ""

    enc = urllib.parse.quote(group, safe="")
    ok, _, err = clash_api(sock, "PUT", f"/proxies/{enc}", {"name": target})
    return ok, err


def inspect_clash_host(sock: Path) -> dict:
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
            "hostChoices": [p["clashGroup"] for p in NODE_PRESETS if p["clashGroup"]],
            "vmSelector": "VM-Node-Mock",
            "vmGateState": "ALLOW",
            "mcpSyncEnabled": True,
        }

    if not sock:
        return {"ok": False, "error": "Clash Party 未运行"}
    ok, out, err = clash_api(sock, "GET", "/proxies")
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
        "hostChoices": [c for c in (cc_grp.get("all") or []) if c not in ("DIRECT", "🎯 本地直连", "REJECT", "REJECT-DROP")],
        "vmSelector": vm_grp.get("now", "") if isinstance(vm_grp, dict) else "",
        "vmGateState": "BLOCKED" if vm_gate_now == "REJECT" else ("ALLOW" if vm_gate_now else ""),
        "mcpSyncEnabled": bool(mcp_on and mcp_tok),
    }


def _is_vm_connection(conn: dict) -> bool:
    """Strictly identify VM connections so Host operations NEVER disrupt the isolated VM!"""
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


def close_host_claude_connections(sock: Path, drop_all_host_cc: bool = False) -> int:
    """Close ONLY Host Anthropic/Claude connections (or all Host Claude-Chrome on node switch). NEVER touches VM!"""
    if IS_MOCK:
        MOCK_CLASH_STATE["closedConns"] += 1
        return 1
    if not sock:
        return 0
    ok, out, _ = clash_api(sock, "GET", "/connections")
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
        ppath = (meta.get("processPath") or "").lower()

        is_host_gate = HOST_GATE_GROUP in chains
        is_host_cc = HOST_EXIT_GROUP in chains
        is_ant = is_claude_host(host) or is_claude_host(sniff) or is_anthropic_ip(dst_ip)
        is_claude_proc = (
            proc == "claude"
            or proc.startswith("claude helper")
            or "/claude.app/contents/" in ppath
            or "/application support/claude/claude-code" in ppath
        )
        is_chrome_proc = (
            proc.startswith("google chrome")
            or "/google chrome.app/contents/" in ppath
        )

        should_close = is_host_gate or is_ant or is_claude_proc or (drop_all_host_cc and (is_host_cc or is_chrome_proc))
        if should_close:
            if clash_api(sock, "DELETE", f"/connections/{cid}")[0]:
                closed += 1
    return closed


def set_host_gate_reject(sock: Path) -> tuple:
    ok, err = clash_change_proxy_with_ui_sync(sock, HOST_GATE_GROUP, "REJECT")
    closed = close_host_claude_connections(sock, drop_all_host_cc=False)
    return ok, closed, err


def set_host_gate_allow(sock: Path) -> tuple:
    return clash_change_proxy_with_ui_sync(sock, HOST_GATE_GROUP, HOST_EXIT_GROUP)


def switch_host_selector(sock: Path, target_group: str) -> tuple:
    ok, err = clash_change_proxy_with_ui_sync(sock, HOST_EXIT_GROUP, target_group)
    if not ok:
        return False, 0, err
    closed = close_host_claude_connections(sock, drop_all_host_cc=True)
    return True, closed, ""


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

    ip, loc, colo = "", "", ""
    for trace_url, cto, mto in (
        ("https://www.cloudflare.com/cdn-cgi/trace", "5", "8"),
        ("https://1.1.1.1/cdn-cgi/trace", "5", "7"),
    ):
        try:
            r = subprocess.run(
                [
                    "/usr/bin/curl", "-q", "-4", "-fsS", "--noproxy", "",
                    "--proxy", f"socks5h://127.0.0.1:{HOST_PROBE_PORT}",
                    "--connect-timeout", cto, "--max-time", mto,
                    trace_url,
                ],
                capture_output=True, text=True, env={}, timeout=int(mto) + 2,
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
                    "/usr/bin/curl", "-q", "-4", "-fsS", "--noproxy", "",
                    "--proxy", f"socks5h://127.0.0.1:{HOST_PROBE_PORT}",
                    "--connect-timeout", "4", "--max-time", "6",
                    "https://api.ipify.org",
                ],
                capture_output=True, text=True, env={}, timeout=8,
            )
            if r2.returncode == 0:
                ip = r2.stdout.strip()
        except Exception:
            pass

    ipv6 = ""
    try:
        r6 = subprocess.run(
            [
                "/usr/bin/curl", "-q", "-6", "-fsS", "--noproxy", "",
                "--proxy", f"socks5h://127.0.0.1:{HOST_PROBE_PORT}",
                "--connect-timeout", "2", "--max-time", "3",
                "https://api6.ipify.org",
            ],
            capture_output=True, text=True, env={}, timeout=5,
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
    sock: Path,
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
        return "UNKNOWN", clash_info.get("error") or f"Clash 门禁（{HOST_GATE_GROUP}）未就绪，请先运行升级脚本"

    if manual_lock:
        if clash_info["gateState"] != "BLOCKED":
            set_host_gate_reject(sock)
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
        set_host_gate_reject(sock)
        reason_changed = (persisted["lastBlockReason"] != mismatch)
        if not was_blocked or reason_changed:
            if not was_blocked or (block_type == "mismatch" and reason_changed):
                blocked_events += 1
                notify_macos("⛔ 宿主机 Claude 门禁已自动拦截", f"{mismatch}，已阻断全部宿主机 Anthropic 请求！")
                audit_log(
                    "GATE_BLOCK",
                    f"type={block_type} slot={slot_name} liveIP={live_ip or 'none'} boundIP={bound_ip} "
                    f"chain={clash_info.get('hostChain', '')} events={blocked_events} reason={mismatch}",
                )
            save_guard_persisted(manual_lock, blocked_events, block_type, mismatch)
        return "BLOCKED", mismatch

    # Auto-unlock if requested (selector switched back) OR if we were only locked by a transient probe timeout and 7896 is healthy again!
    should_auto_unlock = allow_auto_unlock or (persisted["lastBlockType"] == "timeout" and not manual_lock)
    if should_auto_unlock and clash_info["gateState"] == "BLOCKED":
        was_timeout_lock = (persisted["lastBlockType"] == "timeout")
        was_mismatch_lock = (persisted["lastBlockType"] == "mismatch")
        set_host_gate_allow(sock)
        save_guard_persisted(False, blocked_events, "", "")
        if was_timeout_lock:
            notify_macos("✅ 宿主机 Claude 门禁已自动恢复", f"7896 出口探针已恢复为 {live_ip}，已自动放行 Anthropic 通道")
            audit_log("GATE_AUTO_UNLOCK", f"from=timeout ip={live_ip} chain={clash_info.get('hostChain', '')}")
        elif was_mismatch_lock:
            notify_macos("✅ 宿主机 Claude 门禁已自动恢复", f"已切回绑定出口 {live_ip}，已自动放行 Anthropic 通道")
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
        sock = find_clash_socket()
        clash_info = inspect_clash_host(sock)
        probe = probe_host_claude_egress(force=force_probe)
        gate_st, reason = evaluate_host_gate(
            meta,
            sock,
            probe,
            clash_info,
            allow_auto_unlock=allow_auto_unlock,
            pre_blocked=pre_blocked,
        )
        # Re-read clash gate state after possible enforce
        if clash_info.get("ok"):
            clash_info = inspect_clash_host(sock)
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
# Host LuLu Firewall, Clash SysProxy & /etc/hosts CLAUDE-GUARD Health Audit
# ============================================================================

def _decode_nskeyed_archiver(raw: dict):
    objs = raw.get("$objects") or []

    def resolve(val, depth=0):
        if depth > 14:
            return str(val)
        if isinstance(val, plistlib.UID):
            idx = val.data
            if 0 <= idx < len(objs):
                return resolve(objs[idx], depth + 1)
            return f"UID({idx})"
        if isinstance(val, dict):
            if "NS.keys" in val and "NS.objects" in val:
                return {str(resolve(k, depth + 1)): resolve(v, depth + 1) for k, v in zip(val["NS.keys"], val["NS.objects"])}
            if "NS.objects" in val:
                return [resolve(x, depth + 1) for x in val["NS.objects"]]
            if "NS.string" in val:
                return val["NS.string"]
            return {k: resolve(v, depth + 1) for k, v in val.items() if k != "$class"}
        if isinstance(val, list):
            return [resolve(x, depth + 1) for x in val]
        if isinstance(val, bytes):
            return f"<bytes:{len(val)}>"
        return val

    top = raw.get("$top") or {}
    return resolve(top.get("root")) if "root" in top else {}


def inspect_host_firewall_health() -> dict:
    """Read-only check of LuLu anti-direct rules, Clash sysProxy, and /etc/hosts CLAUDE-GUARD block."""
    if IS_MOCK:
        return {
            "luluRunning": True,
            "luluEnabled": True,
            "claudeBlockExternal": True,
            "chromeBlockExternal": True,
            "claudeCodeRule": False,
            "hostsGuardCount": 25,
            "sysProxyEnabled": True,
            "ok": True,
            "summary": "LuLu 已守护 Claude 与 Chrome 防直连 · /etc/hosts 25 条兜底有效",
        }

    info = {
        "luluRunning": False,
        "luluEnabled": False,
        "claudeBlockExternal": False,
        "chromeBlockExternal": False,
        "claudeCodeRule": False,
        "hostsGuardCount": 0,
        "sysProxyEnabled": False,
        "ok": False,
        "summary": "",
    }
    try:
        info["luluRunning"] = subprocess.run(["/usr/bin/pgrep", "-f", "/Applications/LuLu.app"], capture_output=True).returncode == 0
    except Exception:
        pass

    if LULU_PREFS_PLIST.is_file():
        try:
            prefs = plistlib.loads(LULU_PREFS_PLIST.read_bytes())
            info["luluEnabled"] = not bool(prefs.get("disabled", False))
        except Exception:
            pass

    if LULU_RULES_PLIST.is_file():
        try:
            root = _decode_nskeyed_archiver(plistlib.loads(LULU_RULES_PLIST.read_bytes()))
            if isinstance(root, dict):
                def has_block_star(entry):
                    if not isinstance(entry, dict):
                        return False
                    for r in entry.get("rules") or []:
                        if not isinstance(r, dict):
                            continue
                        is_dis = r.get("isDisabled")
                        disabled = bool(is_dis) and is_dis != "$null"
                        if not disabled and r.get("endpointAddr") == "*" and r.get("action") == 0:
                            return True
                    return False

                for k, v in root.items():
                    kl = str(k).lower()
                    if "claude.app" in kl and has_block_star(v):
                        info["claudeBlockExternal"] = True
                    if "google chrome.app" in kl and has_block_star(v):
                        info["chromeBlockExternal"] = True
                    if "claude-code" in kl and has_block_star(v):
                        info["claudeCodeRule"] = True
        except Exception:
            pass

    if ETC_HOSTS_PATH.is_file():
        try:
            in_blk = False
            cnt = 0
            for ln in ETC_HOSTS_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip()
                if s == "# BEGIN CLAUDE-GUARD":
                    in_blk = True
                    continue
                if s == "# END CLAUDE-GUARD":
                    in_blk = False
                    continue
                if in_blk and s.startswith("198.18.1."):
                    cnt += 1
            info["hostsGuardCount"] = cnt
        except OSError:
            pass

    try:
        if CLASH_PARTY_CFG.is_file():
            txt = CLASH_PARTY_CFG.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"sysProxy:\s*\n\s*enable:\s*(true|false)", txt)
            if m:
                info["sysProxyEnabled"] = (m.group(1) == "true")
    except OSError:
        pass

    info["ok"] = bool(info["luluRunning"] and info["luluEnabled"] and info["claudeBlockExternal"] and info["chromeBlockExternal"])
    if info["ok"]:
        info["summary"] = f"LuLu 防直连正常（Claude + Chrome 外网直连已封死）· /etc/hosts {info['hostsGuardCount']} 条离线兜底"
    elif not info["luluRunning"]:
        info["summary"] = "⚠️ 未检测到 LuLu 运行（建议打开 LuLu 保持防直连双保险）"
    else:
        info["summary"] = "⚠️ LuLu 已运行，但 Claude 或 Chrome 防直连规则不完整"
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
# Zero-Network Claude Desktop UI Quota Parser (AXUIElement / Vision OCR / Paste)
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
    """Parse English & Chinese reset phrases (including 'Resets 4h', 'Resets 5d', 'Resets at 10:40 AM', '2小时34分后重置')."""
    if not phrase:
        return None
    if now_dt is None:
        now_dt = datetime.datetime.now().astimezone()
    s = re.sub(r"\s+", " ", phrase.strip())

    # 1. Relative duration (\b strictly inside English units, NEVER after Chinese characters!)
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

    # 2. Month + Day + Time ("Resets Dec 3, 10:00 AM" / "12月3日 10:00")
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

    # 3. Weekday + Time ("Resets Thu 10:00 AM" / "周四 10:00")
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

    # 4. Time-only ("Resets at 10:40 AM", "Resets at 22:40", "重置于 22:40")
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
                max_ahead = 19800 if bucket == "fh" else 626400  # 5h30m for 5h bucket; 7d6h for 7d bucket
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
    VAULT_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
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
                notify_macos("宿主机 Claude 额度已刷新", f"【{slot_cfg.get('name') or slot_id}】的 5 小时额度已刷新归零！")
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
                notify_macos("宿主机 Claude 一周额度已刷新", f"【{slot_cfg.get('name') or slot_id}】的 7 天周额度已刷新！")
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
# Host Multi-Profile Chrome Leak Guard
# ============================================================================

def is_chrome_running() -> bool:
    if IS_MOCK:
        return os.environ.get("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING") == "1"
    return subprocess.run(["/usr/bin/pgrep", "-f", r"Google Chrome\.app/Contents/"], capture_output=True).returncode == 0


def close_chrome_claude_tabs() -> dict:
    """Close ONLY claude.ai / anthropic.com / Claude-extension tabs across ALL Chrome windows (other tabs preserved)."""
    if IS_MOCK:
        return {"chromeRunning": is_chrome_running(), "closedTabs": 0, "error": ""}
    if not is_chrome_running():
        return {"chromeRunning": False, "closedTabs": 0, "error": ""}

    ascript = r'''
    set closedCount to 0
    tell application id "com.google.Chrome"
      repeat with w in (every window)
        set tabsToClose to {}
        repeat with t in (every tab of w)
          try
            set u to URL of t
            if u contains "claude.ai" or u contains "anthropic.com" or u contains "claude.com" or u contains "claude.app" or u contains "fcoeoabgfenejglbffodgkkbkcdhcgfn" then
              set end of tabsToClose to t
            end if
          end try
        end repeat
        repeat with t in tabsToClose
          try
            close t
            set closedCount to closedCount + 1
          end try
        end repeat
      end repeat
    end tell
    return closedCount
    '''
    try:
        r = subprocess.run(["/usr/bin/osascript", "-e", ascript], capture_output=True, text=True, timeout=8)
        if r.returncode == 0:
            cnt = int((r.stdout or "0").strip() or "0")
            return {"chromeRunning": True, "closedTabs": cnt, "error": ""}
        return {"chromeRunning": True, "closedTabs": 0, "error": (r.stderr or "").strip()}
    except Exception as e:
        return {"chromeRunning": True, "closedTabs": 0, "error": str(e)}


def _can_access_chrome_dir() -> bool:
    chrome_root = LIB / "Application Support/Google/Chrome"
    try:
        if not chrome_root.is_dir():
            return False
        list(chrome_root.iterdir())
        return True
    except OSError:
        return False


def inspect_chrome_claude_extension() -> dict:
    """Inspect ALL Chrome profiles (Default, Profile 1..N) for Claude extension & Claude cookies.
    Gracefully handles macOS App Data Protection TCC PermissionError without ever failing /api/state!
    """
    chrome_root = LIB / "Application Support/Google/Chrome"
    info = {
        "chromeRunning": is_chrome_running(),
        "extensionInstalled": False,
        "hasExtensionData": False,
        "claudeCookieCount": 0,
        "profilesWithExt": [],
        "profilesDetail": [],
        "permissionDenied": False,
        "warning": "",
    }
    try:
        if not chrome_root.is_dir():
            return info
        profiles = sorted(chrome_root.iterdir())
    except PermissionError:
        info["permissionDenied"] = True
        info["warning"] = "macOS 隐私保护拦截了读取 Chrome 数据目录（不影响 Claude 切号与自动关 claude.ai 标签页）；如需按槽位隔离 Chrome Cookie/插件，请在系统设置 → 隐私与安全性 → 完全磁盘访问权限中勾选「宿主机 Claude 账号管家」。"
        return info
    except OSError:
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
            for cdb in (prof / "Cookies", prof / "Network/Cookies"):
                if cdb.is_file():
                    try:
                        con = sqlite3.connect(f"file:{cdb}?mode=ro", uri=True, timeout=1)
                        try:
                            p_cookies += sum(
                                n for h, n in con.execute("SELECT host_key, COUNT(*) FROM cookies GROUP BY host_key")
                                if is_claude_host(h)
                            )
                        finally:
                            con.close()
                    except Exception:
                        pass
            if p_ext:
                info["extensionInstalled"] = True
                info["profilesWithExt"].append(prof.name)
            if p_ext_data:
                info["hasExtensionData"] = True
            info["claudeCookieCount"] += p_cookies
            if p_ext or p_ext_data or p_cookies > 0:
                info["profilesDetail"].append({
                    "profile": prof.name,
                    "extInstalled": p_ext,
                    "extData": p_ext_data,
                    "cookies": p_cookies,
                })
        except PermissionError:
            info["permissionDenied"] = True
            info["warning"] = "macOS 隐私保护拦截了读取部分 Chrome Profile 数据（不影响 Claude 切号与门禁）。"
            continue
        except OSError:
            continue
    return info


def quit_chrome_cleanly() -> bool:
    if IS_MOCK:
        return False
    pattern = r"Google Chrome\.app/Contents/"
    if subprocess.run(["/usr/bin/pgrep", "-f", pattern], capture_output=True).returncode != 0:
        return False
    subprocess.run(["/usr/bin/osascript", "-e", 'tell application id "com.google.Chrome" to quit'], capture_output=True)
    for _ in range(25):
        if subprocess.run(["/usr/bin/pgrep", "-f", pattern], capture_output=True).returncode != 0:
            time.sleep(0.3)
            return True
        time.sleep(0.3)
    return False


def _is_claude_origin_dirname(name: str) -> bool:
    nl = (name or "").lower()
    if CLAUDE_EXT_ID in nl:
        return True
    return any(d.replace(".", "_") in nl or d in nl for d in CLAUDE_DOMAINS)


def save_chrome_claude_ext_state(slot_dir: Path):
    chrome_root = LIB / "Application Support/Google/Chrome"
    ext_vault = slot_dir / "chrome_ext"
    if ext_vault.exists():
        shutil.rmtree(ext_vault)
    if not chrome_root.is_dir():
        return

    for prof in sorted(chrome_root.iterdir()):
        if not prof.is_dir() or (prof.name != "Default" and not prof.name.startswith("Profile ")):
            continue
        pv = ext_vault / prof.name
        for folder in CHROME_EXT_STORAGE_FOLDERS:
            src = prof / folder / CLAUDE_EXT_ID
            if src.exists():
                dst = pv / folder / CLAUDE_EXT_ID
                dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                shutil.move(str(src), str(dst))

        # Isolate ONLY Claude-origin / Claude-extension IndexedDB subdirectories (never touches other sites!)
        idb_dir = prof / "IndexedDB"
        if idb_dir.is_dir():
            for ch in list(idb_dir.iterdir()):
                if _is_claude_origin_dirname(ch.name):
                    dst = pv / "IndexedDB" / ch.name
                    dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    shutil.move(str(ch), str(dst))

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
                    atomic_write_json(pv / cname, {"columns": cols, "rows": rows}, mode=0o600)
                    with con:
                        con.executemany("DELETE FROM cookies WHERE host_key = ?", [(h,) for h in hosts])
            finally:
                con.close()


def restore_chrome_claude_ext_state(slot_dir: Path, is_fresh_slot: bool):
    chrome_root = LIB / "Application Support/Google/Chrome"
    ext_vault = slot_dir / "chrome_ext"
    if not chrome_root.is_dir():
        return

    for prof in sorted(chrome_root.iterdir()):
        if not prof.is_dir() or (prof.name != "Default" and not prof.name.startswith("Profile ")):
            continue
        for folder in CHROME_EXT_STORAGE_FOLDERS:
            cur = prof / folder / CLAUDE_EXT_ID
            if cur.exists():
                shutil.rmtree(cur) if cur.is_dir() else cur.unlink()
        idb_dir = prof / "IndexedDB"
        if idb_dir.is_dir():
            for ch in list(idb_dir.iterdir()):
                if _is_claude_origin_dirname(ch.name):
                    shutil.rmtree(ch) if ch.is_dir() else ch.unlink()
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
                shutil.move(str(src), str(dst))
        saved_idb = pv / "IndexedDB"
        if saved_idb.is_dir():
            idb_dir.mkdir(parents=True, exist_ok=True)
            for ch in list(saved_idb.iterdir()):
                dst = idb_dir / ch.name
                if dst.exists():
                    shutil.rmtree(dst) if dst.is_dir() else dst.unlink()
                shutil.move(str(ch), str(dst))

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
# Hardened Process Detection (Excludes chrome-native-host!) & Safe Quit/Launch
# ============================================================================

def _pid_alive(pid: int) -> bool:
    if pid <= 1 or pid == os.getpid():
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_excluded_claude_cmdline(cmdline: str) -> bool:
    """Exclude our own manager binary AND Chrome's persistent chrome-native-host bridge."""
    if not cmdline or not cmdline.strip():
        return True
    if any(tok in cmdline for tok in ("ClaudeHostAccountManager", "ClaudeAccountManager", "Claude 账号管家")):
        return True
    # Chrome spawns /Applications/Claude.app/Contents/Helpers/chrome-native-host whenever Chrome is open,
    # even when Claude Desktop is completely exited! It only touches Logs/Claude/chrome-native-host.log.
    if "/Contents/Helpers/chrome-native-host" in cmdline:
        return True
    first_tok = cmdline.strip().split()[0]
    if os.path.basename(first_tok) == "chrome-native-host":
        return True
    return False


def get_claude_pids() -> list:
    """5-layer path-independent detection of Claude Desktop & claude-code workers (excluding chrome-native-host)."""
    if IS_MOCK:
        return [99999] if os.environ.get("CLAUDE_HOST_MGR_MOCK_CLAUDE_RUNNING") == "1" else []
    pids = set()

    slock = APP_SUPPORT / "SingletonLock"
    try:
        if slock.is_symlink():
            target = os.readlink(slock)
            if "-" in target:
                cand = int(target.rsplit("-", 1)[1])
                if _pid_alive(cand):
                    pids.add(cand)
    except Exception:
        pass

    for cmd in (
        ["/usr/bin/pgrep", "-f", r"Claude\.app/Contents/"],
        ["/usr/bin/pgrep", "-x", "Claude"],
        ["/usr/bin/pgrep", "-f", r"Application Support/Claude/claude-code(-spare)?/"],
    ):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            for ln in r.stdout.splitlines():
                ln = ln.strip()
                if ln.isdigit():
                    p = int(ln)
                    if p != os.getpid() and _pid_alive(p):
                        pids.add(p)

    safe_pids = []
    for p in sorted(pids):
        chk = subprocess.run(["/bin/ps", "-p", str(p), "-o", "command="], capture_output=True, text=True, errors="replace")
        cmdline = chk.stdout or ""
        if _is_excluded_claude_cmdline(cmdline):
            continue
        safe_pids.append(p)
    return safe_pids


def is_claude_running() -> bool:
    if IS_MOCK:
        return os.environ.get("CLAUDE_HOST_MGR_MOCK_CLAUDE_RUNNING") == "1"
    if get_claude_pids():
        return True
    try:
        r = subprocess.run(
            ["/usr/bin/osascript", "-e", 'application id "com.anthropic.claudefordesktop" is running'],
            capture_output=True, text=True, timeout=3,
        )
        return r.returncode == 0 and r.stdout.strip().lower() == "true"
    except Exception:
        return False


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
    r = subprocess.run(["/usr/bin/pgrep", "-f", r"Application Support/Claude/claude-code(-spare)?/"], capture_output=True, text=True)
    if r.returncode == 0:
        pids = [x.strip() for x in r.stdout.splitlines() if x.strip()]
        worker_procs = len(pids)
        extra_children = 0
        for pid in pids:
            rc = subprocess.run(["/usr/bin/pgrep", "-P", pid], capture_output=True, text=True)
            if rc.returncode == 0:
                extra_children += len([x for x in rc.stdout.splitlines() if x.strip()])
        worker_procs += extra_children

    busy = (recent_sec is not None) or (worker_procs >= 4)
    reasons = []
    if recent_sec is not None:
        reasons.append(f"最近 {recent_sec} 秒有对话写入")
    if worker_procs >= 4:
        reasons.append(f"检测到 {worker_procs} 个活跃子进程")
    return {
        "busy": busy,
        "recentJsonlSec": recent_sec,
        "workerProcs": worker_procs,
        "reason": "，".join(reasons),
    }


def quit_claude_desktop_cleanly() -> bool:
    if IS_MOCK:
        if os.environ.get("CLAUDE_HOST_MGR_MOCK_STUBBORN_CLAUDE") == "1":
            raise RuntimeError("模拟 Claude 进程拒绝退出，已保持门禁拦截并中止切号")
        return os.environ.get("CLAUDE_HOST_MGR_MOCK_CLAUDE_RUNNING") == "1"

    pids = get_claude_pids()
    if not pids and not is_claude_running():
        return False

    subprocess.run(
        ["/usr/bin/osascript", "-e", 'tell application id "com.anthropic.claudefordesktop" to quit'],
        capture_output=True, timeout=6,
    )
    for _ in range(20):
        if not get_claude_pids():
            time.sleep(0.5)
            return True
        time.sleep(0.3)

    for p in get_claude_pids():
        try:
            os.kill(p, 15)
        except OSError:
            pass
    for _ in range(15):
        if not get_claude_pids():
            time.sleep(0.5)
            return True
        time.sleep(0.3)

    rem = get_claude_pids()
    if rem:
        raise RuntimeError(f"宿主机 Claude Desktop 仍在运行 (PID: {rem})，已保持 Anthropic 拦截并中止切号；请手动 Cmd+Q 后重试")
    return True


def launch_claude_desktop():
    if IS_MOCK:
        return
    r = subprocess.run(["/usr/bin/open", "-b", "com.anthropic.claudefordesktop"], capture_output=True)
    if r.returncode != 0:
        subprocess.run(["/usr/bin/open", "-a", "Claude"], check=False)


# ============================================================================
# Vault Save / Restore, Multi-Account Residue Trimming (incl. claude_desktop_config.json!) & Session Sync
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
    """Pure-local detection of the signed-in account email (0 remote requests, cached by LevelDB mtime)."""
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
    """Remove other accounts'/orgs' UUIDs from claude_desktop_config.json while preserving clean prefs & mcpServers."""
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
        # Prune any *ByAccount maps (bypassPermissionsGateByAccount, coworkModelAutoFallbackByAccount, etc.)
        for pk in list(prefs.keys()):
            if pk.endswith("ByAccount") and isinstance(prefs[pk], dict) and keep_acct_uuid:
                for aid in list(prefs[pk].keys()):
                    if aid != keep_acct_uuid:
                        prefs[pk].pop(aid, None)
                        removed += 1
        ep = prefs.get("epitaxyPrefs")
        if isinstance(ep, dict):
            # Prune dframe-code-sections (<acctUuid>/<orgUuid>)
            dcs = ep.get("dframe-code-sections")
            if isinstance(dcs, dict) and keep_acct_uuid:
                for k in list(dcs.keys()):
                    if not k.startswith(keep_acct_uuid + "/"):
                        dcs.pop(k, None)
                        removed += 1
            # Prune any epitaxyPrefs keys embedding another account/org UUID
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
    """Trim non-active org/account entries from plan-usage-history, config.json, claude_desktop_config.json, ccd-session-presets.json, & sessions."""
    summary = {
        "usageSamplesRemoved": 0,
        "configKeysRemoved": 0,
        "desktopConfigKeysRemoved": 0,
        "presetAccountsRemoved": 0,
        "legacySessionsArchived": 0,
    }
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    trash_dir = HOME / ".Trash" / f"host-claude-org-trim-{stamp}"

    def backup_to_trash(src: Path, name: str):
        trash_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copy2(src, trash_dir / name)

    # 1. Trim plan-usage-history.json
    puh = APP_SUPPORT / "plan-usage-history.json"
    if keep_org_uuid and puh.is_file():
        doc = read_json_safe(puh)
        if isinstance(doc, dict) and isinstance(doc.get("samples"), list):
            before = len(doc["samples"])
            kept = [s for s in doc["samples"] if isinstance(s, dict) and s.get("org") == keep_org_uuid]
            if len(kept) < before:
                backup_to_trash(puh, "plan-usage-history.json.before")
                doc["samples"] = kept
                tmp = puh.with_name(f".plan-usage-history.trim.{os.getpid()}.tmp")
                tmp.write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
                tmp.chmod(0o600)
                os.replace(tmp, puh)
                summary["usageSamplesRemoved"] = before - len(kept)

    # 2. Trim retired org dxt:allowlist* keys from config.json
    if keep_org_uuid and CONFIG_JSON.is_file():
        cfg = read_json_safe(CONFIG_JSON)
        if isinstance(cfg, dict):
            rm = [k for k in cfg.keys() if k.startswith("dxt:allowlist") and keep_org_uuid not in k]
            if rm:
                backup_to_trash(CONFIG_JSON, "config.json.before")
                for k in rm:
                    cfg.pop(k, None)
                atomic_write_json(CONFIG_JSON, cfg, mode=0o600)
                summary["configKeysRemoved"] = len(rm)

    # 3. Trim retired account/org UUIDs from claude_desktop_config.json (NEW host discovery!)
    if keep_acct_uuid and DESKTOP_CFG_JSON.is_file():
        cdc = read_json_safe(DESKTOP_CFG_JSON)
        if isinstance(cdc, dict):
            cleaned, rm_cnt = _scrub_desktop_config_dict(cdc, keep_acct_uuid, keep_org_uuid)
            if rm_cnt > 0:
                backup_to_trash(DESKTOP_CFG_JSON, "claude_desktop_config.json.before")
                atomic_write_json(DESKTOP_CFG_JSON, cleaned, mode=0o600)
                summary["desktopConfigKeysRemoved"] = rm_cnt

    # 3b. Trim retired account UUIDs from ccd-session-presets.json (byAccount map!)
    if keep_acct_uuid and CCD_PRESETS_JSON.is_file():
        presets_doc = read_json_safe(CCD_PRESETS_JSON)
        if isinstance(presets_doc, dict) and isinstance(presets_doc.get("byAccount"), dict):
            by_acct = presets_doc["byAccount"]
            rm_accts = [aid for aid in list(by_acct.keys()) if aid != keep_acct_uuid]
            if rm_accts:
                backup_to_trash(CCD_PRESETS_JSON, "ccd-session-presets.json.before")
                for aid in rm_accts:
                    by_acct.pop(aid, None)
                atomic_write_json(CCD_PRESETS_JSON, presets_doc, mode=0o600)
                summary["presetAccountsRemoved"] = len(rm_accts)

    # 4. Archive non-active UUID folders under claude-code-sessions
    if keep_acct_uuid and SESS_ROOT.is_dir():
        for child in sorted(SESS_ROOT.iterdir()):
            if child.is_dir() and child.name != keep_acct_uuid:
                LEGACY_SESSIONS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
                dst = LEGACY_SESSIONS_DIR / child.name
                if dst.exists():
                    dst = LEGACY_SESSIONS_DIR / f"{child.name}-{time.time_ns()}"
                shutil.move(str(child), str(dst))
                summary["legacySessionsArchived"] += 1

    return summary


def export_desktop_prefs(slot_dir: Path):
    prefs_dir = slot_dir / "prefs"
    if prefs_dir.exists():
        shutil.rmtree(prefs_dir)
    prefs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if IS_MOCK:
        for p in LIB.glob("Preferences/com.anthropic.claudefordesktop*.plist"):
            shutil.move(str(p), str(prefs_dir / p.name))
        return
    plist_out = prefs_dir / "com.anthropic.claudefordesktop.plist"
    r = subprocess.run(["/usr/bin/defaults", "export", "com.anthropic.claudefordesktop", str(plist_out)], capture_output=True)
    if r.returncode != 0 and plist_out.exists():
        plist_out.unlink()
    subprocess.run(["/usr/bin/defaults", "delete", "com.anthropic.claudefordesktop"], capture_output=True)
    bh_dir = prefs_dir / "ByHost"
    for p in list(LIB.glob("Preferences/ByHost/com.anthropic.claudefordesktop*.plist")):
        bh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.move(str(p), str(bh_dir / p.name))


def restore_desktop_prefs(slot_dir: Path):
    prefs_dir = slot_dir / "prefs"
    if IS_MOCK:
        for p in list(LIB.glob("Preferences/com.anthropic.claudefordesktop*.plist")):
            p.unlink()
        if prefs_dir.is_dir():
            (LIB / "Preferences").mkdir(parents=True, exist_ok=True)
            for p in prefs_dir.glob("*.plist"):
                shutil.move(str(p), str(LIB / "Preferences" / p.name))
        return
    subprocess.run(["/usr/bin/defaults", "delete", "com.anthropic.claudefordesktop"], capture_output=True)
    plist_in = prefs_dir / "com.anthropic.claudefordesktop.plist"
    if plist_in.is_file() and plist_in.stat().st_size > 0:
        subprocess.run(["/usr/bin/defaults", "import", "com.anthropic.claudefordesktop", str(plist_in)], capture_output=True)
    bh_in = prefs_dir / "ByHost"
    if bh_in.is_dir():
        (LIB / "Preferences/ByHost").mkdir(parents=True, exist_ok=True)
        for p in list(bh_in.glob("*.plist")):
            shutil.move(str(p), str(LIB / "Preferences/ByHost" / p.name))


def save_cli_keychain(cli_dir: Path):
    kc_file = cli_dir / "keychain.json"
    if IS_MOCK:
        mock_kc = HOME / ".mock-keychain.json"
        if mock_kc.is_file():
            shutil.move(str(mock_kc), str(kc_file))
        elif kc_file.exists():
            kc_file.unlink()
        return
    entries = []
    for svc in CLI_KEYCHAIN_SERVICES:
        meta = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", svc], capture_output=True, text=True)
        if meta.returncode != 0:
            continue
        m = re.search(r'"acct"<blob>="([^"]*)"', meta.stdout)
        acct = m.group(1) if m else os.environ.get("USER", "claude")
        sec = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", svc, "-a", acct, "-w"], capture_output=True, text=True)
        if sec.returncode == 0:
            entries.append({"service": svc, "account": acct, "secret": sec.stdout.rstrip("\n")})
        for _ in range(5):
            if subprocess.run(["/usr/bin/security", "delete-generic-password", "-s", svc], capture_output=True).returncode != 0:
                break
    if entries:
        atomic_write_json(kc_file, {"entries": entries}, mode=0o600)
    elif kc_file.exists():
        kc_file.unlink()


def restore_cli_keychain(cli_dir: Path, is_fresh_slot: bool):
    kc_file = cli_dir / "keychain.json"
    if IS_MOCK:
        mock_kc = HOME / ".mock-keychain.json"
        if mock_kc.exists():
            mock_kc.unlink()
        if not is_fresh_slot and kc_file.is_file():
            shutil.move(str(kc_file), str(mock_kc))
        return
    for svc in CLI_KEYCHAIN_SERVICES:
        for _ in range(5):
            if subprocess.run(["/usr/bin/security", "delete-generic-password", "-s", svc], capture_output=True).returncode != 0:
                break
    if is_fresh_slot:
        return
    doc = read_json_safe(kc_file, {}) or {}
    for ent in doc.get("entries", []):
        svc = ent.get("service")
        acct = ent.get("account") or os.environ.get("USER", "claude")
        secret = ent.get("secret")
        if svc and secret is not None:
            subprocess.run(
                ["/usr/bin/security", "add-generic-password", "-U", "-a", acct, "-s", svc, "-w", secret],
                capture_output=True,
            )


def _save_shared_desktop_cfg_fields():
    """Extract ONLY clean non-identity keys (mcpServers, coworkUserFilesPath) from claude_desktop_config.json."""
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
        atomic_write_json(SHARED_DESKTOP_CFG, shared, mode=0o600)


def _merge_shared_desktop_cfg_into_live(is_fresh_slot: bool):
    """Apply clean shared mcpServers/coworkUserFilesPath into live claude_desktop_config.json (zero UUID leakage)."""
    shared = read_json_safe(SHARED_DESKTOP_CFG, {}) or {}
    if not shared:
        return
    if is_fresh_slot or not DESKTOP_CFG_JSON.is_file():
        fresh = {k: shared[k] for k in DESKTOP_CFG_SHARED_TOP_KEYS if k in shared}
        if fresh:
            atomic_write_json(DESKTOP_CFG_JSON, fresh, mode=0o600)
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
        atomic_write_json(DESKTOP_CFG_JSON, doc, mode=0o600)


def save_active_slot_to_disk(slot_dir: Path, include_chrome_ext: bool = False):
    slot_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    _save_shared_desktop_cfg_fields()

    app_dst = slot_dir / "app_support"
    if app_dst.exists():
        shutil.rmtree(app_dst)
    app_dst.mkdir(mode=0o700, parents=True, exist_ok=True)
    if APP_SUPPORT.is_dir():
        for item in list(APP_SUPPORT.iterdir()):
            if item.name in SHARED_APP_SUPPORT_ITEMS:
                continue
            if item.name in EPHEMERAL_APP_SUPPORT_ITEMS:
                try:
                    item.unlink()
                except OSError:
                    pass
                continue
            shutil.move(str(item), str(app_dst / item.name))

    export_desktop_prefs(slot_dir)

    ext_root = slot_dir / "extra_lib"
    if ext_root.exists():
        shutil.rmtree(ext_root)
    ext_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for bucket, glob_pat in EXTRA_LIB_GLOBS:
        matches = list(LIB.glob(glob_pat))
        if matches:
            bdir = ext_root / bucket
            bdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            for p in matches:
                shutil.move(str(p), str(bdir / p.name))

    # Isolate Library/Logs/Claude entries EXCEPT chrome-native-host.log (kept open by Chrome's native bridge!)
    logs_src = LIB / "Logs/Claude"
    if logs_src.is_dir():
        logs_dst = ext_root / "Logs/Claude"
        for lp in list(logs_src.iterdir()):
            if lp.name == "chrome-native-host.log":
                continue
            logs_dst.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.move(str(lp), str(logs_dst / lp.name))

    # Isolate ~/.claude.json & CLI credential/policy files while sharing clean project trusts
    cli_dir = slot_dir / "cli"
    if cli_dir.exists():
        shutil.rmtree(cli_dir)
    cli_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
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
            atomic_write_json(SHARED_CLI_PROJECTS, shared_out, mode=0o600)
        shutil.move(str(CLI_JSON), str(cli_dir / "dot-claude.json"))
    rel_store = cli_dir / "files"
    for rel in CLI_ISOLATED_REL_PATHS:
        src = HOME / rel
        if src.exists() or src.is_symlink():
            dst = rel_store / rel
            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
    save_cli_keychain(cli_dir)

    if include_chrome_ext:
        save_chrome_claude_ext_state(slot_dir)


def restore_slot_from_disk(slot_dir: Path, is_fresh_slot: bool, include_chrome_ext: bool = False):
    APP_SUPPORT.mkdir(mode=0o700, parents=True, exist_ok=True)
    for existing in list(APP_SUPPORT.iterdir()):
        if existing.name in SHARED_APP_SUPPORT_ITEMS:
            continue
        shutil.rmtree(existing) if (existing.is_dir() and not existing.is_symlink()) else existing.unlink()

    if not is_fresh_slot:
        src_app = slot_dir / "app_support"
        if src_app.is_dir():
            for item in list(src_app.iterdir()):
                if item.name in SHARED_APP_SUPPORT_ITEMS or item.name in EPHEMERAL_APP_SUPPORT_ITEMS:
                    continue
                shutil.move(str(item), str(APP_SUPPORT / item.name))

    _merge_shared_desktop_cfg_into_live(is_fresh_slot=is_fresh_slot)
    restore_desktop_prefs(slot_dir)

    for _, glob_pat in EXTRA_LIB_GLOBS:
        for p in list(LIB.glob(glob_pat)):
            shutil.rmtree(p) if (p.is_dir() and not p.is_symlink()) else p.unlink()
    logs_live = LIB / "Logs/Claude"
    if logs_live.is_dir():
        for lp in list(logs_live.iterdir()):
            if lp.name == "chrome-native-host.log":
                continue
            shutil.rmtree(lp) if (lp.is_dir() and not lp.is_symlink()) else lp.unlink()

    if not is_fresh_slot:
        ext_root = slot_dir / "extra_lib"
        bucket_dest = {
            "Caches": LIB / "Caches",
            "HTTPStorages": LIB / "HTTPStorages",
            "WebKit": LIB / "WebKit",
            "SavedState": LIB / "Saved Application State",
        }
        for bucket, dest_parent in bucket_dest.items():
            bdir = ext_root / bucket
            if bdir.is_dir():
                dest_parent.mkdir(parents=True, exist_ok=True)
                for p in list(bdir.iterdir()):
                    tgt = dest_parent / p.name
                    if tgt.exists() or tgt.is_symlink():
                        shutil.rmtree(tgt) if (tgt.is_dir() and not tgt.is_symlink()) else tgt.unlink()
                    shutil.move(str(p), str(tgt))
        logs_saved = ext_root / "Logs/Claude"
        if logs_saved.is_dir():
            logs_live.mkdir(parents=True, exist_ok=True)
            for lp in list(logs_saved.iterdir()):
                if lp.name == "chrome-native-host.log":
                    continue
                tgt = logs_live / lp.name
                if tgt.exists() or tgt.is_symlink():
                    shutil.rmtree(tgt) if (tgt.is_dir() and not tgt.is_symlink()) else tgt.unlink()
                shutil.move(str(lp), str(tgt))

    if CLI_JSON.exists() or CLI_JSON.is_symlink():
        CLI_JSON.unlink()
    for rel in CLI_ISOLATED_REL_PATHS:
        p = HOME / rel
        if p.exists() or p.is_symlink():
            shutil.rmtree(p) if (p.is_dir() and not p.is_symlink()) else p.unlink()

    cli_dir = slot_dir / "cli"
    shared_cli = read_json_safe(SHARED_CLI_PROJECTS, {}) or {}
    saved_dot = cli_dir / "dot-claude.json"
    if not is_fresh_slot and saved_dot.is_file():
        shutil.move(str(saved_dot), str(CLI_JSON))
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
                atomic_write_json(CLI_JSON, doc, mode=0o600)
    elif is_fresh_slot and shared_cli:
        fresh = {k: shared_cli[k] for k in CLI_JSON_SHARED_KEYS if k in shared_cli}
        if fresh:
            atomic_write_json(CLI_JSON, fresh, mode=0o600)

    if not is_fresh_slot:
        rel_store = cli_dir / "files"
        if rel_store.is_dir():
            for rel in CLI_ISOLATED_REL_PATHS:
                src = rel_store / rel
                if src.exists() or src.is_symlink():
                    dst = HOME / rel
                    dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    shutil.move(str(src), str(dst))
    restore_cli_keychain(cli_dir, is_fresh_slot=is_fresh_slot)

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
    backup_dir = HOME / ".Trash" / f"host-claude-session-sync-{stamp}"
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
                backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                backup_created = True
            shutil.copy2(dst, backup_dir / dst.name)
        tmp = dst.with_name(dst.name + ".sync.tmp")
        tmp.write_text(json.dumps(clean, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        tmp.chmod(0o600)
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
    """Read-only preview of historical multi-account residue before first init."""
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

        l_ts, l_val = _AUX_CACHE["lulu"]
        if force_probe or l_val is None or (now_t - l_ts) >= 30.0:
            fw = inspect_host_firewall_health()
            _AUX_CACHE["lulu"] = (now_t, fw)
        else:
            fw = l_val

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
        s1_name = (body.get("slot1Name") or "主力号").strip()
        s2_name = (body.get("slot2Name") or "备用号").strip()
        s1_ip = (body.get("slot1IP") or "").strip()
        s2_ip = (body.get("slot2IP") or "").strip()
        if not s1_ip or not s2_ip:
            raise ValueError("请为两个槽位都绑定固定出口 IP")

        p1 = PRESET_BY_IP.get(s1_ip)
        p2 = PRESET_BY_IP.get(s2_ip)
        live_acct = detect_live_account_uuid()
        live_org = detect_org_uuid_for_app_support(APP_SUPPORT, live_acct)
        trim_res = {}
        if live_acct and not is_claude_running():
            trim_res = trim_legacy_org_residue(live_acct, live_org)

        meta = {
            "schemaVersion": 2,
            "mode": "host",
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
        VAULT_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        (VAULT_ROOT / "slots/slot1").mkdir(mode=0o700, parents=True, exist_ok=True)
        (VAULT_ROOT / "slots/slot2").mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic_write_json(VAULT_META, meta)
        save_guard_persisted(False, load_guard_persisted()["blockedEvents"])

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

        # Step 2: Chrome leak guard — Fail-Closed if syncChromeExt is enabled without FDA or Chrome refuses to quit!
        chrome_was_reopened = False
        if sync_chrome_ext and not _can_access_chrome_dir():
            audit_log("SWITCH_ABORT", f"from={cur_slot} to={target_slot} reason=missing_chrome_fda")
            raise RuntimeError(
                "已开启「隔离 Chrome 插件/Cookie」，但 macOS 拦截了读取 Chrome 数据目录（完全磁盘访问权限未就绪，重打包后需移除旧条目并重新勾选）。"
                "为防旧号 Chrome 插件与 Cookie 在新出口 IP 串号，已中止本次切号！请先完成授权并重启管家，或明确关闭「隔离 Chrome 插件」开关后再切换。"
            )
        tab_res = close_chrome_claude_tabs()
        if sync_chrome_ext and is_chrome_running():
            if not force:
                return {
                    "ok": False,
                    "needsConfirm": True,
                    "activeWork": {"busy": True, "reason": "已开启「同步隔离 Chrome Claude 插件」，需要优雅重启 Chrome（将保留其他网站登录态与标签页），确认继续吗？"},
                    "steps": steps,
                }
            chrome_was_reopened = quit_chrome_cleanly()
            if is_chrome_running():
                audit_log("SWITCH_ABORT", f"from={cur_slot} to={target_slot} reason=chrome_quit_failed")
                raise RuntimeError(
                    "Chrome 未能自动退出（请检查系统设置 → 隐私与安全性 → 自动化中是否允许管家控制 Google Chrome，或先手动 Cmd+Q 退出 Chrome 再重试）。"
                    "为防带锁损坏 Cookies 或旧号插件后台串线，已中止本次切号！"
                )
        audit_log("SWITCH_START", f"from={cur_slot} to={target_slot} syncChrome={sync_chrome_ext} force={force}")
        steps.append({
            "step": "Chrome 防漏处理",
            "ok": True,
            "detail": (
                f"已关闭 {tab_res['closedTabs']} 个 Claude 标签页（其他网页完整保留）"
                + ("；已暂停 Chrome 以隔离 Claude 插件与 Cookie" if chrome_was_reopened else "")
            ),
        })

        # Step 3: Fail-Closed FIRST — Lock '宿主机 Claude 门禁' -> REJECT & drop ONLY Host Anthropic connections (VM untouched!)
        sock = find_clash_socket()
        clash_info = inspect_clash_host(sock)
        if not clash_info.get("ok") or not clash_info.get("hasGate"):
            raise RuntimeError(f"宿主机 Clash 门禁（{HOST_GATE_GROUP}）未就绪，已拒绝切号！请确认 Clash Party 运行且门禁已生效")

        lock_ok, closed_cnt, lock_err = set_host_gate_reject(sock)
        if not lock_ok:
            raise RuntimeError(f"无法开启宿主机 Anthropic 拦截 (REJECT): {lock_err}，已中止切号")
        steps.append({
            "step": "先开启宿主机 Anthropic 熔断拦截 (REJECT)",
            "ok": True,
            "detail": f"已将「{HOST_GATE_GROUP}」切至 REJECT，断开 {closed_cnt} 条宿主机旧 Anthropic 连接（VM 7895 不受影响）",
        })

        # Step 4: Quit Claude Desktop cleanly & hard-assert ZERO Claude Desktop processes remain!
        quit_claude_desktop_cleanly()
        rem_pids = get_claude_pids()
        if rem_pids:
            raise RuntimeError(f"检测到宿主机 Claude 进程仍存活 ({rem_pids})，已保持 REJECT 拦截并中止切号")
        steps.append({
            "step": "彻底退出宿主机 Claude Desktop 并校验零残留进程",
            "ok": True,
            "detail": "已通过 Bundle ID / SingletonLock 确认全部 Claude 进程退出（自动忽略 Chrome 常驻 native-host）",
        })

        # Step 5: Snapshot outgoing quota + trim legacy multi-account residue + atomic vault swap + session sync
        src_cfg = meta["slots"][cur_slot]
        dst_cfg = meta["slots"][target_slot]
        VAULT_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        with LOCK_FILE.open("a") as lf:
            try:
                fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("另一个切号操作正在进行中")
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
                TX_FILE.unlink()
            except BaseException:
                if saved_src:
                    if not is_fresh:
                        dst_app = dst_dir / "app_support"
                        dst_app.mkdir(mode=0o700, parents=True, exist_ok=True)
                        for item in list(APP_SUPPORT.iterdir()):
                            if item.name not in SHARED_APP_SUPPORT_ITEMS and item.name not in EPHEMERAL_APP_SUPPORT_ITEMS:
                                back = dst_app / item.name
                                if not back.exists():
                                    shutil.move(str(item), str(back))
                    restore_slot_from_disk(src_dir, is_fresh_slot=False, include_chrome_ext=sync_chrome_ext)
                    meta["activeSlot"] = cur_slot
                    atomic_write_json(VAULT_META, meta)
                    if TX_FILE.exists():
                        TX_FILE.unlink()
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
                    f"已同步 {len(sync_res['synced'])} 个活跃会话（已是最新 {sync_res['alreadyLatest']} 个）；续聊建议点 + New 避免跨号签名拒答"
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

        # Step 6: Switch Host Clash 'Claude-Chrome 保护出口' via MCP (live UI sync!) & drop old host connections
        save_guard_persisted(False, load_guard_persisted()["blockedEvents"])
        target_grp = (dst_cfg.get("boundClashGroup") or "").strip()
        clash_info = inspect_clash_host(sock)
        if target_grp and target_grp in clash_info.get("hostChoices", []) and clash_info.get("hostSelector") != target_grp:
            sw_ok, sw_closed, sw_err = switch_host_selector(sock, target_grp)
            if not sw_ok:
                steps.append({"step": f"切换 Clash「{HOST_EXIT_GROUP}」", "ok": False, "detail": sw_err})
            else:
                time.sleep(0.4 if not IS_MOCK else 0.0)
                steps.append({
                    "step": f"联动切换 Clash「{HOST_EXIT_GROUP}」→ {target_grp}",
                    "ok": True,
                    "detail": f"已通过 Clash Party MCP 同步界面高亮，并清理 {sw_closed} 条宿主机旧连接",
                })
        else:
            # Exit selector unchanged (e.g. both slots share the same bound IP): drop ONLY Anthropic/Claude connections
            same_grp = bool(target_grp and clash_info.get("hostSelector") == target_grp)
            sw_closed = close_host_claude_connections(sock, drop_all_host_cc=(not same_grp))
            steps.append({
                "step": f"核对 Clash「{HOST_EXIT_GROUP}」",
                "ok": True,
                "detail": (
                    f"同出口无需切换：{clash_info.get('hostChain')}（已清理 {sw_closed} 条 Anthropic 旧连接，保留 Chrome 其他网页）"
                    if same_grp
                    else f"当前策略组：{clash_info.get('hostChain')}（已清理 {sw_closed} 条宿主机旧连接）"
                ),
            })

        # Step 7: Live 127.0.0.1:7896 IPv4 + loc + IPv6 verification!
        probe = probe_host_claude_egress(force=True)
        bound_ip = (dst_cfg.get("boundIP") or "").strip()
        ip_ok = (
            bool(bound_ip)
            and probe.get("ip") == bound_ip
            and probe.get("loc") != "CN"
            and bool(probe.get("ipv6Blocked", True))
        )
        if not ip_ok:
            set_host_gate_reject(sock)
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

        # Step 8: Unlock '宿主机 Claude 门禁' -> 'Claude-Chrome 保护出口' & Launch Claude Desktop
        un_ok, un_err = set_host_gate_allow(sock)
        if not un_ok:
            audit_log("SWITCH_BLOCKED", f"from={cur_slot} to={target_slot} reason=unlock_failed err={un_err}")
            steps.append({"step": "解除宿主机门禁拦截", "ok": False, "detail": un_err})
            return {"ok": False, "blocked": True, "isFreshSlot": is_fresh, "steps": steps, "state": build_full_state(force_probe=False)}

        launch_claude_desktop()
        if chrome_was_reopened and not IS_MOCK:
            subprocess.run(["/usr/bin/open", "-b", "com.google.Chrome"], check=False)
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

        sock = find_clash_socket()
        clash_info = inspect_clash_host(sock)
        if not clash_info.get("ok") or not clash_info.get("hasGate"):
            return {"ok": False, "blocked": True, "msg": "Clash 门禁未就绪，禁止打开 Claude！", "state": build_full_state(force_probe=False)}

        save_guard_persisted(False, load_guard_persisted()["blockedEvents"])
        probe = probe_host_claude_egress(force=True)
        ip_ok = bool(bound_ip) and probe.get("ip") == bound_ip and probe.get("loc") != "CN" and bool(probe.get("ipv6Blocked", True))
        if not ip_ok:
            set_host_gate_reject(sock)
            return {
                "ok": False,
                "blocked": True,
                "msg": f"出口 IP 不匹配（实测 {probe.get('ip') or '不可达'} ≠ 绑定 {bound_ip}），已保持 REJECT 拦截并禁止打开 Claude！",
                "state": build_full_state(force_probe=False),
            }

        set_host_gate_allow(sock)
        launch_claude_desktop()
        return {"ok": True, "blocked": False, "msg": f"7896 核验通过（{probe['ip']}），已放行并打开 Claude Desktop", "state": build_full_state(force_probe=False)}


def api_realign_chrome_slot(body: dict) -> dict:
    """Safely archive current Chrome Claude extension/cookies to saveToSlot and restore active/restoreFromSlot.
    Requires Full Disk Access and 0 running Chrome processes so Cookies SQLite is never touched under lock.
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
                "macOS 拦截了读取 Chrome 数据目录：请先在系统设置 → 隐私与安全性 → 完全磁盘访问权限中移除旧条目并重新添加「宿主机 Claude 账号管家」，重启管家后再执行对齐。"
            )
        if is_chrome_running():
            raise RuntimeError("检测到 Chrome 仍在运行！请先按 Cmd+Q 完全退出 Google Chrome，再点击对齐。")

        VAULT_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        with LOCK_FILE.open("a") as lf:
            try:
                fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("另一个切换/对齐操作正在进行中")
            if save_to:
                save_dir = VAULT_ROOT / "slots" / save_to
                save_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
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


def api_gate_lock() -> dict:
    with STATE_LOCK:
        persisted = load_guard_persisted()
        save_guard_persisted(True, persisted["blockedEvents"], "manual", "已手动开启宿主机 Anthropic 熔断锁")
        sock = find_clash_socket()
        clash_info = inspect_clash_host(sock)
        if not clash_info.get("ok") or not clash_info.get("hasGate"):
            return {"ok": False, "msg": "Clash 未运行或未配置宿主机 Claude 门禁", "state": build_full_state(force_probe=False)}
        ok, closed, err = set_host_gate_reject(sock)
        audit_log("GATE_MANUAL_LOCK", f"ok={ok} closed={closed} err={err}")
        msg = f"已开启宿主机 Anthropic 全量拦截（切断 {closed} 条旧连接，VM 不受影响）" if ok else f"熔断失败: {err}"
        return {"ok": ok, "msg": msg, "state": build_full_state(force_probe=False)}


def api_gate_unlock(auto_switch: bool = False) -> dict:
    with STATE_LOCK:
        meta = read_json_safe(VAULT_META)
        if not meta:
            raise ValueError("配置仓尚未初始化")
        active_id = meta["activeSlot"]
        cfg = meta["slots"][active_id]
        save_guard_persisted(False, load_guard_persisted()["blockedEvents"])

        sock = find_clash_socket()
        clash_info = inspect_clash_host(sock)
        if not clash_info.get("ok") or not clash_info.get("hasGate"):
            return {"ok": False, "msg": "Clash 未运行或未配置宿主机 Claude 门禁", "state": build_full_state(force_probe=False)}

        if auto_switch:
            target_grp = (cfg.get("boundClashGroup") or "").strip()
            set_host_gate_reject(sock)
            if target_grp and target_grp in clash_info.get("hostChoices", []) and clash_info.get("hostSelector") != target_grp:
                sw_ok, _, sw_err = switch_host_selector(sock, target_grp)
                if not sw_ok:
                    return {"ok": False, "msg": f"切换 Clash 节点失败: {sw_err}", "state": build_full_state(force_probe=False)}
                time.sleep(0.4 if not IS_MOCK else 0.0)
            else:
                close_host_claude_connections(sock, drop_all_host_cc=True)

        guard = sync_guard_runtime(meta, force_probe=True, allow_auto_unlock=True)
        ok = (guard.get("gateState") == "ALLOW")
        audit_log("GATE_MANUAL_UNLOCK", f"ok={ok} autoSwitch={auto_switch} ip={guard.get('liveIP')} reason={guard.get('blockReason')}")
        msg = f"7896 出口核验通过 ({guard.get('liveIP')})，已放行宿主机 Claude 门禁" if ok else f"核验未通过，继续拦截：{guard.get('blockReason')}"
        return {"ok": ok, "msg": msg, "state": build_full_state(force_probe=False)}


# ============================================================================
# Continuous Background Drift Guard + Quota Reset Alert Loop
# ============================================================================

def _guard_monitor_step(last_chain: str, last_probe_ts: float, last_quota_ts: float) -> tuple:
    now = time.time()
    with STATE_LOCK:
        meta = read_json_safe(VAULT_META)
        sock = find_clash_socket()
        clash_info = inspect_clash_host(sock)
        cur_chain = clash_info.get("hostChain", "")
        selector_changed = bool(last_chain and cur_chain and cur_chain != last_chain)
        pre_blocked = (clash_info.get("gateState") == "BLOCKED")

        if selector_changed and meta and clash_info.get("hasGate"):
            # Fail-closed immediately when user/anything changes Claude-Chrome 保护出口 while we re-probe!
            audit_log("SELECTOR_DRIFT", f"from='{last_chain}' to='{cur_chain}' preBlocked={pre_blocked}")
            active_id = meta.get("activeSlot")
            if (meta.get("slots") or {}).get(active_id, {}).get("boundIP"):
                set_host_gate_reject(sock)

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
        except Exception:
            pass
        time.sleep(2.0)


# ============================================================================
# HTTP Server (127.0.0.1 + X-App-Token CSRF Protection)
# ============================================================================

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send_json(self, code: int, obj: dict):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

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
                self.wfile.write(raw)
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
                    p = PRESET_BY_IP.get(new_ip)
                    meta["slots"][sid]["name"] = (body.get("name") or meta["slots"][sid]["name"]).strip()
                    meta["slots"][sid]["boundIP"] = new_ip
                    meta["slots"][sid]["boundClashGroup"] = body.get("boundClashGroup") if "boundClashGroup" in body else (p["clashGroup"] if p else "")
                    meta["slots"][sid]["boundLabel"] = body.get("boundLabel") or (p["label"] if p else f"自定义节点 ({new_ip})")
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
                    p = PRESET_BY_IP.get(new_ip)
                    meta["slots"][sid] = {
                        "name": (body.get("name") or f"账号{idx}").strip(),
                        "initialized": False,
                        "accountUuid": "",
                        "boundIP": new_ip,
                        "boundClashGroup": body.get("boundClashGroup") or (p["clashGroup"] if p else ""),
                        "boundLabel": body.get("boundLabel") or (p["label"] if p else f"自定义节点 ({new_ip})"),
                        "lastUsedAt": "",
                        "quotaSnapshot": {},
                        "manualQuota": {},
                    }
                    meta["slotOrder"] = existing + [sid]
                    (VAULT_ROOT / "slots" / sid).mkdir(mode=0o700, parents=True, exist_ok=True)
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
                    trash_dst = HOME / ".Trash" / f"host-vault-reset-{sid}-{stamp}"
                    trash_dst.mkdir(mode=0o700, parents=True, exist_ok=True)
                    slot_dir = VAULT_ROOT / "slots" / sid
                    if meta["activeSlot"] == sid:
                        quit_claude_desktop_cleanly()
                        save_active_slot_to_disk(trash_dst, include_chrome_ext=False)
                        restore_slot_from_disk(slot_dir, is_fresh_slot=True, include_chrome_ext=False)
                    else:
                        if slot_dir.exists():
                            shutil.move(str(slot_dir), str(trash_dst / sid))
                        slot_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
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
        f"port={actual_port} activeSlot={meta_boot.get('activeSlot') or 'uninitialized'} presets={len(NODE_PRESETS)}",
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
