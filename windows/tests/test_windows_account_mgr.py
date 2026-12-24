#!/usr/bin/env python3
"""Comprehensive isolated unit & integration test suite for Host Windows Claude Account Manager.

Uses CLAUDE_HOST_MGR_MOCK_HOME exclusively — NEVER touches real user directories, Clash, or Anthropic!
Covers all 6 ported macOS suites + 4 Windows-specific suites (MSIX/Claude-Data detection, Named Pipe
HTTP/chunked parser, Windows file-lock retry, Chrome lock fail-closed, and Firewall registry audit).
"""
from pathlib import Path
import datetime
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

# Setup isolated mock HOME BEFORE importing server.py
TMP_ROOT = Path(tempfile.mkdtemp(prefix="claude-win-mgr-test-"))
os.environ["CLAUDE_HOST_MGR_MOCK_HOME"] = str(TMP_ROOT)
os.environ["CLAUDE_HOST_MGR_TOKEN"] = "win-test-secret-token-456"
os.environ["CLAUDE_HOST_MGR_NO_NOTIFY"] = "1"
os.environ["CLAUDE_HOST_MGR_MOCK_CLASH_GROUP"] = "Fixed-Node-A"
os.environ["CLAUDE_HOST_MGR_MOCK_EXIT_IP"] = "203.0.113.10"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
import server as srv  # noqa: E402


def create_chrome_cookie_db(path: Path, rows: list):
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    with con:
        con.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, encrypted_value BLOB)")
        con.executemany("INSERT INTO cookies VALUES (?, ?, ?)", rows)
    con.close()


def read_cookie_hosts(path: Path) -> list:
    con = sqlite3.connect(str(path))
    try:
        return sorted([r[0] for r in con.execute("SELECT host_key FROM cookies")])
    finally:
        con.close()


def seed_realistic_windows_host_env():
    # Simulate MSIX v18+ migrated Claude-Data directory!
    msix_old = srv.LOCAL_APP_DATA / "Packages/Claude_mockpub123/LocalCache/Roaming/Claude"
    msix_old.mkdir(parents=True, exist_ok=True)
    (msix_old / ".user-data-left.claude_mockpub123").write_text('{"v":1}', encoding="utf-8")

    app = srv.LOCAL_APP_DATA / "Claude-Data/claude_mockpub123"
    app.mkdir(parents=True, exist_ok=True)
    (app / "config.json").write_text("{}", encoding="utf-8")
    srv.refresh_claude_data_paths()
    assert srv.APP_SUPPORT == app and srv.CLAUDE_INSTALL_KIND == "msix-claude-data", (srv.APP_SUPPORT, srv.CLAUDE_INSTALL_KIND)

    proj_cwd = TMP_ROOT / "Code/demo-project"
    proj_cwd.mkdir(parents=True, exist_ok=True)

    # Shared items
    (app / "claude-code").mkdir(exist_ok=True)
    (app / "claude-code/claude.exe").write_text("shared-bin", encoding="utf-8")

    # Isolated items with historical multi-account residue
    (app / "ant-did").write_text("DID-SLOT-1", encoding="utf-8")
    (app / "Local State").write_text('{"os_crypt":{"encrypted_key":"SLOT1"}}', encoding="utf-8")
    (app / "Network").mkdir(exist_ok=True)
    (app / "Network/Cookies").write_bytes(b"COOKIES-SLOT-1")
    (app / "lockfile").write_bytes(b"")
    (app / "config.json").write_text(json.dumps({
        "lastKnownAccountUuid": "acct-1111-1111-1111-111111111111",
        "dxt:allowlistEnabled:org-1111-1111-1111-111111111111": False,
        "dxt:allowlistEnabled:org-old1-0000-0000-000000000001": False,
        "dxt:allowlistCache:org-old2-0000-0000-000000000002": "stale",
        "sshTransportFlagLastAnswer": {
            "accountUuid": "acct-1111-1111-1111-111111111111",
            "orgUuid": "org-1111-1111-1111-111111111111",
        },
    }), encoding="utf-8")

    (app / "plan-usage-history.json").write_text(json.dumps({
        "version": 2,
        "samples": [
            {"t": int(time.time() * 1000) - 900000, "org": "org-old1-0000-0000-000000000001", "u": {"fh": 99, "sd": 88}},
            {"t": int(time.time() * 1000) - 60000, "org": "org-1111-1111-1111-111111111111", "u": {"fh": 12, "sd": 89}},
        ],
    }), encoding="utf-8")

    (app / "claude_desktop_config.json").write_text(json.dumps({
        "coworkUserFilesPath": r"C:\Users\testuser\Claude",
        "mcpServers": {"my-mcp": {"command": "node", "args": ["srv.js"]}},
        "preferences": {
            "keptLaunchLatchedOrganization": "org-old1-0000-0000-000000000001",
            "bypassPermissionsGateByAccount": {
                "acct-1111-1111-1111-111111111111": False,
                "00000000-0000-4000-8000-000000000001": False,
                "00000000-0000-4000-8000-000000000002": False,
            },
            "coworkModelAutoFallbackByAccount": {
                "acct-1111-1111-1111-111111111111": True,
                "00000000-0000-4000-8000-000000000001": True,
            },
            "epitaxyPrefs": {
                "dframe-code-sections": {
                    "acct-1111-1111-1111-111111111111/org-1111-1111-1111-111111111111": {"v": 1},
                    "00000000-0000-4000-8000-000000000001/01f98509-cfda-4c93-a9a8-4dbfc3cf33f1": {"v": 1},
                },
                "ultrathinkAvailable.claude-opus-5-5.acct-1111-1111-1111-111111111111": True,
                "ultrathinkAvailable.claude-opus-5-5.00000000-0000-4000-8000-000000000001": True,
                "epitaxy-files-tree-width": 640,
            },
        },
    }), encoding="utf-8")

    (app / "ccd-session-presets.json").write_text(json.dumps({
        "version": 1,
        "byAccount": {
            "acct-1111-1111-1111-111111111111": {"model": "opus"},
            "00000000-0000-4000-8000-000000000001": {"model": "sonnet"},
            "00000000-0000-4000-8000-000000000002": {"model": "haiku"},
        },
    }), encoding="utf-8")

    # Logs: chrome-native-host.log must remain live, main.log must be isolated
    logs_dir = app / "logs"
    logs_dir.mkdir(exist_ok=True)
    (logs_dir / "chrome-native-host.log").write_text("persistent-bridge-log", encoding="utf-8")
    (logs_dir / "main.log").write_text("slot1-main-log", encoding="utf-8")

    # Sessions (active + 2 retired accounts)
    s1 = app / "claude-code-sessions/acct-1111-1111-1111-111111111111/org-1111-1111-1111-111111111111"
    s1.mkdir(parents=True, exist_ok=True)
    (s1 / "local_sess1.json").write_text(json.dumps({
        "sessionId": "local_sess1",
        "cliSessionId": "cli-sess-1",
        "title": "Demo Sprint Task",
        "cwd": str(proj_cwd),
        "lastActivityAt": int(time.time() * 1000),
        "bridgeSessionIds": ["bridge-secret-1"],
        "error": "5-hour limit reached · resets 4:00 PM",
        "errorAt": int(time.time() * 1000),
        "startedFromEnvironmentId": "env-old-1",
    }), encoding="utf-8")
    for old_a in ("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"):
        (app / f"claude-code-sessions/{old_a}/old-org").mkdir(parents=True, exist_ok=True)
        (app / f"claude-code-sessions/{old_a}/old-org/local_old.json").write_text("{}", encoding="utf-8")

    # Shared memory & jsonl
    enc_proj = srv._encode_project_dir(str(proj_cwd))
    mem_dir = srv.PROJECTS_ROOT / enc_proj / "memory"
    mem_dir.mkdir(parents=True, exist_ok=True)
    (mem_dir / "MEMORY.md").write_text("# Memory index", encoding="utf-8")
    (mem_dir / "user_pref.md").write_text("Prefers terse answers", encoding="utf-8")
    (srv.PROJECTS_ROOT / enc_proj / "cli-sess-1.jsonl").write_text('{"role":"user"}\n', encoding="utf-8")
    (srv.CLAUDE_DIR / "CLAUDE.md").write_text("# Global instructions", encoding="utf-8")

    # ~/.claude.json + policy-limits + mock Windows Credential Manager
    srv.CLI_JSON.write_text(json.dumps({
        "machineID": "MACHINE-SLOT-1",
        "userID": "USER-SLOT-1",
        "projects": {
            str(proj_cwd): {
                "allowedTools": ["Bash", "Read"],
                "hasTrustDialogAccepted": True,
                "lastCost": 12.34,
                "lastSessionId": "secret-sid",
            }
        },
    }), encoding="utf-8")
    (srv.CLAUDE_DIR / "policy-limits.json").write_text('{"acct":1}', encoding="utf-8")
    (TMP_ROOT / ".mock-wincred.json").write_text('{"entries":[{"target":"Claude Code-credentials","blobHex":"deadbeef"}]}', encoding="utf-8")

    # Multi-profile Windows Chrome (User Data\Local State MUST NEVER be modified!)
    chrome_root = srv.CHROME_USER_DATA
    chrome_root.mkdir(parents=True, exist_ok=True)
    (chrome_root / "Local State").write_text('{"os_crypt":{"app_bound_encrypted_key":"KEEP-UNTOUCHED"}}', encoding="utf-8")
    ext_dir = chrome_root / "Default/Extensions" / srv.CLAUDE_EXT_ID
    ext_dir.mkdir(parents=True, exist_ok=True)
    ext_store = chrome_root / "Default/Local Extension Settings" / srv.CLAUDE_EXT_ID
    ext_store.mkdir(parents=True, exist_ok=True)
    (ext_store / "000001.ldb").write_bytes(b"EXT-SLOT-1")
    managed_store = chrome_root / "Default/Managed Extension Settings" / srv.CLAUDE_EXT_ID
    managed_store.mkdir(parents=True, exist_ok=True)
    (managed_store / "000003.log").write_bytes(b"MGD-SLOT-1")
    idb_claude = chrome_root / "Default/IndexedDB/https_claude.ai_0.indexeddb.leveldb"
    idb_claude.mkdir(parents=True, exist_ok=True)
    (idb_claude / "000001.ldb").write_bytes(b"CHROME-CLAUDE-IDB-1")
    idb_github = chrome_root / "Default/IndexedDB/https_github.com_0.indexeddb.leveldb"
    idb_github.mkdir(parents=True, exist_ok=True)
    (idb_github / "000001.ldb").write_bytes(b"CHROME-GITHUB-IDB")
    create_chrome_cookie_db(chrome_root / "Default/Network/Cookies", [
        (".github.com", "gh_sess", b"\x01\x02"),
        (".claude.ai", "sessionKey", b"\xaa\xbb"),
    ])
    create_chrome_cookie_db(chrome_root / "Profile 2/Network/Cookies", [
        (".google.com", "SID", b"\x03\x04"),
        ("api.anthropic.com", "cf_clearance", b"\xcc\xdd"),
        (".claude.ai", "ant_sid", b"\xee\xff"),
    ])
    return proj_cwd


def test_1_process_and_vm_exclusions():
    # Windows process exclusions & matches
    assert srv._is_excluded_claude_cmdline(r"C:\Users\admin\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude-NativeHost\18.35363.2\chrome-native-host.exe") is True
    assert srv._is_excluded_claude_cmdline("chrome-native-host.exe --parent-window=0") is True
    assert srv._is_excluded_claude_cmdline(r"C:\Program Files\ClaudeHostAccountManager\ClaudeHostAccountManager.exe") is True
    assert srv._is_claude_process(r"C:\Users\admin\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude-NativeHost\18.35363.2\chrome-native-host.exe", "chrome-native-host.exe") is False
    assert srv._is_claude_process("cowork-svc.exe", "cowork-svc.exe") is False
    assert srv._is_claude_process(r"C:\Program Files\WindowsApps\Claude_18.35363.2.0_x64__pzs8sxrjxfjjc\app\Claude.exe", "claude.exe") is True
    assert srv._is_claude_process(r"C:\Users\admin\AppData\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\2.1.335\claude.exe", "claude.exe") is True
    assert srv._is_claude_process(r"C:\Users\admin\AppData\Local\AnthropicClaude\app-1.0\Claude.exe", "Claude.exe") is True

    # VM connection exclusion
    assert srv._is_vm_connection({"chains": ["Node-A", "VM 保护出口", "VM Claude 门禁"], "metadata": {}}) is True
    assert srv._is_vm_connection({"chains": ["Node-A"], "metadata": {"inboundName": "vm-isolated-7895", "inboundPort": "7895"}}) is True
    assert srv._is_vm_connection({"chains": ["Node-A", "Claude-Chrome 保护出口", "宿主机 Claude 门禁"], "metadata": {"inboundPort": "7890"}}) is False

    # Anthropic CIDR checks
    assert srv.is_anthropic_ip("160.79.104.10") is True
    assert srv.is_anthropic_ip("160.79.105.200") is True
    assert srv.is_anthropic_ip("198.18.1.7") is True
    assert srv.is_anthropic_ip("198.18.128.7") is False
    assert srv.is_anthropic_ip("203.0.113.10") is False
    print("[PASS] Test 1: Windows process detection, chrome-native-host exclusion, VM isolation, Anthropic CIDR")


def test_2_init_and_legacy_residue_trim(proj_cwd: Path):
    st0 = srv.build_full_state(force_probe=True)
    assert st0["initialized"] is False
    assert st0["platform"] == "windows"
    assert st0["claudeInstallKind"] == "msix-claude-data"
    assert st0["residuePreview"]["extraSessionAccounts"] == 2
    assert st0["residuePreview"]["extraUsageOrgs"] == 1
    assert st0["residuePreview"]["extraDesktopConfigKeys"] >= 5
    assert st0["residuePreview"]["extraPresetAccounts"] == 2
    assert st0["chromeExt"]["claudeCookieCount"] == 3
    assert len(st0["chromeExt"]["profilesDetail"]) == 2

    res = srv.api_init_vault({
        "slot1Name": "主力A",
        "slot1IP": "203.0.113.10",
        "slot2Name": "备用B",
        "slot2IP": "198.51.100.20",
    })
    assert res["ok"] is True
    ts = res["trimSummary"]
    assert ts["usageSamplesRemoved"] == 1
    assert ts["configKeysRemoved"] == 2
    assert ts["desktopConfigKeysRemoved"] >= 5
    assert ts["presetAccountsRemoved"] == 2
    assert ts["legacySessionsArchived"] == 2

    presets_after = json.loads(srv.CCD_PRESETS_JSON.read_text(encoding="utf-8"))
    assert list(presets_after["byAccount"].keys()) == ["acct-1111-1111-1111-111111111111"]

    cdc = json.loads(srv.DESKTOP_CFG_JSON.read_text(encoding="utf-8"))
    assert cdc["mcpServers"]["my-mcp"]["command"] == "node"
    assert cdc["preferences"]["keptLaunchLatchedOrganization"] == "org-1111-1111-1111-111111111111"
    assert list(cdc["preferences"]["bypassPermissionsGateByAccount"].keys()) == ["acct-1111-1111-1111-111111111111"]
    assert "ultrathinkAvailable.claude-opus-5-5.00000000-0000-4000-8000-000000000001" not in cdc["preferences"]["epitaxyPrefs"]
    assert cdc["preferences"]["epitaxyPrefs"]["epitaxy-files-tree-width"] == 640

    # Verify backups exist in .claude-account-vault/trash-backup/
    trash_dirs = list(srv.TRASH_BACKUP_ROOT.glob("host-claude-org-trim-*"))
    assert len(trash_dirs) == 1
    assert (trash_dirs[0] / "claude_desktop_config.json.before").is_file()
    print("[PASS] Test 2: Init + multi-account residue trimming + trash-backup")


def test_3_atomic_switch_isolation_and_sync(proj_cwd: Path):
    res = srv.api_switch_slot({"targetSlot": "slot2", "force": True, "syncChromeExt": True})
    assert res["ok"] is True and res["blocked"] is False and res["isFreshSlot"] is True
    assert srv.MOCK_CLASH_STATE["selector"] == "Fixed-Node-B"
    assert srv.MOCK_CLASH_STATE["gate"] == "Claude-Chrome 保护出口"
    assert srv.MOCK_CLASH_STATE["ip"] == "198.51.100.20"

    # Fresh slot2 MUST NOT contain slot1 identity files
    assert not (srv.APP_SUPPORT / "ant-did").exists()
    assert not (srv.APP_SUPPORT / "Local State").exists()
    assert not (srv.APP_SUPPORT / "Network/Cookies").exists()
    assert not (srv.APP_SUPPORT / "config.json").exists()
    assert not srv.CCD_PRESETS_JSON.exists()
    assert not (TMP_ROOT / ".mock-wincred.json").exists()
    # Shared items MUST remain
    assert (srv.APP_SUPPORT / "claude-code/claude.exe").read_text() == "shared-bin"
    # Fresh slot2 claude_desktop_config.json has mcpServers & ZERO slot1 UUIDs
    cdc2 = json.loads(srv.DESKTOP_CFG_JSON.read_text(encoding="utf-8"))
    assert cdc2["mcpServers"]["my-mcp"]["command"] == "node"
    assert "acct-1111" not in json.dumps(cdc2)
    # Fresh slot2 ~/.claude.json has clean project trusts & ZERO machineID/lastCost
    cli2 = json.loads(srv.CLI_JSON.read_text(encoding="utf-8"))
    assert "machineID" not in cli2
    assert cli2["projects"][str(proj_cwd)]["allowedTools"] == ["Bash", "Read"]
    assert "lastCost" not in cli2["projects"][str(proj_cwd)]
    # logs\chrome-native-host.log stays live, main.log moved to slot1 vault!
    assert (srv.APP_SUPPORT / "logs/chrome-native-host.log").read_text() == "persistent-bridge-log"
    assert not (srv.APP_SUPPORT / "logs/main.log").exists()
    assert (srv.VAULT_ROOT / "slots/slot1/app_support/logs/main.log").read_text() == "slot1-main-log"
    # Chrome User Data\Local State MUST remain completely untouched!
    chrome_root = srv.CHROME_USER_DATA
    assert json.loads((chrome_root / "Local State").read_text())["os_crypt"]["app_bound_encrypted_key"] == "KEEP-UNTOUCHED"
    assert read_cookie_hosts(chrome_root / "Default/Network/Cookies") == [".github.com"]
    assert read_cookie_hosts(chrome_root / "Profile 2/Network/Cookies") == [".google.com"]
    assert not (chrome_root / "Default/Local Extension Settings" / srv.CLAUDE_EXT_ID).exists()
    assert not (chrome_root / "Default/Managed Extension Settings" / srv.CLAUDE_EXT_ID).exists()
    assert not (chrome_root / "Default/IndexedDB/https_claude.ai_0.indexeddb.leveldb").exists()
    assert (chrome_root / "Default/IndexedDB/https_github.com_0.indexeddb.leveldb/000001.ldb").read_bytes() == b"CHROME-GITHUB-IDB"

    # Simulate slot2 logging in and manual session sync
    (srv.APP_SUPPORT / "ant-did").write_text("DID-SLOT-2", encoding="utf-8")
    (srv.APP_SUPPORT / "Network").mkdir(exist_ok=True)
    (srv.APP_SUPPORT / "Network/Cookies").write_bytes(b"COOKIES-SLOT-2")
    (srv.APP_SUPPORT / "config.json").write_text(json.dumps({"lastKnownAccountUuid": "acct-2222-2222-2222-222222222222"}), encoding="utf-8")
    s2 = srv.SESS_ROOT / "acct-2222-2222-2222-222222222222/org-2222-2222-2222-222222222222"
    s2.mkdir(parents=True, exist_ok=True)
    meta = srv.read_json_safe(srv.VAULT_META)
    sync_r = srv.sync_sessions_into_live_slot(meta)
    assert sync_r["ready"] is True and len(sync_r["synced"]) == 1
    synced_doc = json.loads((s2 / "local_sess1.json").read_text(encoding="utf-8"))
    assert "bridgeSessionIds" not in synced_doc and "error" not in synced_doc and synced_doc["startedFromEnvironmentId"] is None

    # Verify default syncSessionsOnSwitch=False does NOT auto-import slot2 session when switching back to slot1
    (s2 / "local_slot2_only.json").write_text(json.dumps({
        "sessionId": "local_slot2_only",
        "cliSessionId": "cli-sess-1",
        "title": "Slot2 Private Task",
        "cwd": str(proj_cwd),
        "lastActivityAt": int(time.time() * 1000) + 5000,
    }), encoding="utf-8")

    res2 = srv.api_switch_slot({"targetSlot": "slot1", "force": True, "syncChromeExt": True})
    assert res2["ok"] is True and res2["blocked"] is False and res2["isFreshSlot"] is False
    assert any("跳过自动同步历史会话" in s["step"] for s in res2["steps"])
    s1_org = srv.SESS_ROOT / "acct-1111-1111-1111-111111111111/org-1111-1111-1111-111111111111"
    assert not (s1_org / "local_slot2_only.json").exists(), "Auto session sync MUST be disabled by default!"
    assert (srv.APP_SUPPORT / "ant-did").read_text() == "DID-SLOT-1"
    assert (srv.APP_SUPPORT / "Local State").read_text() == '{"os_crypt":{"encrypted_key":"SLOT1"}}'
    assert (srv.APP_SUPPORT / "Network/Cookies").read_bytes() == b"COOKIES-SLOT-1"
    assert (srv.APP_SUPPORT / "logs/main.log").read_text() == "slot1-main-log"
    assert (TMP_ROOT / ".mock-wincred.json").is_file()
    assert ".claude.ai" in read_cookie_hosts(chrome_root / "Default/Network/Cookies")
    assert ".github.com" in read_cookie_hosts(chrome_root / "Default/Network/Cookies")
    assert "api.anthropic.com" in read_cookie_hosts(chrome_root / "Profile 2/Network/Cookies")
    assert ".google.com" in read_cookie_hosts(chrome_root / "Profile 2/Network/Cookies")
    assert (chrome_root / "Default/Local Extension Settings" / srv.CLAUDE_EXT_ID / "000001.ldb").read_bytes() == b"EXT-SLOT-1"
    assert (chrome_root / "Default/Managed Extension Settings" / srv.CLAUDE_EXT_ID / "000003.log").read_bytes() == b"MGD-SLOT-1"
    assert (chrome_root / "Default/IndexedDB/https_claude.ai_0.indexeddb.leveldb/000001.ldb").read_bytes() == b"CHROME-CLAUDE-IDB-1"
    assert (chrome_root / "Default/IndexedDB/https_github.com_0.indexeddb.leveldb/000001.ldb").read_bytes() == b"CHROME-GITHUB-IDB"
    print("[PASS] Test 3: Atomic slot1<->slot2 swap, default no-session-import, DPAPI Local State safe, Chrome multi-profile cookies/IDB/ext, WinCred")


def test_4_fail_closed_and_rollback():
    # 4a. Busy protection
    os.environ["CLAUDE_HOST_MGR_MOCK_BUSY"] = "1"
    r_busy = srv.api_switch_slot({"targetSlot": "slot2", "force": False})
    assert r_busy["ok"] is False and r_busy["needsConfirm"] is True
    os.environ.pop("CLAUDE_HOST_MGR_MOCK_BUSY", None)

    # 4b. Chrome running with syncChromeExt=True and force=False -> needsConfirm
    os.environ["CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING"] = "1"
    r_ch = srv.api_switch_slot({"targetSlot": "slot2", "force": False, "syncChromeExt": True})
    assert r_ch["ok"] is False and r_ch["needsConfirm"] is True
    os.environ.pop("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING", None)

    # 4c. Locked Chrome Cookies file -> MUST abort BEFORE touching SQLite or vault!
    os.environ["CLAUDE_HOST_MGR_MOCK_COOKIE_LOCKED"] = "1"
    try:
        try:
            srv.api_switch_slot({"targetSlot": "slot2", "force": True, "syncChromeExt": True})
            assert False, "Expected RuntimeError on locked Chrome Cookies"
        except RuntimeError as e:
            assert "SQLite" in str(e) or "锁定" in str(e)
            assert (srv.APP_SUPPORT / "ant-did").read_text() == "DID-SLOT-1"
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_COOKIE_LOCKED", None)

    # 4d. Stubborn Claude process -> MUST abort while keeping REJECT gate locked!
    os.environ["CLAUDE_HOST_MGR_MOCK_STUBBORN_CLAUDE"] = "1"
    try:
        srv.api_switch_slot({"targetSlot": "slot2", "force": True})
        assert False, "Expected RuntimeError on stubborn Claude process"
    except RuntimeError:
        assert srv.MOCK_CLASH_STATE["gate"] == "REJECT"
        assert (srv.APP_SUPPORT / "ant-did").read_text() == "DID-SLOT-1"
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_STUBBORN_CLAUDE", None)

    # 4e. Mid-swap disk exception -> MUST rollback slot1 intact!
    orig_restore = srv.restore_slot_from_disk
    called = {"n": 0}
    def flaky_restore(slot_dir, is_fresh_slot, include_chrome_ext=False):
        called["n"] += 1
        if called["n"] == 1:
            raise OSError("Simulated disk full mid-swap")
        return orig_restore(slot_dir, is_fresh_slot, include_chrome_ext)

    srv.restore_slot_from_disk = flaky_restore
    try:
        try:
            srv.api_switch_slot({"targetSlot": "slot2", "force": True})
            assert False, "Expected OSError"
        except OSError:
            pass
        assert (srv.APP_SUPPORT / "ant-did").read_text() == "DID-SLOT-1"
        assert srv.read_json_safe(srv.VAULT_META)["activeSlot"] == "slot1"
        assert not srv.TX_FILE.exists()
    finally:
        srv.restore_slot_from_disk = orig_restore

    # 4f. IP mismatch / CN / IPv6 leak -> MUST block!
    os.environ["CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE"] = "9.9.9.9"
    try:
        r_bad = srv.api_switch_slot({"targetSlot": "slot2", "force": True})
        assert r_bad["ok"] is False and r_bad["blocked"] is True
        assert srv.MOCK_CLASH_STATE["gate"] == "REJECT"
        r_launch = srv.api_safe_launch_claude()
        assert r_launch["ok"] is False and r_launch["blocked"] is True
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE", None)

    os.environ["CLAUDE_HOST_MGR_MOCK_LOC"] = "CN"
    r_cn = srv.api_safe_launch_claude()
    assert r_cn["ok"] is False and r_cn["blocked"] is True and srv.MOCK_CLASH_STATE["gate"] == "REJECT"
    os.environ["CLAUDE_HOST_MGR_MOCK_LOC"] = "US"

    os.environ["CLAUDE_HOST_MGR_MOCK_IPV6"] = "240e::1234"
    r_v6 = srv.api_safe_launch_claude()
    assert r_v6["ok"] is False and r_v6["blocked"] is True and srv.MOCK_CLASH_STATE["gate"] == "REJECT"
    os.environ["CLAUDE_HOST_MGR_MOCK_IPV6"] = ""

    r_ok = srv.api_gate_unlock(auto_switch=True)
    assert r_ok["ok"] is True and srv.MOCK_CLASH_STATE["gate"] == "Claude-Chrome 保护出口"

    # 4g. Transient timeout auto-recovery vs real IP mismatch staying blocked
    orig_mock_ip = srv.MOCK_CLASH_STATE["ip"]
    srv.MOCK_CLASH_STATE["ip"] = ""
    try:
        g_to = srv.sync_guard_runtime(force_probe=True, allow_auto_unlock=False)
        assert g_to["gateState"] == "BLOCKED" and "超时" in g_to["blockReason"]
        assert srv.load_guard_persisted()["lastBlockType"] == "timeout"
    finally:
        srv.MOCK_CLASH_STATE["ip"] = orig_mock_ip
    g_rec = srv.sync_guard_runtime(force_probe=True, allow_auto_unlock=False)
    assert g_rec["gateState"] == "ALLOW" and g_rec["blockReason"] == ""

    os.environ["CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE"] = "9.9.9.9"
    try:
        g_mm = srv.sync_guard_runtime(force_probe=True, allow_auto_unlock=False)
        assert g_mm["gateState"] == "BLOCKED" and srv.load_guard_persisted()["lastBlockType"] == "mismatch"
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE", None)
    g_still = srv.sync_guard_runtime(force_probe=True, allow_auto_unlock=False)
    assert g_still["gateState"] == "BLOCKED" and "9.9.9.9" in g_still["blockReason"]
    r_ok2 = srv.api_gate_unlock(auto_switch=False)
    assert r_ok2["ok"] is True

    # 4h. Regression (e939982): selector drift caught by _guard_monitor_step MUST fire notify_windows + increment
    #     blockedEvents even though _guard_monitor_step preemptively locks REJECT before re-probing!
    notified = []
    orig_notify = srv.notify_windows
    srv.notify_windows = lambda title, msg, **kw: notified.append((title, msg))
    try:
        lc, lpt, lqt = srv._guard_monitor_step("", 0.0, time.time())
        assert srv.MOCK_CLASH_STATE["gate"] == "Claude-Chrome 保护出口"
        before_events = srv.load_guard_persisted()["blockedEvents"]

        # Simulate external/UI selector drift onto wrong node (203.0.113.10 instead of slot2's 198.51.100.20)
        srv.MOCK_CLASH_STATE["selector"] = "Fixed-Node-A"
        srv.MOCK_CLASH_STATE["ip"] = "203.0.113.10"
        lc, lpt, lqt = srv._guard_monitor_step(lc, lpt, lqt)
        assert srv.MOCK_CLASH_STATE["gate"] == "REJECT", "Drift must lock gate to REJECT"
        assert srv.load_guard_persisted()["blockedEvents"] == before_events + 1, "blockedEvents must increment on drift"
        assert len(notified) == 1 and "⛔" in notified[0][0] and "203.0.113.10" in notified[0][1], f"Missing drift alert: {notified}"

        # Next tick while still drifted MUST NOT spam duplicate alerts
        lc, lpt, lqt = srv._guard_monitor_step(lc, lpt, lqt)
        assert len(notified) == 1, f"Unexpected duplicate alert: {notified}"

        # Switching selector back to matching node auto-unlocks and sends recovery notification
        srv.MOCK_CLASH_STATE["selector"] = "Fixed-Node-B"
        srv.MOCK_CLASH_STATE["ip"] = "198.51.100.20"
        lc, lpt, lqt = srv._guard_monitor_step(lc, lpt, lqt)
        assert srv.MOCK_CLASH_STATE["gate"] == "Claude-Chrome 保护出口", "Returning to bound node should auto-unlock"
        assert len(notified) == 2 and "✅" in notified[1][0] and "198.51.100.20" in notified[1][1], f"Missing recovery alert: {notified}"
    finally:
        srv.notify_windows = orig_notify

    # 4i. Fail-Closed (351639b): syncChromeExt=True + inaccessible Chrome dir MUST abort before touching vault/Clash!
    orig_can_access = srv._can_access_chrome_dir
    srv._can_access_chrome_dir = lambda: False
    try:
        before_slot = srv.read_json_safe(srv.VAULT_META)["activeSlot"]
        before_sel = srv.MOCK_CLASH_STATE["selector"]
        try:
            srv.api_switch_slot({"targetSlot": "slot1", "force": True, "syncChromeExt": True})
            assert False, "Expected RuntimeError when Chrome dir inaccessible and syncChromeExt=True"
        except RuntimeError as exc:
            assert "Chrome 数据目录" in str(exc), str(exc)
        assert srv.read_json_safe(srv.VAULT_META)["activeSlot"] == before_slot
        assert srv.MOCK_CLASH_STATE["selector"] == before_sel
    finally:
        srv._can_access_chrome_dir = orig_can_access

    # 4j. Fail-Closed (351639b): syncChromeExt=True + chrome.exe still alive after quit MUST abort before vault/Clash!
    os.environ["CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING"] = "1"
    orig_quit_chrome = srv.quit_chrome_cleanly
    srv.quit_chrome_cleanly = lambda: False
    try:
        before_slot = srv.read_json_safe(srv.VAULT_META)["activeSlot"]
        before_sel = srv.MOCK_CLASH_STATE["selector"]
        try:
            srv.api_switch_slot({"targetSlot": "slot1", "force": True, "syncChromeExt": True})
            assert False, "Expected RuntimeError when chrome.exe still running after quit"
        except RuntimeError as exc:
            assert "chrome.exe 仍在运行" in str(exc), str(exc)
        assert srv.read_json_safe(srv.VAULT_META)["activeSlot"] == before_slot
        assert srv.MOCK_CLASH_STATE["selector"] == before_sel
    finally:
        srv.quit_chrome_cleanly = orig_quit_chrome
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING", None)

    # 4k. api_realign_chrome_slot Fail-Closed: rejects when Chrome running OR Network\Cookies locked!
    os.environ["CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING"] = "1"
    try:
        try:
            srv.api_realign_chrome_slot({"saveCurrentToSlot": "slot1", "restoreFromSlot": "slot2"})
            assert False, "Expected RuntimeError while Chrome running"
        except RuntimeError as exc:
            assert "Chrome 仍在运行" in str(exc), str(exc)
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING", None)

    os.environ["CLAUDE_HOST_MGR_MOCK_COOKIE_LOCKED"] = "1"
    try:
        try:
            srv.api_realign_chrome_slot({"saveCurrentToSlot": "slot1", "restoreFromSlot": "slot2"})
            assert False, "Expected RuntimeError while Network\\Cookies locked"
        except RuntimeError as exc:
            assert "占用锁定" in str(exc), str(exc)
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_COOKIE_LOCKED", None)

    # 4l. POST /api/chrome/realign: archives stale Chrome Claude cookies/ext into slot1 & restores slot2, preserving GitHub cookies!
    prof_def = srv.CHROME_USER_DATA / "Default"
    con = sqlite3.connect(str(prof_def / "Network/Cookies"))
    with con:
        con.execute("INSERT OR REPLACE INTO cookies (host_key, name, encrypted_value) VALUES ('.claude.ai', 'sessionKey', ?)", (b"STALE_WIN_S1",))
        con.execute("INSERT OR REPLACE INTO cookies (host_key, name, encrypted_value) VALUES ('.github.com', 'gh_keep', ?)", (b"GH_STAY",))
    con.close()
    httpd_re = srv.ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    port_re = httpd_re.server_address[1]
    threading.Thread(target=httpd_re.serve_forever, daemon=True).start()
    opener_re = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        req_re = urllib.request.Request(
            f"http://127.0.0.1:{port_re}/api/chrome/realign",
            data=json.dumps({"saveCurrentToSlot": "slot1", "restoreFromSlot": "slot2"}).encode("utf-8"),
            headers={"X-App-Token": srv.APP_TOKEN, "Content-Type": "application/json"},
            method="POST",
        )
        res_align = json.loads(opener_re.open(req_re, timeout=3).read())
        assert res_align["ok"] is True and res_align["savedTo"] == "slot1" and res_align["restoredFrom"] == "slot2", res_align
    finally:
        httpd_re.shutdown()
        httpd_re.server_close()

    saved_s1_ck = srv.read_json_safe(srv.VAULT_ROOT / "slots/slot1/chrome_ext/Default/network-cookies.json")
    assert saved_s1_ck and any(bytes.fromhex(r[2]["__b64__"]) == b"STALE_WIN_S1" for r in saved_s1_ck["rows"]), saved_s1_ck
    con = sqlite3.connect(str(prof_def / "Network/Cookies"))
    cur_rows = con.execute("SELECT host_key, name, encrypted_value FROM cookies").fetchall()
    con.close()
    assert any(h == ".github.com" and v == b"GH_STAY" for h, _, v in cur_rows), f"Non-Claude cookie lost: {cur_rows}"
    assert not any(h == ".claude.ai" and v == b"STALE_WIN_S1" for h, _, v in cur_rows), f"Stale Claude cookie remained: {cur_rows}"

    # 4m. Pure-timeout 2.5s x 2 debounce + 0-delay wrong-IP block + rotating server.log audit trail (ccb81d0)
    notified_m = []
    orig_notify_m = srv.notify_windows
    orig_probe_m = srv.probe_host_claude_egress
    srv.notify_windows = lambda title, msg, **kw: notified_m.append((title, msg))
    try:
        # Clean initial ALLOW state on slot2 (198.51.100.20)
        srv.MOCK_CLASH_STATE["selector"] = "Fixed-Node-B"
        srv.MOCK_CLASH_STATE["ip"] = "198.51.100.20"
        srv.MOCK_CLASH_STATE["gate"] = "Claude-Chrome 保护出口"
        lc0, _, lqt0 = srv._guard_monitor_step("", 0.0, time.time())
        events_before = srv.load_guard_persisted()["blockedEvents"]

        # Sub-case 1: Transient timeout on 1st probe, recovers on 2nd probe -> NO REJECT, NO alert, logged RETRY + RECOVERED
        seq1 = iter([
            {"ip": "", "loc": "", "colo": "", "ipv6Blocked": True, "ipv6": "", "ts": time.time()},
            {"ip": "198.51.100.20", "loc": "US", "colo": "MOCK", "ipv6Blocked": True, "ipv6": "", "ts": time.time()},
        ])
        calls1 = [0]
        def fake_probe_1(force=False):
            if force:
                calls1[0] += 1
                res = next(seq1)
                srv.LAST_EGRESS_PROBE.update(res)
                return dict(res)
            return dict(srv.LAST_EGRESS_PROBE)
        srv.probe_host_claude_egress = fake_probe_1
        srv._guard_monitor_step(lc0, time.time() - 60.0, lqt0)
        assert calls1[0] == 2, f"Expected 2 probe calls (initial + 1 retry), got {calls1[0]}"
        assert srv.MOCK_CLASH_STATE["gate"] == "Claude-Chrome 保护出口", "Transient blip should NOT trip REJECT"
        assert len(notified_m) == 0, f"Transient blip should NOT fire notification: {notified_m}"
        assert srv.load_guard_persisted()["blockedEvents"] == events_before

        # Sub-case 2: Persistent timeout (all 3 probes fail: initial + 2 retries) -> trips REJECT + fires alert + logs GATE_BLOCK
        calls2 = [0]
        def fake_probe_2(force=False):
            if force:
                calls2[0] += 1
                res = {"ip": "", "loc": "", "colo": "", "ipv6Blocked": True, "ipv6": "", "ts": time.time()}
                srv.LAST_EGRESS_PROBE.update(res)
                return dict(res)
            return dict(srv.LAST_EGRESS_PROBE)
        srv.probe_host_claude_egress = fake_probe_2
        srv._guard_monitor_step(lc0, time.time() - 60.0, lqt0)
        assert calls2[0] == 3, f"Expected 3 probe calls (initial + 2 retries), got {calls2[0]}"
        assert srv.MOCK_CLASH_STATE["gate"] == "REJECT", "Persistent timeout MUST trip REJECT"
        assert len(notified_m) == 1 and "⛔" in notified_m[0][0], f"Expected timeout block alert, got {notified_m}"
        assert srv.load_guard_persisted()["blockedEvents"] == events_before + 1

        # Sub-case 3: Real wrong IP (not timeout) -> 0 extra retries, immediate REJECT + alert!
        srv.MOCK_CLASH_STATE["gate"] = "Claude-Chrome 保护出口"
        srv.save_guard_persisted(False, events_before + 1, "", "")
        calls3 = [0]
        def fake_probe_3(force=False):
            if force:
                calls3[0] += 1
                res = {"ip": "9.9.9.9", "loc": "US", "colo": "MOCK", "ipv6Blocked": True, "ipv6": "", "ts": time.time()}
                srv.LAST_EGRESS_PROBE.update(res)
                return dict(res)
            return dict(srv.LAST_EGRESS_PROBE)
        srv.probe_host_claude_egress = fake_probe_3
        srv._guard_monitor_step(lc0, time.time() - 60.0, lqt0)
        assert calls3[0] == 1, f"Real wrong IP must NOT wait for timeout retries, got {calls3[0]} calls"
        assert srv.MOCK_CLASH_STATE["gate"] == "REJECT"
        assert len(notified_m) == 2 and "9.9.9.9" in notified_m[1][1], notified_m

        # Verify persistent audit log contents & 2 MiB x 3 rotation
        log_txt = srv.AUDIT_LOG_FILE.read_text(encoding="utf-8")
        for tok in ("PROBE_TIMEOUT_RETRY", "PROBE_TIMEOUT_RECOVERED", "GATE_BLOCK", "CHROME_REALIGN"):
            assert tok in log_txt, f"Missing {tok} in audit log:\n{log_txt}"
        orig_max_b = srv.AUDIT_LOG_MAX_BYTES
        srv.AUDIT_LOG_MAX_BYTES = 120
        try:
            for i in range(6):
                srv.audit_log("ROTATE_TEST", f"entry={i} payload={'x' * 50}")
            assert (srv.AUDIT_LOG_DIR / "server.log.1").is_file(), "Expected rotated server.log.1"
        finally:
            srv.AUDIT_LOG_MAX_BYTES = orig_max_b
    finally:
        srv.notify_windows = orig_notify_m
        srv.probe_host_claude_egress = orig_probe_m
        srv.MOCK_CLASH_STATE["gate"] = "Claude-Chrome 保护出口"
        srv.save_guard_persisted(False, srv.load_guard_persisted()["blockedEvents"], "", "")
    print("[PASS] Test 4: Busy guard, Chrome dir/quit/lock fail-closed, stubborn-Claude fail-closed, mid-swap rollback, IP/CN/IPv6 block, selector-drift alert, /api/chrome/realign, timeout debounce & rotating audit log")


def test_5_quota_parser_and_edge_cases():
    now_dt = datetime.datetime(2026, 11, 29, 23, 0, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=8)))
    p1 = srv.parse_claude_ui_texts(["5-hour limit", "41% · Resets 4h", "Weekly · all models", "38% · Resets 5d"], now_dt=now_dt)
    assert p1["fh"]["pct"] == 41.0 and p1["fh"]["resetsAt"] == int((now_dt + datetime.timedelta(hours=4)).timestamp())
    assert p1["sd"]["pct"] == 38.0 and p1["sd"]["resetsAt"] == int((now_dt + datetime.timedelta(days=5)).timestamp())

    p2 = srv.parse_claude_ui_texts(["Current session", "88% used", "Resets at 10:40 AM", "All models", "12% used", "Resets Thu 10:00 AM"], now_dt=now_dt)
    assert p2["fh"]["pct"] == 88.0 and "resetsAt" not in p2["fh"]
    assert p2["sd"]["pct"] == 12.0 and p2["sd"]["resetsAt"] > int(now_dt.timestamp())

    p2b = srv.parse_claude_ui_texts(["Current session", "88% used", "Resets at 2:40 AM", "All models", "12% used", "Resets Thu 10:00 AM"], now_dt=now_dt)
    assert p2b["fh"]["pct"] == 88.0 and p2b["fh"]["resetsAt"] == int((now_dt + datetime.timedelta(hours=3, minutes=40)).timestamp())

    p2c = srv.parse_claude_ui_texts(["5-hour limit", "8%", "11:00"], now_dt=now_dt)
    assert p2c["fh"]["pct"] == 8.0 and "resetsAt" not in p2c["fh"]

    p3 = srv.parse_claude_ui_texts(["当前会话 72% 2小时34分后重置", "每周所有模型 96% 周二 11:00"], now_dt=now_dt)
    assert p3["fh"]["pct"] == 72.0 and p3["fh"]["resetsAt"] == int((now_dt + datetime.timedelta(hours=2, minutes=34)).timestamp())
    assert p3["sd"]["pct"] == 96.0 and p3["sd"]["resetsAt"] > int(now_dt.timestamp())

    p4 = srv.parse_claude_ui_texts(["5-hour limit 100% Resets under a minute"], now_dt=now_dt)
    assert p4["fh"]["pct"] == 100.0 and p4["fh"]["resetsAt"] == int((now_dt + datetime.timedelta(seconds=60)).timestamp())

    meta = srv.read_json_safe(srv.VAULT_META)
    q1 = srv.collect_slot_quota("slot1", meta["slots"]["slot1"], is_active=False)
    assert q1["sdPct"] == 89.0 and q1["sdResetsAt"] is None

    future_rst = int(time.time()) + 3600
    meta["slots"]["slot1"]["manualQuota"] = {"fhResetsAt": future_rst, "fhPct": 0, "updatedAt": int(time.time())}
    srv.atomic_write_json(srv.VAULT_META, meta)
    q1_lim = srv.collect_slot_quota("slot1", meta["slots"]["slot1"], is_active=False)
    assert q1_lim["fhPct"] == 100.0

    past_rst = int(time.time()) - 120
    meta["slots"]["slot1"]["manualQuota"] = {"fhResetsAt": past_rst, "fhPct": 100, "updatedAt": int(time.time())}
    srv.atomic_write_json(srv.VAULT_META, meta)
    q1_rolled = srv.collect_slot_quota("slot1", meta["slots"]["slot1"], is_active=False)
    assert q1_rolled["fhRefreshed"] is True and q1_rolled["fhPct"] == 0.0
    meta["slots"]["slot1"]["manualQuota"] = {}
    srv.atomic_write_json(srv.VAULT_META, meta)

    orig_idb = srv.decode_indexeddb_resets
    now_sec = int(time.time())
    srv.decode_indexeddb_resets = lambda d, force=False: {
        "fh": {"resetsAt": now_sec - 3600, "pct": 95.0, "mtime": now_sec + 50},
        "sd": None,
    }
    try:
        srv._save_ui_quota_entry("acct-2222-2222-2222-222222222222", {"fh": {"pct": 41.0, "resetsAt": now_sec + 7200}})
        meta2 = srv.read_json_safe(srv.VAULT_META)
        q2 = srv.collect_slot_quota("slot2", meta2["slots"]["slot2"], is_active=True)
        assert q2["fhPct"] == 41.0 and q2["fhResetsAt"] == now_sec + 7200 and q2["fhSource"] == "claude_ui"
    finally:
        srv.decode_indexeddb_resets = orig_idb

    # Regression: stale quotaSnapshot resets_at MUST NOT zero out fresher plan-usage-history.json samples!
    orig_idb2 = srv.decode_indexeddb_resets
    orig_hist2 = srv.decode_plan_usage_history
    try:
        srv.decode_indexeddb_resets = lambda d, force=False: {"fh": None, "sd": None}
        # Case A: active slot with fresh 5h=5%, 7d=38% (30s ago) and stale 11d/7d-old quotaSnapshot resets
        old_fh_rst = now_sec - 11 * 86400
        old_sd_rst = now_sec - 7 * 86400 + 10800  # 7 days ago + 3h -> rolls to now + 3h
        srv.decode_plan_usage_history = lambda d, org="": {
            "org": "org-1111-1111-1111-111111111111",
            "fhPct": 5,
            "sdPct": 38,
            "sampleAt": now_sec - 30,
            "isStale": False,
        }
        stale_slot_cfg = {
            "name": "ActiveSlot",
            "initialized": True,
            "accountUuid": "acct-1111-1111-1111-111111111111",
            "quotaSnapshot": {
                "fhPct": 0.0,
                "fhResetsAt": old_fh_rst,
                "fhObservedAt": old_fh_rst - 3600,
                "fhSource": "indexeddb",
                "sdPct": 94.0,
                "sdResetsAt": old_sd_rst,
                "sdObservedAt": old_fh_rst - 3600,
                "sdSource": "indexeddb",
                "updatedAt": old_fh_rst - 3500,
            },
            "manualQuota": {},
        }
        q_fresh = srv.collect_slot_quota("slot1", stale_slot_cfg, is_active=False)
        assert q_fresh["fhPct"] == 5.0 and q_fresh["fhRefreshed"] is False and q_fresh["fhResetsAt"] is None, q_fresh
        assert q_fresh["fhSource"] == "usage_history", q_fresh
        assert q_fresh["sdPct"] == 38.0 and q_fresh["sdRefreshed"] is False and q_fresh["sdResetsAt"] == old_sd_rst + 7 * 86400, q_fresh
        assert q_fresh["sdSource"] == "usage_history", q_fresh

        # Case B: inactive slot whose usage_history sample is 8d old (before last weekly reset 3d ago) -> MUST zero both 5h and 7d
        srv.decode_plan_usage_history = lambda d, org="": {
            "org": "org-1111-1111-1111-111111111111",
            "fhPct": 25,
            "sdPct": 71,
            "sampleAt": now_sec - 8 * 86400,
            "isStale": True,
        }
        inactive_sd_rst = now_sec - 3 * 86400
        inactive_slot_cfg = {
            "name": "IdleSlot",
            "initialized": True,
            "accountUuid": "acct-1111-1111-1111-111111111111",
            "quotaSnapshot": {
                "fhPct": 25.0,
                "fhResetsAt": now_sec - 10 * 86400,
                "fhObservedAt": now_sec - 8 * 86400,
                "fhSource": "indexeddb",
                "sdPct": 71.0,
                "sdResetsAt": inactive_sd_rst,
                "sdObservedAt": now_sec - 8 * 86400,
                "sdSource": "indexeddb",
                "updatedAt": now_sec - 8 * 86400,
            },
            "manualQuota": {},
        }
        q_idle = srv.collect_slot_quota("slot1", inactive_slot_cfg, is_active=False)
        assert q_idle["fhPct"] == 0.0 and q_idle["fhRefreshed"] is True, q_idle
        assert q_idle["sdPct"] == 0.0 and q_idle["sdRefreshed"] is True and q_idle["sdResetsAt"] == inactive_sd_rst + 7 * 86400, q_idle

        # Case C: manual calibration predating current weekly cycle (pre-rolled sdResetsAt) -> MUST zero 7d
        srv.decode_plan_usage_history = lambda d, org="": {}
        manual_old_cfg = {
            "name": "ManualOldSlot",
            "initialized": True,
            "accountUuid": "acct-1111-1111-1111-111111111111",
            "quotaSnapshot": {},
            "manualQuota": {
                "sdPct": 60,
                "sdResetsAt": now_sec - 3 * 86400,
                "updatedAt": now_sec - 10 * 86400,
            },
        }
        q_man_old = srv.collect_slot_quota("slot1", manual_old_cfg, is_active=False)
        assert q_man_old["sdPct"] == 0.0 and q_man_old["sdRefreshed"] is True, q_man_old
    finally:
        srv.decode_indexeddb_resets = orig_idb2
        srv.decode_plan_usage_history = orig_hist2
    print("[PASS] Test 5: 0-network quota parser (Resets 4h/5d, Settings, Chinese units, 5h-limit override, expired IDB cap, fresh usage_history preservation)")


def test_6_http_server_csrf_and_add_slot():
    httpd = srv.ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    port = httpd.server_address[1]
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        for path in ("/", "/api/state"):
            try:
                opener.open(f"http://127.0.0.1:{port}{path}", timeout=3)
                assert False, f"Expected 403 on {path}"
            except urllib.error.HTTPError as e:
                assert e.code == 403

        html_raw = opener.open(f"http://127.0.0.1:{port}/?token={srv.APP_TOKEN}&mode=popover", timeout=3).read().decode("utf-8")
        assert "__APP_TOKEN__" not in html_raw and srv.APP_TOKEN in html_raw and "宿主机 Claude 账号管家" in html_raw

        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/state", headers={"X-App-Token": srv.APP_TOKEN})
        st = json.loads(opener.open(req, timeout=3).read())
        assert st["initialized"] is True and st["platform"] == "windows" and st["firewall"]["ok"] is True

        req_add = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/slot/add",
            data=json.dumps({"name": "宿主机号3", "boundIP": "192.0.2.30"}).encode(),
            headers={"X-App-Token": srv.APP_TOKEN, "Content-Type": "application/json"},
            method="POST",
        )
        r_add = json.loads(opener.open(req_add, timeout=3).read())
        assert r_add["ok"] is True and r_add["slotId"] == "slot3" and len(r_add["state"]["slotOrder"]) == 3

        # Same IP allowed!
        req_same = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/slot/add",
            data=json.dumps({"name": "同IP号4", "boundIP": "192.0.2.30"}).encode(),
            headers={"X-App-Token": srv.APP_TOKEN, "Content-Type": "application/json"},
            method="POST",
        )
        r_same = json.loads(opener.open(req_same, timeout=3).read())
        assert r_same["ok"] is True and r_same["slotId"] == "slot4" and r_same["state"]["slots"]["slot4"]["boundIP"] == "192.0.2.30"

        req_rst = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/slot/reset",
            data=json.dumps({"slotId": "slot1"}).encode(),
            headers={"X-App-Token": srv.APP_TOKEN, "Content-Type": "application/json"},
            method="POST",
        )
        r_rst = json.loads(opener.open(req_rst, timeout=3).read())
        assert r_rst["ok"] is True and Path(r_rst["trashDir"]).is_dir()
        assert (srv.APP_SUPPORT / "ant-did").read_text() == "DID-SLOT-2"
        assert (srv.CLAUDE_DIR / "CLAUDE.md").is_file()
    finally:
        httpd.shutdown()
        httpd.server_close()
    print("[PASS] Test 6: HTTP CSRF (403), HTML token injection, /api/state, multi-slot add (incl. same IP), safe reset")


def test_7_windows_msix_and_claude_data_detection():
    base = Path(tempfile.mkdtemp(prefix="claude-detect-"))
    try:
        lad, rad = base / "Local", base / "Roaming"
        # Case A: Classic %APPDATA%\Claude only
        (rad / "Claude").mkdir(parents=True)
        (rad / "Claude/config.json").write_text("{}", encoding="utf-8")
        p, k = srv.detect_claude_app_support(lad, rad)
        assert p == rad / "Claude" and k == "classic"

        # Case B: MSIX LocalCache active & newer than Classic
        msix_lc = lad / "Packages/Claude_abc/LocalCache/Roaming/Claude"
        msix_lc.mkdir(parents=True)
        time.sleep(0.02)
        (msix_lc / "config.json").write_text("{}", encoding="utf-8")
        (msix_lc / "Local State").write_text("{}", encoding="utf-8")
        p2, k2 = srv.detect_claude_app_support(lad, rad)
        assert p2 == msix_lc and k2 == "msix-localcache"

        # Case C: MSIX v18+ migrated to Claude-Data\claude_abc (leaving only .user-data-left in LocalCache)
        (msix_lc / "config.json").unlink()
        (msix_lc / "Local State").unlink()
        (msix_lc / ".user-data-left.claude_abc").write_text('{"v":1}', encoding="utf-8")
        cd = lad / "Claude-Data/claude_abc"
        cd.mkdir(parents=True)
        (cd / "config.json").write_text("{}", encoding="utf-8")
        (cd / "Local State").write_text("{}", encoding="utf-8")
        (cd / "ant-did").write_text("123", encoding="utf-8")
        p3, k3 = srv.detect_claude_app_support(lad, rad)
        assert p3 == cd and k3 == "msix-claude-data"
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print("[PASS] Test 7: Windows Claude Desktop 3-tier path auto-detection (Classic / MSIX LocalCache / MSIX Claude-Data)")


def test_8_windows_named_pipe_http_parser():
    # 8a. Content-Length response
    payload = '{"meta":true,"version":"v1.19.34"}'.encode("utf-8")
    raw1 = f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload
    st1, _, b1 = srv.parse_http_response_bytes(raw1)
    assert st1 == 200 and json.loads(b1)["version"] == "v1.19.34"

    # 8b. Multi-chunk Transfer-Encoding: chunked with UTF-8 Chinese proxy group names
    doc = json.dumps({"proxies": {"宿主机 Claude 门禁": {"now": "Claude-Chrome 保护出口", "all": ["Claude-Chrome 保护出口", "REJECT"]}}}, ensure_ascii=False).encode("utf-8")
    c1, c2 = doc[:25], doc[25:]
    raw2 = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\nTransfer-Encoding: chunked\r\n\r\n"
        + f"{len(c1):x};ext=1\r\n".encode("ascii") + c1 + b"\r\n"
        + f"{len(c2):X}\r\n".encode("ascii") + c2 + b"\r\n"
        + b"0\r\n\r\n"
    )
    st2, _, b2 = srv.parse_http_response_bytes(raw2)
    assert st2 == 200 and json.loads(b2)["proxies"]["宿主机 Claude 门禁"]["now"] == "Claude-Chrome 保护出口"

    # 8c. 204 No Content (Mihomo PUT /proxies response)
    st3, _, b3 = srv.parse_http_response_bytes(b"HTTP/1.1 204 No Content\r\n\r\n")
    assert st3 == 204 and b3 == ""
    print("[PASS] Test 8: Windows Named Pipe HTTP parser (Content-Length, multi-chunk UTF-8 chunked, 204 No Content)")


def test_9_windows_file_lock_retry():
    base = Path(tempfile.mkdtemp(prefix="claude-retry-"))
    try:
        src = base / "src.txt"
        dst = base / "dst.txt"
        src.write_text("hello", encoding="utf-8")
        orig_move = shutil.move
        attempts = {"n": 0}
        def flaky_move(a, b):
            attempts["n"] += 1
            if attempts["n"] < 3:
                err = PermissionError(13, "The process cannot access the file because it is being used by another process")
                err.winerror = 32
                raise err
            return orig_move(a, b)
        shutil.move = flaky_move
        try:
            srv.safe_move_with_retry(src, dst, retries=5, delay=0.01)
            assert attempts["n"] == 3 and dst.read_text(encoding="utf-8") == "hello" and not src.exists()
        finally:
            shutil.move = orig_move
    finally:
        shutil.rmtree(base, ignore_errors=True)
    print("[PASS] Test 9: Windows transient WinError 32 file-lock retry (safe_move_with_retry)")


def test_10_windows_firewall_registry_parser():
    good_rules = [
        "v2.30|Action=Block|Active=TRUE|Dir=Out|RA4=1.0.0.0-9.255.255.255|App=C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe|Name=[ClaudeGuard-AntiDirect] Block Public IPv4 - Chrome-1|EmbedCtxt=ClaudeGuard-AntiDirect|",
        "v2.30|Action=Block|Active=TRUE|Dir=Out|RA6=2000::/3|App=C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe|Name=[ClaudeGuard-AntiDirect] Block Public IPv6 - Chrome-1|EmbedCtxt=ClaudeGuard-AntiDirect|",
        "v2.30|Action=Block|Active=TRUE|Dir=Out|RA4=1.0.0.0-9.255.255.255|App=C:\\Program Files\\WindowsApps\\Claude_18.0\\app\\Claude.exe|Name=[ClaudeGuard-AntiDirect] Block Public IPv4 - Claude-2|EmbedCtxt=ClaudeGuard-AntiDirect|",
        "v2.30|Action=Block|Active=TRUE|Dir=Out|RA6=2000::/3|App=C:\\Program Files\\WindowsApps\\Claude_18.0\\app\\Claude.exe|Name=[ClaudeGuard-AntiDirect] Block Public IPv6 - Claude-2|EmbedCtxt=ClaudeGuard-AntiDirect|",
        "v2.30|Action=Allow|Active=TRUE|Dir=In|App=C:\\Program Files\\Clash Party\\resources\\sidecar\\mihomo.exe|Name=sing-tun (mihomo.exe)|",
    ]
    res_good = srv._parse_registry_fw_rules(good_rules)
    assert res_good["ruleCount"] == 4 and res_good["chromeBlockExternal"] is True and res_good["claudeBlockExternal"] is True and res_good["mihomoInboundAllow"] is True

    # Missing IPv6 rule for Claude -> claudeBlockExternal MUST be False!
    res_partial = srv._parse_registry_fw_rules(good_rules[:3])
    assert res_partial["chromeBlockExternal"] is True and res_partial["claudeBlockExternal"] is False and res_partial["mihomoInboundAllow"] is False
    print("[PASS] Test 10: Windows Firewall Registry audit parser (ClaudeGuard-AntiDirect + Mihomo inbound)")


def test_11_multi_route_same_ip_presets():
    orig_presets = list(srv.NODE_PRESETS)
    orig_by_ip = dict(srv.PRESET_BY_IP)
    orig_by_clash = dict(srv.PRESET_BY_CLASH)
    try:
        dual = [
            {"id": "us_relay", "ip": "198.51.100.10", "label": "US Relay [US/LAX]", "clashGroup": "US Relay", "paymentSafe": True},
            {"id": "us_direct", "ip": "198.51.100.10", "label": "US Direct [US/LAX]", "clashGroup": "US Direct", "paymentSafe": True},
        ]
        srv.NODE_PRESETS[:] = dual
        srv.PRESET_BY_IP.clear()
        for p in dual:
            if p["ip"] not in srv.PRESET_BY_IP:
                srv.PRESET_BY_IP[p["ip"]] = p
        srv.PRESET_BY_CLASH.clear()
        srv.PRESET_BY_CLASH.update({p["clashGroup"]: p for p in dual})

        # IP-only lookup defaults to first route (US Relay), while explicit clashGroup picks exact route
        assert srv._resolve_preset("198.51.100.10", None)["clashGroup"] == "US Relay"
        assert srv._resolve_preset("198.51.100.10", "US Direct")["clashGroup"] == "US Direct"
        assert srv._resolve_preset("198.51.100.10", "") is None

        # Verify HTTP /api/slot/update preserves explicit same-IP direct vs relay clashGroup
        httpd = srv.ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            for cg, lbl in [("US Direct", "US Direct [US/LAX]"), ("US Relay", "US Relay [US/LAX]")]:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/slot/update",
                    data=json.dumps({
                        "slotId": "slot2",
                        "name": "宿主机号2",
                        "boundIP": "198.51.100.10",
                        "boundClashGroup": cg,
                        "boundLabel": lbl,
                    }).encode("utf-8"),
                    headers={"X-App-Token": srv.APP_TOKEN, "Content-Type": "application/json"},
                    method="POST",
                )
                res = json.loads(opener.open(req, timeout=3).read())
                s2 = res["state"]["slots"]["slot2"]
                assert res["ok"] is True and s2["boundIP"] == "198.51.100.10" and s2["boundClashGroup"] == cg and s2["boundLabel"] == lbl
        finally:
            httpd.shutdown()
            httpd.server_close()
    finally:
        srv.NODE_PRESETS[:] = orig_presets
        srv.PRESET_BY_IP.clear()
        srv.PRESET_BY_IP.update(orig_by_ip)
        srv.PRESET_BY_CLASH.clear()
        srv.PRESET_BY_CLASH.update(orig_by_clash)
    print("[PASS] Test 11: Multi-route same-IP presets (relay + direct share one IP, exact clashGroup preserved)")


def main():
    try:
        proj_cwd = seed_realistic_windows_host_env()
        test_1_process_and_vm_exclusions()
        test_2_init_and_legacy_residue_trim(proj_cwd)
        test_3_atomic_switch_isolation_and_sync(proj_cwd)
        test_4_fail_closed_and_rollback()
        test_5_quota_parser_and_edge_cases()
        test_6_http_server_csrf_and_add_slot()
        test_7_windows_msix_and_claude_data_detection()
        test_8_windows_named_pipe_http_parser()
        test_9_windows_file_lock_retry()
        test_10_windows_firewall_registry_parser()
        test_11_multi_route_same_ip_presets()
        print("\nALL 11 COMPREHENSIVE WINDOWS ISOLATED TEST SUITES PASSED 100%!")
    finally:
        shutil.rmtree(TMP_ROOT, ignore_errors=True)


if __name__ == "__main__":
    main()
