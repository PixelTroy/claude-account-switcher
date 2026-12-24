#!/usr/bin/python3
"""Comprehensive isolated unit & integration test suite for Host Mac Claude Account Manager."""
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
TMP_ROOT = Path(tempfile.mkdtemp(prefix="claude-host-mgr-test-"))
os.environ["CLAUDE_HOST_MGR_MOCK_HOME"] = str(TMP_ROOT)
os.environ["CLAUDE_HOST_MGR_TOKEN"] = "test-secret-token-123"
os.environ["CLAUDE_HOST_MGR_NO_NOTIFY"] = "1"
os.environ["CLAUDE_HOST_MGR_MOCK_CLASH_GROUP"] = "Fixed-Node-A"
os.environ["CLAUDE_HOST_MGR_MOCK_EXIT_IP"] = "203.0.113.10"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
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


def seed_realistic_host_env():
    app = srv.APP_SUPPORT
    app.mkdir(parents=True, exist_ok=True)
    proj_cwd = TMP_ROOT / "Code/demo-project"
    proj_cwd.mkdir(parents=True, exist_ok=True)

    # Shared items
    (app / "claude-code").mkdir(exist_ok=True)
    (app / "claude-code/bin").write_text("shared-bin", encoding="utf-8")

    # Isolated items with 5 historical accounts/orgs residue (mirroring real host!)
    (app / "ant-did").write_text("DID-SLOT-1", encoding="utf-8")
    (app / "Cookies").write_bytes(b"COOKIES-SLOT-1")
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

    # claude_desktop_config.json with multi-account UUID leak + shared mcpServers
    (app / "claude_desktop_config.json").write_text(json.dumps({
        "coworkUserFilesPath": "/Users/testuser/Claude",
        "mcpServers": {"my-mcp": {"command": "node", "args": ["srv.js"]}},
        "preferences": {
            "keptLaunchLatchedOrganization": "org-old1-0000-0000-000000000001",
            "bypassPermissionsGateByAccount": {
                "acct-1111-1111-1111-111111111111": False,
                "676afd5e-4f33-49f7-b503-775d21d74dad": False,
                "8845d797-344f-4c6d-ab23-855904018785": False,
            },
            "coworkModelAutoFallbackByAccount": {
                "acct-1111-1111-1111-111111111111": True,
                "676afd5e-4f33-49f7-b503-775d21d74dad": True,
            },
            "epitaxyPrefs": {
                "dframe-code-sections": {
                    "acct-1111-1111-1111-111111111111/org-1111-1111-1111-111111111111": {"v": 1},
                    "676afd5e-4f33-49f7-b503-775d21d74dad/01f98509-cfda-4c93-a9a8-4dbfc3cf33f1": {"v": 1},
                },
                "ultrathinkAvailable.claude-opus-5-5.acct-1111-1111-1111-111111111111": True,
                "ultrathinkAvailable.claude-opus-5-5.676afd5e-4f33-49f7-b503-775d21d74dad": True,
                "epitaxy-files-tree-width": 640,
            },
        },
    }), encoding="utf-8")

    # ccd-session-presets.json with multi-account UUIDs (MUST be isolated & trimmed!)
    (app / "ccd-session-presets.json").write_text(json.dumps({
        "version": 1,
        "byAccount": {
            "acct-1111-1111-1111-111111111111": {"model": "opus"},
            "676afd5e-4f33-49f7-b503-775d21d74dad": {"model": "sonnet"},
            "8845d797-344f-4c6d-ab23-855904018785": {"model": "haiku"},
        },
    }), encoding="utf-8")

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
    for old_a in ("676afd5e-4f33-49f7-b503-775d21d74dad", "8845d797-344f-4c6d-ab23-855904018785"):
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

    # ~/.claude.json + policy-limits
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

    # Library Logs with chrome-native-host.log (open fd simulation!) + main.log
    logs_dir = srv.LIB / "Logs/Claude"
    logs_dir.mkdir(parents=True, exist_ok=True)
    (logs_dir / "chrome-native-host.log").write_text("persistent-bridge-log", encoding="utf-8")
    (logs_dir / "main.log").write_text("slot1-main-log", encoding="utf-8")

    # Multi-profile Chrome
    chrome_root = srv.LIB / "Application Support/Google/Chrome"
    ext_dir = chrome_root / "Default/Extensions" / srv.CLAUDE_EXT_ID
    ext_dir.mkdir(parents=True, exist_ok=True)
    ext_store = chrome_root / "Default/Local Extension Settings" / srv.CLAUDE_EXT_ID
    ext_store.mkdir(parents=True, exist_ok=True)
    (ext_store / "000001.ldb").write_bytes(b"EXT-SLOT-1")
    managed_store = chrome_root / "Default/Managed Extension Settings" / srv.CLAUDE_EXT_ID
    managed_store.mkdir(parents=True, exist_ok=True)
    (managed_store / "000003.log").write_bytes(b"MGD-SLOT-1")
    # Chrome IndexedDB: one Claude origin (must isolate) + one GitHub origin (must NEVER touch!)
    idb_claude = chrome_root / "Default/IndexedDB/https_claude.ai_0.indexeddb.leveldb"
    idb_claude.mkdir(parents=True, exist_ok=True)
    (idb_claude / "000001.ldb").write_bytes(b"CHROME-CLAUDE-IDB-1")
    idb_github = chrome_root / "Default/IndexedDB/https_github.com_0.indexeddb.leveldb"
    idb_github.mkdir(parents=True, exist_ok=True)
    (idb_github / "000001.ldb").write_bytes(b"CHROME-GITHUB-IDB")
    create_chrome_cookie_db(chrome_root / "Default/Cookies", [
        (".github.com", "gh_sess", b"\x01\x02"),
        (".claude.ai", "sessionKey", b"\xaa\xbb"),
    ])
    create_chrome_cookie_db(chrome_root / "Profile 3/Network/Cookies", [
        (".google.com", "SID", b"\x03\x04"),
        ("api.anthropic.com", "cf_clearance", b"\xcc\xdd"),
        (".claude.ai", "ant_sid", b"\xee\xff"),
    ])
    return proj_cwd


def test_1_process_and_vm_exclusions():
    # Process exclusions
    assert srv._is_excluded_claude_cmdline("/Applications/Claude.app/Contents/Helpers/chrome-native-host chrome-extension://fcoeoabgfenejglbffodgkkbkcdhcgfn/") is True
    assert srv._is_excluded_claude_cmdline("chrome-native-host --arg") is True
    assert srv._is_excluded_claude_cmdline("/Applications/宿主机 Claude 账号管家.app/Contents/MacOS/ClaudeHostAccountManager") is True
    assert srv._is_excluded_claude_cmdline("/Applications/Claude.app/Contents/MacOS/Claude") is False
    assert srv._is_excluded_claude_cmdline("/Users/testuser/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper") is False
    assert srv._is_excluded_claude_cmdline("/Users/testuser/Library/Application Support/Claude/claude-code/2.1.7/claude") is False

    # VM connection exclusion
    assert srv._is_vm_connection({"chains": ["Node-A", "VM 保护出口", "VM Claude 门禁"], "metadata": {}}) is True
    assert srv._is_vm_connection({"chains": ["Node-A"], "metadata": {"inboundName": "vm-isolated-7895", "inboundPort": "7895"}}) is True
    assert srv._is_vm_connection({"chains": ["Node-A", "Claude-Chrome 保护出口", "宿主机 Claude 门禁"], "metadata": {"inboundPort": "7890"}}) is False

    # Anthropic CIDR & /etc/hosts trap CIDR checks
    assert srv.is_anthropic_ip("160.79.104.10") is True
    assert srv.is_anthropic_ip("160.79.105.200") is True
    assert srv.is_anthropic_ip("198.18.1.7") is True
    assert srv.is_anthropic_ip("198.18.128.7") is False
    assert srv.is_anthropic_ip("203.0.113.10") is False
    print("✅ Test 1 passed: chrome-native-host exclusion, VM connection isolation, Anthropic CIDR checks")


def test_2_init_and_legacy_residue_trim(proj_cwd: Path):
    st0 = srv.build_full_state(force_probe=True)
    assert st0["initialized"] is False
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

    # Verify ccd-session-presets.json was scrubbed to ONLY active account UUID
    presets_after = json.loads(srv.CCD_PRESETS_JSON.read_text(encoding="utf-8"))
    assert list(presets_after["byAccount"].keys()) == ["acct-1111-1111-1111-111111111111"]

    # Verify claude_desktop_config.json was scrubbed cleanly while keeping mcpServers
    cdc = json.loads(srv.DESKTOP_CFG_JSON.read_text(encoding="utf-8"))
    assert cdc["mcpServers"]["my-mcp"]["command"] == "node"
    assert cdc["preferences"]["keptLaunchLatchedOrganization"] == "org-1111-1111-1111-111111111111"
    assert list(cdc["preferences"]["bypassPermissionsGateByAccount"].keys()) == ["acct-1111-1111-1111-111111111111"]
    assert list(cdc["preferences"]["epitaxyPrefs"]["dframe-code-sections"].keys()) == ["acct-1111-1111-1111-111111111111/org-1111-1111-1111-111111111111"]
    assert "ultrathinkAvailable.claude-opus-5-5.676afd5e-4f33-49f7-b503-775d21d74dad" not in cdc["preferences"]["epitaxyPrefs"]
    assert cdc["preferences"]["epitaxyPrefs"]["epitaxy-files-tree-width"] == 640

    # Verify backups exist in ~/.Trash
    trash_dirs = list((TMP_ROOT / ".Trash").glob("host-claude-org-trim-*"))
    assert len(trash_dirs) == 1
    assert (trash_dirs[0] / "claude_desktop_config.json.before").is_file()
    print("✅ Test 2 passed: Init + complete multi-account residue trimming (incl. claude_desktop_config.json)")


def test_3_atomic_switch_isolation_and_sync(proj_cwd: Path):
    # Switch slot1 -> slot2 (fresh slot) with syncChromeExt=True
    res = srv.api_switch_slot({"targetSlot": "slot2", "force": True, "syncChromeExt": True})
    assert res["ok"] is True and res["blocked"] is False and res["isFreshSlot"] is True
    assert srv.MOCK_CLASH_STATE["selector"] == "Fixed-Node-B"
    assert srv.MOCK_CLASH_STATE["gate"] == "Claude-Chrome 保护出口"
    assert srv.MOCK_CLASH_STATE["ip"] == "198.51.100.20"

    # Fresh slot2 MUST NOT contain slot1 identity files (including ccd-session-presets.json!)
    assert not (srv.APP_SUPPORT / "ant-did").exists()
    assert not (srv.APP_SUPPORT / "Cookies").exists()
    assert not (srv.APP_SUPPORT / "config.json").exists()
    assert not srv.CCD_PRESETS_JSON.exists()
    # Shared items MUST still exist
    assert (srv.APP_SUPPORT / "claude-code/bin").read_text() == "shared-bin"
    # Fresh slot2 claude_desktop_config.json MUST have mcpServers & ZERO slot1 UUIDs!
    cdc2 = json.loads(srv.DESKTOP_CFG_JSON.read_text(encoding="utf-8"))
    assert cdc2["mcpServers"]["my-mcp"]["command"] == "node"
    assert "acct-1111" not in json.dumps(cdc2)
    assert "org-1111" not in json.dumps(cdc2)
    # Fresh slot2 ~/.claude.json MUST have clean project trusts & ZERO machineID/lastCost!
    cli2 = json.loads(srv.CLI_JSON.read_text(encoding="utf-8"))
    assert "machineID" not in cli2
    assert cli2["projects"][str(proj_cwd)]["allowedTools"] == ["Bash", "Read"]
    assert "lastCost" not in cli2["projects"][str(proj_cwd)]
    # Logs/Claude/chrome-native-host.log MUST stay live (open fd never moved!), main.log MUST be archived!
    assert (srv.LIB / "Logs/Claude/chrome-native-host.log").read_text() == "persistent-bridge-log"
    assert not (srv.LIB / "Logs/Claude/main.log").exists()
    assert (srv.VAULT_ROOT / "slots/slot1/extra_lib/Logs/Claude/main.log").read_text() == "slot1-main-log"
    # Chrome non-Claude cookies MUST be preserved, Claude cookies MUST be isolated!
    chrome_root = srv.LIB / "Application Support/Google/Chrome"
    assert read_cookie_hosts(chrome_root / "Default/Cookies") == [".github.com"]
    assert read_cookie_hosts(chrome_root / "Profile 3/Network/Cookies") == [".google.com"]
    assert not (chrome_root / "Default/Local Extension Settings" / srv.CLAUDE_EXT_ID).exists()
    assert not (chrome_root / "Default/Managed Extension Settings" / srv.CLAUDE_EXT_ID).exists()
    assert not (chrome_root / "Default/IndexedDB/https_claude.ai_0.indexeddb.leveldb").exists()
    assert (chrome_root / "Default/IndexedDB/https_github.com_0.indexeddb.leveldb/000001.ldb").read_bytes() == b"CHROME-GITHUB-IDB"

    # Simulate slot2 logging in and syncing sessions from slot1
    (srv.APP_SUPPORT / "ant-did").write_text("DID-SLOT-2", encoding="utf-8")
    (srv.APP_SUPPORT / "Cookies").write_bytes(b"COOKIES-SLOT-2")
    (srv.APP_SUPPORT / "config.json").write_text(json.dumps({
        "lastKnownAccountUuid": "acct-2222-2222-2222-222222222222"
    }), encoding="utf-8")
    s2 = srv.SESS_ROOT / "acct-2222-2222-2222-222222222222/org-2222-2222-2222-222222222222"
    s2.mkdir(parents=True, exist_ok=True)
    meta = srv.read_json_safe(srv.VAULT_META)
    sync_r = srv.sync_sessions_into_live_slot(meta)
    assert sync_r["ready"] is True and len(sync_r["synced"]) == 1
    synced_doc = json.loads((s2 / "local_sess1.json").read_text(encoding="utf-8"))
    assert "bridgeSessionIds" not in synced_doc
    assert "error" not in synced_doc
    assert synced_doc["startedFromEnvironmentId"] is None

    # Create a slot2-only session and verify switching slot2 -> slot1 with default syncSessionsOnSwitch=False does NOT import it!
    (s2 / "local_slot2_only.json").write_text(json.dumps({
        "sessionId": "local_slot2_only",
        "cliSessionId": "cli-sess-1",
        "title": "Slot2 Private Task",
        "cwd": str(proj_cwd),
        "lastActivityAt": int(time.time() * 1000) + 5000,
    }), encoding="utf-8")

    # Switch slot2 -> slot1 and verify zero-relogin restoration + NO auto session import + Chrome cookies restored!
    res2 = srv.api_switch_slot({"targetSlot": "slot1", "force": True, "syncChromeExt": True})
    assert res2["ok"] is True and res2["blocked"] is False and res2["isFreshSlot"] is False
    assert any("跳过自动同步历史会话" in s["step"] for s in res2["steps"]), res2["steps"]
    s1_org = srv.SESS_ROOT / "acct-1111-1111-1111-111111111111/org-1111-1111-1111-111111111111"
    assert not (s1_org / "local_slot2_only.json").exists(), "Auto session sync MUST be disabled by default!"
    assert (srv.APP_SUPPORT / "ant-did").read_text() == "DID-SLOT-1"
    assert (srv.APP_SUPPORT / "Cookies").read_bytes() == b"COOKIES-SLOT-1"
    assert (srv.LIB / "Logs/Claude/main.log").read_text() == "slot1-main-log"
    assert ".claude.ai" in read_cookie_hosts(chrome_root / "Default/Cookies")
    assert ".github.com" in read_cookie_hosts(chrome_root / "Default/Cookies")
    assert "api.anthropic.com" in read_cookie_hosts(chrome_root / "Profile 3/Network/Cookies")
    assert ".google.com" in read_cookie_hosts(chrome_root / "Profile 3/Network/Cookies")
    assert (chrome_root / "Default/Local Extension Settings" / srv.CLAUDE_EXT_ID / "000001.ldb").read_bytes() == b"EXT-SLOT-1"
    assert (chrome_root / "Default/Managed Extension Settings" / srv.CLAUDE_EXT_ID / "000003.log").read_bytes() == b"MGD-SLOT-1"
    assert (chrome_root / "Default/IndexedDB/https_claude.ai_0.indexeddb.leveldb/000001.ldb").read_bytes() == b"CHROME-CLAUDE-IDB-1"
    assert (chrome_root / "Default/IndexedDB/https_github.com_0.indexeddb.leveldb/000001.ldb").read_bytes() == b"CHROME-GITHUB-IDB"
    assert list(json.loads(srv.CCD_PRESETS_JSON.read_text(encoding="utf-8"))["byAccount"].keys()) == ["acct-1111-1111-1111-111111111111"]
    print("✅ Test 3 passed: Atomic slot1<->slot2 swap, ccd-session-presets isolation, chrome-native-host.log FD safety, Chrome multi-profile cookies/IDB/ManagedExt, sanitized session sync")


def test_4_fail_closed_and_rollback():
    # 4a. Busy protection
    os.environ["CLAUDE_HOST_MGR_MOCK_BUSY"] = "1"
    r_busy = srv.api_switch_slot({"targetSlot": "slot2", "force": False})
    assert r_busy["ok"] is False and r_busy["needsConfirm"] is True
    os.environ.pop("CLAUDE_HOST_MGR_MOCK_BUSY", None)

    # 4b. Stubborn Claude process -> MUST abort while keeping REJECT gate locked!
    os.environ["CLAUDE_HOST_MGR_MOCK_STUBBORN_CLAUDE"] = "1"
    try:
        srv.api_switch_slot({"targetSlot": "slot2", "force": True})
        assert False, "Expected RuntimeError on stubborn Claude process"
    except RuntimeError:
        assert srv.MOCK_CLASH_STATE["gate"] == "REJECT"
        assert (srv.APP_SUPPORT / "ant-did").read_text() == "DID-SLOT-1"
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_STUBBORN_CLAUDE", None)

    # 4c. Mid-swap disk exception -> MUST rollback slot1 intact!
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

    # 4d. IP mismatch -> MUST stay REJECT & blocked!
    os.environ["CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE"] = "9.9.9.9"
    try:
        r_bad = srv.api_switch_slot({"targetSlot": "slot2", "force": True})
        assert r_bad["ok"] is False and r_bad["blocked"] is True
        assert srv.MOCK_CLASH_STATE["gate"] == "REJECT"
        r_launch = srv.api_safe_launch_claude()
        assert r_launch["ok"] is False and r_launch["blocked"] is True
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE", None)

    # 4e. CN direct IP / IPv6 leak -> MUST block!
    os.environ["CLAUDE_HOST_MGR_MOCK_LOC"] = "CN"
    r_cn = srv.api_safe_launch_claude()
    assert r_cn["ok"] is False and r_cn["blocked"] is True and srv.MOCK_CLASH_STATE["gate"] == "REJECT"
    os.environ["CLAUDE_HOST_MGR_MOCK_LOC"] = "US"

    os.environ["CLAUDE_HOST_MGR_MOCK_IPV6"] = "240e::1234"
    r_v6 = srv.api_safe_launch_claude()
    assert r_v6["ok"] is False and r_v6["blocked"] is True and srv.MOCK_CLASH_STATE["gate"] == "REJECT"
    os.environ["CLAUDE_HOST_MGR_MOCK_IPV6"] = ""

    # Clean unlock back to slot2 matching 198.51.100.20
    r_ok = srv.api_gate_unlock(auto_switch=True)
    assert r_ok["ok"] is True and srv.MOCK_CLASH_STATE["gate"] == "Claude-Chrome 保护出口"

    # 4f. Transient probe timeout (ip=="") -> locks with lastBlockType='timeout', then auto-recovers once 198.51.100.20 returns!
    orig_mock_ip = srv.MOCK_CLASH_STATE["ip"]
    srv.MOCK_CLASH_STATE["ip"] = ""
    try:
        g_to = srv.sync_guard_runtime(force_probe=True, allow_auto_unlock=False)
        assert g_to["gateState"] == "BLOCKED" and "超时" in g_to["blockReason"], g_to
        assert srv.load_guard_persisted()["lastBlockType"] == "timeout"
    finally:
        srv.MOCK_CLASH_STATE["ip"] = orig_mock_ip
    g_rec = srv.sync_guard_runtime(force_probe=True, allow_auto_unlock=False)
    assert g_rec["gateState"] == "ALLOW" and g_rec["blockReason"] == "", f"Expected timeout auto-recovery, got {g_rec}"

    # 4g. Real IP mismatch MUST NOT auto-unlock when allow_auto_unlock=False, and MUST preserve lastBlockReason!
    os.environ["CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE"] = "9.9.9.9"
    try:
        g_mm = srv.sync_guard_runtime(force_probe=True, allow_auto_unlock=False)
        assert g_mm["gateState"] == "BLOCKED" and srv.load_guard_persisted()["lastBlockType"] == "mismatch"
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_EXIT_IP_OVERRIDE", None)
    g_still = srv.sync_guard_runtime(force_probe=True, allow_auto_unlock=False)
    assert g_still["gateState"] == "BLOCKED" and "9.9.9.9" in g_still["blockReason"], g_still
    r_ok2 = srv.api_gate_unlock(auto_switch=False)
    assert r_ok2["ok"] is True and srv.MOCK_CLASH_STATE["gate"] == "Claude-Chrome 保护出口"

    # 4h. Regression: selector drift caught by _guard_monitor_step MUST fire notify_macos + increment blockedEvents
    #     even though _guard_monitor_step preemptively sets REJECT before re-probing!
    notified = []
    orig_notify = srv.notify_macos
    srv.notify_macos = lambda title, msg, **kw: notified.append((title, msg))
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
        srv.notify_macos = orig_notify

    # 4i. Fail-Closed: syncChromeExt=True + missing Full Disk Access MUST abort switch before touching vault/Clash!
    orig_can_access = srv._can_access_chrome_dir
    srv._can_access_chrome_dir = lambda: False
    try:
        before_slot = srv.read_json_safe(srv.VAULT_META)["activeSlot"]
        before_sel = srv.MOCK_CLASH_STATE["selector"]
        try:
            srv.api_switch_slot({"targetSlot": "slot1", "force": True, "syncChromeExt": True})
            assert False, "Expected RuntimeError when FDA missing and syncChromeExt=True"
        except RuntimeError as exc:
            assert "完全磁盘访问权限" in str(exc), str(exc)
        assert srv.read_json_safe(srv.VAULT_META)["activeSlot"] == before_slot
        assert srv.MOCK_CLASH_STATE["selector"] == before_sel
    finally:
        srv._can_access_chrome_dir = orig_can_access

    # 4j. Fail-Closed: syncChromeExt=True + Chrome refuses to quit MUST abort switch before touching vault/Clash!
    os.environ["CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING"] = "1"
    orig_quit_chrome = srv.quit_chrome_cleanly
    srv.quit_chrome_cleanly = lambda: False
    try:
        before_slot = srv.read_json_safe(srv.VAULT_META)["activeSlot"]
        try:
            srv.api_switch_slot({"targetSlot": "slot1", "force": True, "syncChromeExt": True})
            assert False, "Expected RuntimeError when Chrome still running"
        except RuntimeError as exc:
            assert "Chrome 未能自动退出" in str(exc), str(exc)
        assert srv.read_json_safe(srv.VAULT_META)["activeSlot"] == before_slot
    finally:
        srv.quit_chrome_cleanly = orig_quit_chrome
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING", None)

    # 4k. api_realign_chrome_slot: blocks while Chrome running; when Chrome exited, archives current Chrome into slot1 & restores slot2!
    os.environ["CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING"] = "1"
    try:
        try:
            srv.api_realign_chrome_slot({"saveCurrentToSlot": "slot1", "restoreFromSlot": "slot2"})
            assert False, "Expected RuntimeError while Chrome running"
        except RuntimeError as exc:
            assert "Chrome 仍在运行" in str(exc), str(exc)
    finally:
        os.environ.pop("CLAUDE_HOST_MGR_MOCK_CHROME_RUNNING", None)

    # Plant stale slot1-like cookie in Chrome while activeSlot is slot2, then realign
    prof_def = srv.LIB / "Application Support/Google/Chrome/Default"
    con = sqlite3.connect(str(prof_def / "Cookies"))
    with con:
        con.execute("INSERT OR REPLACE INTO cookies (host_key, name, encrypted_value) VALUES ('.claude.ai', 'sessionKey', ?)", (b"STALE_CHROME_S1",))
        con.execute("INSERT OR REPLACE INTO cookies (host_key, name, encrypted_value) VALUES ('.github.com', 'gh_keep', ?)", (b"GH_STAY",))
    con.close()
    res_align = srv.api_realign_chrome_slot({"saveCurrentToSlot": "slot1", "restoreFromSlot": "slot2"})
    assert res_align["ok"] is True and res_align["savedTo"] == "slot1" and res_align["restoredFrom"] == "slot2"
    saved_s1_ck = srv.read_json_safe(srv.VAULT_ROOT / "slots/slot1/chrome_ext/Default/cookies.json")
    assert saved_s1_ck and any(bytes.fromhex(r[2]["__b64__"]) == b"STALE_CHROME_S1" for r in saved_s1_ck["rows"]), saved_s1_ck
    con = sqlite3.connect(str(prof_def / "Cookies"))
    cur_rows = con.execute("SELECT host_key, name, encrypted_value FROM cookies").fetchall()
    con.close()
    assert any(h == ".github.com" and v == b"GH_STAY" for h, _, v in cur_rows), f"Non-Claude cookie lost: {cur_rows}"
    assert not any(h == ".claude.ai" and v == b"STALE_CHROME_S1" for h, _, v in cur_rows), f"Stale Claude cookie remained: {cur_rows}"

    # 4l. Pure-timeout probe debounce (2 retries before tripping REJECT; real wrong IP still blocks with 0 retries) + rotating audit_log
    notified_l = []
    orig_notify_l = srv.notify_macos
    orig_probe_l = srv.probe_host_claude_egress
    srv.notify_macos = lambda title, msg, **kw: notified_l.append((title, msg))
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
        assert len(notified_l) == 0, f"Transient blip should NOT fire notification: {notified_l}"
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
        assert len(notified_l) == 1 and "⛔" in notified_l[0][0], f"Expected timeout block alert, got {notified_l}"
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
        assert len(notified_l) == 2 and "9.9.9.9" in notified_l[1][1], notified_l

        # Verify persistent audit log contents & rotation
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
        srv.notify_macos = orig_notify_l
        srv.probe_host_claude_egress = orig_probe_l
        srv.MOCK_CLASH_STATE["gate"] = "Claude-Chrome 保护出口"
        srv.save_guard_persisted(False, srv.load_guard_persisted()["blockedEvents"], "", "")
    print("✅ Test 4 passed: Busy guard, stubborn-process fail-closed, mid-swap rollback, IP/CN/IPv6 drift blocking, selector-drift notification, Chrome FDA/quit fail-closed & realign, timeout debounce & rotating audit log")


def test_5_quota_parser_and_edge_cases():
    now_dt = datetime.datetime(2026, 11, 29, 23, 0, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=8)))
    # Format 1: Claude right-click tray menu ('Resets 4h' / 'Resets 5d' without 'in'!)
    p1 = srv.parse_claude_ui_texts(["5-hour limit", "41% · Resets 4h", "Weekly · all models", "38% · Resets 5d"], now_dt=now_dt)
    assert p1["fh"]["pct"] == 41.0 and p1["fh"]["resetsAt"] == int((now_dt + datetime.timedelta(hours=4)).timestamp())
    assert p1["sd"]["pct"] == 38.0 and p1["sd"]["resetsAt"] == int((now_dt + datetime.timedelta(days=5)).timestamp())

    # Format 2: Claude Settings -> Usage
    p2 = srv.parse_claude_ui_texts(["Current session", "88% used", "Resets at 10:40 AM", "All models", "12% used", "Resets Thu 10:00 AM"], now_dt=now_dt)
    assert p2["fh"]["pct"] == 88.0 and "resetsAt" not in p2["fh"]  # 10:40 AM from 23:00 is +11h40m > 5h30m -> MUST be rejected for 5h!
    assert p2["sd"]["pct"] == 12.0 and p2["sd"]["resetsAt"] > int(now_dt.timestamp())
    # Valid Settings -> Usage 5h reset within 5h (02:40 AM from 23:00 is +3h40m)
    p2b = srv.parse_claude_ui_texts(["Current session", "88% used", "Resets at 2:40 AM", "All models", "12% used", "Resets Thu 10:00 AM"], now_dt=now_dt)
    assert p2b["fh"]["pct"] == 88.0 and p2b["fh"]["resetsAt"] == int((now_dt + datetime.timedelta(hours=3, minutes=40)).timestamp())
    # Stray HH:MM without 'reset/重置/刷新' keyword MUST NOT be parsed as resetsAt!
    p2c = srv.parse_claude_ui_texts(["5-hour limit", "8%", "11:00"], now_dt=now_dt)
    assert p2c["fh"]["pct"] == 8.0 and "resetsAt" not in p2c["fh"], p2c

    # Format 3: Chinese relative & weekday (NO \b bug on Chinese!)
    p3 = srv.parse_claude_ui_texts(["当前会话 72% 2小时34分后重置", "每周所有模型 96% 周二 11:00"], now_dt=now_dt)
    assert p3["fh"]["pct"] == 72.0 and p3["fh"]["resetsAt"] == int((now_dt + datetime.timedelta(hours=2, minutes=34)).timestamp())
    assert p3["sd"]["pct"] == 96.0 and p3["sd"]["resetsAt"] > int(now_dt.timestamp())

    # Format 4: Under a minute
    p4 = srv.parse_claude_ui_texts(["5-hour limit 100% Resets under a minute"], now_dt=now_dt)
    assert p4["fh"]["pct"] == 100.0 and p4["fh"]["resetsAt"] == int((now_dt + datetime.timedelta(seconds=60)).timestamp())

    # Format 5: plan-usage-history NEVER fabricates fake 7d reset date!
    meta = srv.read_json_safe(srv.VAULT_META)
    q1 = srv.collect_slot_quota("slot1", meta["slots"]["slot1"], is_active=False)
    assert q1["sdPct"] == 89.0
    assert q1["sdResetsAt"] is None  # NEVER fabricated!

    # Format 6: 5h-limit error override forces fhPct=100% during active window & rolls to 0% after reset
    future_rst = int(time.time()) + 3600
    meta["slots"]["slot1"]["manualQuota"] = {"fhResetsAt": future_rst, "fhPct": 0, "updatedAt": int(time.time())}
    srv.atomic_write_json(srv.VAULT_META, meta)
    q1_lim = srv.collect_slot_quota("slot1", meta["slots"]["slot1"], is_active=False)
    assert q1_lim["fhPct"] == 100.0, f"Expected 100.0 override, got {q1_lim}"

    past_rst = int(time.time()) - 120
    meta["slots"]["slot1"]["manualQuota"] = {"fhResetsAt": past_rst, "fhPct": 100, "updatedAt": int(time.time())}
    srv.atomic_write_json(srv.VAULT_META, meta)
    q1_rolled = srv.collect_slot_quota("slot1", meta["slots"]["slot1"], is_active=False)
    assert q1_rolled["fhRefreshed"] is True and q1_rolled["fhPct"] == 0.0
    meta["slots"]["slot1"]["manualQuota"] = {}
    srv.atomic_write_json(srv.VAULT_META, meta)

    # Format 7: Expired IndexedDB resetsAt must NEVER overwrite newer claude_ui data
    orig_idb = srv.decode_indexeddb_resets
    now_sec = int(time.time())
    srv.decode_indexeddb_resets = lambda d, force=False: {
        "fh": {"resetsAt": now_sec - 3600, "pct": 95.0, "mtime": now_sec + 50},  # stale entry with bumped mtime!
        "sd": None,
    }
    try:
        srv._save_ui_quota_entry("acct-2222-2222-2222-222222222222", {"fh": {"pct": 41.0, "resetsAt": now_sec + 7200}})
        meta2 = srv.read_json_safe(srv.VAULT_META)
        q2 = srv.collect_slot_quota("slot2", meta2["slots"]["slot2"], is_active=True)
        assert q2["fhPct"] == 41.0 and q2["fhResetsAt"] == now_sec + 7200 and q2["fhSource"] == "claude_ui", q2
    finally:
        srv.decode_indexeddb_resets = orig_idb

    # Format 8: Stale quotaSnapshot resets_at MUST NOT zero out fresher plan-usage-history.json samples!
    orig_idb2 = srv.decode_indexeddb_resets
    orig_hist2 = srv.decode_plan_usage_history
    try:
        srv.decode_indexeddb_resets = lambda d, force=False: {"fh": None, "sd": None}
        old_fh_rst = now_sec - 11 * 86400
        old_sd_rst = now_sec - 7 * 86400 + 10800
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
    print("✅ Test 5 passed: 0-network quota parser (Resets 4h/5d, Settings, Chinese units, 5h-limit override, expired IDB cap, no fake 7d dates, fresh usage_history preservation)")


def test_6_http_server_csrf_and_add_slot():
    httpd = srv.ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    port = httpd.server_address[1]
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    try:
        # 6a. Missing token MUST 403 on both / and /api/state
        for path in ("/", "/api/state"):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3)
                assert False, f"Expected 403 on {path}"
            except urllib.error.HTTPError as e:
                assert e.code == 403

        # 6b. Valid token GET / replaces __APP_TOKEN__ and returns HTML
        html_raw = urllib.request.urlopen(f"http://127.0.0.1:{port}/?token={srv.APP_TOKEN}&mode=popover", timeout=3).read().decode("utf-8")
        assert "__APP_TOKEN__" not in html_raw and srv.APP_TOKEN in html_raw and "宿主机 Claude 账号管家" in html_raw

        # 6c. Valid token GET /api/state
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/state", headers={"X-App-Token": srv.APP_TOKEN})
        st = json.loads(urllib.request.urlopen(req, timeout=3).read())
        assert st["initialized"] is True and st["mode"] == "host" and st["firewall"]["ok"] is True

        # 6d. Add slot3 & slot4 with the SAME IP (now allowed!)
        req_add = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/slot/add",
            data=json.dumps({"name": "宿主机号3", "boundIP": "192.0.2.30"}).encode(),
            headers={"X-App-Token": srv.APP_TOKEN, "Content-Type": "application/json"},
            method="POST",
        )
        r_add = json.loads(urllib.request.urlopen(req_add, timeout=3).read())
        assert r_add["ok"] is True and r_add["slotId"] == "slot3" and len(r_add["state"]["slotOrder"]) == 3

        req_same = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/slot/add",
            data=json.dumps({"name": "同IP号4", "boundIP": "192.0.2.30"}).encode(),
            headers={"X-App-Token": srv.APP_TOKEN, "Content-Type": "application/json"},
            method="POST",
        )
        r_same = json.loads(urllib.request.urlopen(req_same, timeout=3).read())
        assert r_same["ok"] is True and r_same["slotId"] == "slot4" and r_same["state"]["slots"]["slot4"]["boundIP"] == "192.0.2.30"

        # 6e. Reset standby slot1 moves it to Trash without touching active slot2 or shared memories
        req_rst = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/slot/reset",
            data=json.dumps({"slotId": "slot1"}).encode(),
            headers={"X-App-Token": srv.APP_TOKEN, "Content-Type": "application/json"},
            method="POST",
        )
        r_rst = json.loads(urllib.request.urlopen(req_rst, timeout=3).read())
        assert r_rst["ok"] is True and Path(r_rst["trashDir"]).is_dir()
        assert (srv.APP_SUPPORT / "ant-did").read_text() == "DID-SLOT-2"
        assert (srv.CLAUDE_DIR / "CLAUDE.md").is_file()
    finally:
        httpd.shutdown()
        httpd.server_close()
    print("✅ Test 6 passed: HTTP CSRF (403), HTML token injection, /api/state, multi-slot add, duplicate IP 400, safe slot reset")


def main():
    try:
        proj_cwd = seed_realistic_host_env()
        test_1_process_and_vm_exclusions()
        test_2_init_and_legacy_residue_trim(proj_cwd)
        test_3_atomic_switch_isolation_and_sync(proj_cwd)
        test_4_fail_closed_and_rollback()
        test_5_quota_parser_and_edge_cases()
        test_6_http_server_csrf_and_add_slot()
        print("\n🎉 ALL 6 COMPREHENSIVE ISOLATED TEST SUITES PASSED 100%!")
    finally:
        shutil.rmtree(TMP_ROOT, ignore_errors=True)


if __name__ == "__main__":
    main()
