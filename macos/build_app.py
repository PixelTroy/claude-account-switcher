#!/usr/bin/python3
"""Build native macOS app bundle into macos/dist/宿主机 Claude 账号管家.app"""
from pathlib import Path
import os
import plistlib
import shutil
import struct
import subprocess
import tempfile

SRC_DIR = Path(__file__).resolve().parent
SHARED_UI = SRC_DIR.parent / "shared/ui.html"
OUT_APP = SRC_DIR / "dist/宿主机 Claude 账号管家.app"
BUNDLE_ID = os.environ.get("CLAUDE_HOST_MGR_BUNDLE_ID", "local.claudeguard.host-account-manager")
MOD_CACHE = Path("/tmp/claude-host-mgr-swift-cache")
MOD_CACHE.mkdir(parents=True, exist_ok=True)
BUILD_ENV = dict(os.environ, TMPDIR="/tmp", CLANG_MODULE_CACHE_PATH=str(MOD_CACHE))


def build_icns(dst_icns: Path):
    """Generate a crisp standard macOS .icns icon (ic10..ic11) via CoreGraphics + direct icns packing."""
    swift_icon = r'''
import AppKit
let outDir = CommandLine.arguments[1]
let sizes: [(String, Int)] = [
    ("ic10", 1024), ("ic09", 512), ("ic08", 256), ("ic07", 128), ("ic12", 64), ("ic11", 32)
]
for (tag, px) in sizes {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
    )!
    rep.size = NSSize(width: px, height: px)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let s = CGFloat(px)
    let pad = s * 0.05
    let rect = NSRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let path = NSBezierPath(roundedRect: rect, xRadius: s * 0.21, yRadius: s * 0.21)
    let grad = NSGradient(
        starting: NSColor(calibratedRed: 0.22, green: 0.45, blue: 0.86, alpha: 1.0),
        ending: NSColor(calibratedRed: 0.13, green: 0.27, blue: 0.58, alpha: 1.0)
    )!
    grad.draw(in: path, angle: -45)

    // Subtle terracotta accent ring inside
    let inner = NSRect(x: s * 0.14, y: s * 0.14, width: s * 0.72, height: s * 0.72)
    let innerPath = NSBezierPath(roundedRect: inner, xRadius: s * 0.16, yRadius: s * 0.16)
    NSColor(calibratedRed: 0.90, green: 0.49, blue: 0.37, alpha: 0.95).setFill()
    innerPath.fill()

    let attrs: [NSAttributedString.Key: Any] = [
        .font: NSFont.systemFont(ofSize: s * 0.48, weight: .bold),
        .foregroundColor: NSColor.white
    ]
    let str = NSAttributedString(string: "C", attributes: attrs)
    let sz = str.size()
    str.draw(at: NSPoint(x: (s - sz.width) / 2, y: (s - sz.height) / 2 + s * 0.01))

    let bx = s * 0.64, by = s * 0.11, bw = s * 0.24
    let badge = NSBezierPath(ovalIn: NSRect(x: bx, y: by, width: bw, height: bw))
    NSColor(calibratedRed: 0.09, green: 0.64, blue: 0.29, alpha: 1.0).setFill()
    badge.fill()
    let chkAttrs: [NSAttributedString.Key: Any] = [
        .font: NSFont.systemFont(ofSize: s * 0.14, weight: .heavy),
        .foregroundColor: NSColor.white
    ]
    let chk = NSAttributedString(string: "✓", attributes: chkAttrs)
    let csz = chk.size()
    chk.draw(at: NSPoint(x: bx + (bw - csz.width) / 2, y: by + (bw - csz.height) / 2))
    NSGraphicsContext.restoreGraphicsState()
    let png = rep.representation(using: .png, properties: [:])!
    try png.write(to: URL(fileURLWithPath: "\(outDir)/\(tag).png"))
}
'''
    with tempfile.TemporaryDirectory(dir="/tmp") as td:
        td_p = Path(td)
        swift_file = td_p / "gen_icon.swift"
        swift_file.write_text(swift_icon, encoding="utf-8")
        subprocess.run(
            ["/usr/bin/swift", "-module-cache-path", str(MOD_CACHE), str(swift_file), str(td_p)],
            env=BUILD_ENV,
            check=True,
        )
        chunks = bytearray()
        for tag in ("ic10", "ic09", "ic08", "ic07", "ic12", "ic11"):
            png_bytes = (td_p / f"{tag}.png").read_bytes()
            chunks += tag.encode("ascii") + struct.pack(">I", 8 + len(png_bytes)) + png_bytes
        icns_data = b"icns" + struct.pack(">I", 8 + len(chunks)) + chunks
        dst_icns.write_bytes(icns_data)


def main():
    if OUT_APP.exists():
        shutil.rmtree(OUT_APP)
    macos_dir = OUT_APP / "Contents/MacOS"
    res_dir = OUT_APP / "Contents/Resources"
    macos_dir.mkdir(parents=True)
    res_dir.mkdir(parents=True)

    bin_out = macos_dir / "ClaudeHostAccountManager"
    subprocess.run(
        [
            "/usr/bin/swiftc",
            "-O",
            "-target", "arm64-apple-macosx13.0",
            "-module-cache-path", str(MOD_CACHE),
            "-framework", "AppKit",
            "-framework", "WebKit",
            "-framework", "ApplicationServices",
            "-framework", "Vision",
            str(SRC_DIR / "main.swift"),
            "-o", str(bin_out),
        ],
        env=BUILD_ENV,
        check=True,
    )
    bin_out.chmod(0o755)

    shutil.copy2(SRC_DIR / "server.py", res_dir / "server.py")
    (res_dir / "server.py").chmod(0o755)
    ui_src = SHARED_UI if SHARED_UI.is_file() else (SRC_DIR / "ui.html")
    shutil.copy2(ui_src, res_dir / "ui.html")
    build_icns(res_dir / "AppIcon.icns")

    info = {
        "CFBundleDevelopmentRegion": "zh_CN",
        "CFBundleDisplayName": "宿主机 Claude 账号管家",
        "CFBundleExecutable": "ClaudeHostAccountManager",
        "CFBundleIconFile": "AppIcon",
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "宿主机 Claude 账号管家",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": "1.0.0",
        "CFBundleVersion": "1",
        "LSMinimumSystemVersion": "13.0",
        "NSHighResolutionCapable": True,
        "NSAppleEventsUsageDescription": "用于安全退出宿主机 Claude Desktop 并自动关闭 Google Chrome 中的 claude.ai 标签页（保留其他网页）。",
        "NSAppTransportSecurity": {
            "NSAllowsLocalNetworking": True,
        },
    }
    (OUT_APP / "Contents/Info.plist").write_bytes(plistlib.dumps(info))

    subprocess.run(["/usr/bin/codesign", "--force", "--deep", "--sign", "-", str(OUT_APP)], check=True)
    subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(OUT_APP)], check=True)
    print(f"✅ 宿主机版构建完成并通过签名校验：{OUT_APP}")


if __name__ == "__main__":
    main()
