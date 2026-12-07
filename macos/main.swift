import AppKit
import ApplicationServices
import Foundation
import ImageIO
import Vision
import WebKit

class WeakScriptHandler: NSObject, WKScriptMessageHandler {
    weak var target: WKScriptMessageHandler?
    init(_ target: WKScriptMessageHandler) {
        self.target = target
    }
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        target?.userContentController(userContentController, didReceive: message)
    }
}

class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler {
    var statusItem: NSStatusItem!
    var contextMenu: NSMenu!
    var popover: NSPopover!
    var popoverWebView: WKWebView?
    var floatingWindow: NSWindow?
    var floatingWebView: WKWebView?
    var mainWindow: NSWindow?
    var mainWebView: WKWebView?

    var serverProcess: Process?
    var serverPort: Int = 0
    let appToken: String = UUID().uuidString.replacingOccurrences(of: "-", with: "")
    var pollTimer: Timer?
    var axScanTimer: Timer?
    var axTickCount: Int = 0
    var axEnabledPids = Set<pid_t>()
    var axObserver: AXObserver?
    var axObservedPid: pid_t = 0
    var axScanning = false
    var lastPasteboardChangeCount: Int = NSPasteboard.general.changeCount
    let axQueue = DispatchQueue(label: "local.claudeguard.host.axscan", qos: .utility)

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        startBackendServer()
        setupStatusBar()
        setupPopover()
        startMenuBarPoller()
        startClaudeUIScanner()

        DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) { [weak self] in
            self?.showPopoverOrFallback()
        }
    }

    func startBackendServer() {
        guard let resDir = Bundle.main.resourcePath else { return }
        let serverPath = (resDir as NSString).appendingPathComponent("server.py")

        let pyCandidates = ["/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"]
        let pyBin = pyCandidates.first { FileManager.default.isExecutableFile(atPath: $0) } ?? "/usr/bin/python3"

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: pyBin)
        proc.arguments = [serverPath, "--port", "0"]
        var env = ProcessInfo.processInfo.environment
        env["CLAUDE_HOST_MGR_TOKEN"] = appToken
        env["PYTHONUNBUFFERED"] = "1"
        proc.environment = env

        let outPipe = Pipe()
        proc.standardOutput = outPipe
        let errLogPath = "/tmp/host-claude-mgr-server.log"
        FileManager.default.createFile(atPath: errLogPath, contents: nil, attributes: [.posixPermissions: 0o600])
        if let errFh = FileHandle(forWritingAtPath: errLogPath) {
            errFh.truncateFile(atOffset: 0)
            proc.standardError = errFh
        } else {
            proc.standardError = FileHandle.nullDevice
        }

        do {
            try proc.run()
            self.serverProcess = proc
            var buf = Data()
            let fh = outPipe.fileHandleForReading
            let deadline = Date().addingTimeInterval(8.0)
            while Date() < deadline {
                let chunk = fh.availableData
                if chunk.isEmpty { break }
                buf.append(chunk)
                if let str = String(data: buf, encoding: .utf8), let nl = str.firstIndex(of: "\n") {
                    let firstLine = String(str[..<nl]).trimmingCharacters(in: .whitespacesAndNewlines)
                    if firstLine.hasPrefix("READY "), let p = Int(firstLine.dropFirst(6)) {
                        self.serverPort = p
                        break
                    }
                }
            }
        } catch {
            NSLog("Failed to start host server.py: \(error)")
        }
    }

    func makeWebView(frame: NSRect, mode: String) -> WKWebView {
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent()
        cfg.userContentController.add(WeakScriptHandler(self), name: "nativeApp")
        let wv = WKWebView(frame: frame, configuration: cfg)
        wv.autoresizingMask = [.width, .height]
        if serverPort > 0, let url = URL(string: "http://127.0.0.1:\(serverPort)/?token=\(appToken)&mode=\(mode)") {
            wv.load(URLRequest(url: url))
        } else {
            wv.loadHTMLString("<h2 style='font-family:-apple-system;padding:24px;'>宿主机后端服务启动失败，请检查 Python 3 环境。</h2>", baseURL: nil)
        }
        return wv
    }

    func setupStatusBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let btn = statusItem.button {
            btn.title = "C · 加载中"
            btn.toolTip = "宿主机 Claude 账号管家 · 左键打开精简悬浮窗 | 右键快捷菜单"
            btn.target = self
            btn.action = #selector(statusItemClicked(_:))
            btn.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }

        let menu = NSMenu()
        menu.addItem(NSMenuItem(title: "打开精简悬浮窗", action: #selector(openPopoverFromMenu), keyEquivalent: ""))
        menu.addItem(NSMenuItem(title: "📌 置顶小浮窗", action: #selector(showFloatingWindow), keyEquivalent: "p"))
        menu.addItem(NSMenuItem(title: "⤢ 展开完整管理大窗", action: #selector(showMainWindow), keyEquivalent: "o"))
        menu.addItem(NSMenuItem.separator())
        menu.addItem(NSMenuItem(title: "立即同步 Claude 画面额度", action: #selector(triggerScanNow), keyEquivalent: "r"))
        menu.addItem(NSMenuItem(title: "立即熔断拦截宿主机 Anthropic", action: #selector(triggerQuickLock), keyEquivalent: "l"))
        menu.addItem(NSMenuItem(title: "核验 7896 出口并放行", action: #selector(triggerQuickUnlock), keyEquivalent: "u"))
        menu.addItem(NSMenuItem.separator())
        menu.addItem(NSMenuItem(title: "退出宿主机 Claude 账号管家", action: #selector(quitApp), keyEquivalent: "q"))
        self.contextMenu = menu
    }

    func setupPopover() {
        popover = NSPopover()
        popover.contentSize = NSSize(width: 332, height: 316)
        popover.behavior = .transient
        popover.animates = true

        let vc = NSViewController()
        let frame = NSRect(x: 0, y: 0, width: 332, height: 316)
        let wv = makeWebView(frame: frame, mode: "popover")
        vc.view = wv
        popover.contentViewController = vc
        self.popoverWebView = wv
    }

    func ensureFloatingWindow() -> NSWindow {
        if let fw = floatingWindow { return fw }
        let width: CGFloat = 332
        let height: CGFloat = 342
        let screenFrame = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let x = screenFrame.maxX - width - 16
        let y = screenFrame.maxY - height - 10
        let rect = NSRect(x: x, y: y, width: width, height: height)

        let win = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = "宿主机 Claude 账号管家"
        win.level = .floating
        win.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        win.isReleasedWhenClosed = false
        win.delegate = self
        win.minSize = NSSize(width: 310, height: 280)

        let wv = makeWebView(frame: NSRect(x: 0, y: 0, width: width, height: height), mode: "float")
        win.contentView = wv
        self.floatingWindow = win
        self.floatingWebView = wv
        return win
    }

    func ensureMainWindow() -> NSWindow {
        if let mw = mainWindow { return mw }
        let rect = NSRect(x: 0, y: 0, width: 980, height: 740)
        let win = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = "宿主机 Claude 账号管家 · 完整面板"
        win.center()
        win.isReleasedWhenClosed = false
        win.delegate = self
        win.minSize = NSSize(width: 720, height: 540)

        let wv = makeWebView(frame: rect, mode: "window")
        win.contentView = wv
        self.mainWindow = win
        self.mainWebView = wv
        return win
    }

    func showPopoverOrFallback() {
        guard let btn = statusItem.button, btn.window != nil else {
            showFloatingWindow()
            return
        }
        // Scan BEFORE activating our app so Claude.app's dismiss-on-blur usage menu is still open!
        scanClaudeUIQuota(forceReport: true, deep: false)
        popoverWebView?.evaluateJavaScript("if(window.loadState)loadState(false)", completionHandler: nil)
        popover.show(relativeTo: btn.bounds, of: btn, preferredEdge: .minY)
        NSApp.activate(ignoringOtherApps: true)
        popover.contentViewController?.view.window?.makeKey()
    }

    @objc func statusItemClicked(_ sender: Any?) {
        if let event = NSApp.currentEvent,
           (event.type == .rightMouseUp || event.modifierFlags.contains(.control)) {
            if popover.isShown { popover.performClose(nil) }
            statusItem.menu = contextMenu
            statusItem.button?.performClick(nil)
            statusItem.menu = nil
            return
        }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            showPopoverOrFallback()
        }
    }

    @objc func openPopoverFromMenu() {
        floatingWindow?.orderOut(nil)
        showPopoverOrFallback()
    }

    @objc func showFloatingWindow() {
        if popover.isShown { popover.performClose(nil) }
        let fw = ensureFloatingWindow()
        scanClaudeUIQuota(forceReport: true, deep: false)
        floatingWebView?.evaluateJavaScript("if(window.loadState)loadState(false)", completionHandler: nil)
        fw.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func showMainWindow() {
        if popover.isShown { popover.performClose(nil) }
        let mw = ensureMainWindow()
        scanClaudeUIQuota(forceReport: true, deep: true)
        mainWebView?.evaluateJavaScript("if(window.loadState)loadState(false)", completionHandler: nil)
        mw.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func refreshAllWebViews() {
        let js = "if(window.loadState)loadState(false)"
        popoverWebView?.evaluateJavaScript(js, completionHandler: nil)
        floatingWebView?.evaluateJavaScript(js, completionHandler: nil)
        mainWebView?.evaluateJavaScript(js, completionHandler: nil)
    }

    // MARK: - Event-Driven Native Tray NSMenu + Electron AX + Vision OCR Scanner (0 Network, <0.1% CPU!)

    func isAnyPanelVisible() -> Bool {
        return popover.isShown
            || (floatingWindow?.isVisible ?? false)
            || (mainWindow?.isVisible ?? false)
    }

    func ensureClaudeAXObserver() {
        guard AXIsProcessTrusted() else { return }
        guard let claudeApp = NSWorkspace.shared.runningApplications.first(where: {
            $0.bundleIdentifier == "com.anthropic.claudefordesktop"
        }) else {
            detachClaudeAXObserver()
            return
        }
        let pid = claudeApp.processIdentifier
        if axObservedPid == pid && axObserver != nil { return }
        detachClaudeAXObserver()

        var obs: AXObserver?
        let cb: AXObserverCallback = { _, elem, notif, refcon in
            guard let refcon = refcon else { return }
            let me = Unmanaged<AppDelegate>.fromOpaque(refcon).takeUnretainedValue()
            let name = notif as String
            if name == (kAXMenuOpenedNotification as String) {
                me.scanSpecificAXElement(elem, tag: "menuOpened")
                me.scanClaudeUIQuota(forceReport: false, deep: false, menuOnly: true)
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                    me.scanSpecificAXElement(elem, tag: "menuOpened+350ms")
                    me.scanClaudeUIQuota(forceReport: false, deep: false, menuOnly: true)
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.25) {
                    me.scanClaudeUIQuota(forceReport: false, deep: false, menuOnly: true)
                }
            } else {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) {
                    me.scanClaudeUIQuota(forceReport: false, deep: false, menuOnly: false)
                }
            }
        }
        if AXObserverCreate(pid, cb, &obs) == .success, let observer = obs {
            let axApp = AXUIElementCreateApplication(pid)
            let refcon = Unmanaged.passUnretained(self).toOpaque()
            AXObserverAddNotification(observer, axApp, kAXMenuOpenedNotification as CFString, refcon)
            AXObserverAddNotification(observer, axApp, kAXWindowCreatedNotification as CFString, refcon)
            CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(observer), .defaultMode)
            self.axObserver = observer
            self.axObservedPid = pid
        }
    }

    func detachClaudeAXObserver() {
        if let obs = axObserver {
            CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(obs), .defaultMode)
        }
        axObserver = nil
        axObservedPid = 0
    }

    func startClaudeUIScanner() {
        axScanTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in
            guard let self = self else { return }
            self.axTickCount += 1
            self.ensureClaudeAXObserver()
            self.checkClipboardUsageImage()
            let frontBundle = NSWorkspace.shared.frontmostApplication?.bundleIdentifier
            if self.axTickCount % 3 == 0 && (frontBundle == "com.anthropic.claudefordesktop" || self.isAnyPanelVisible()) {
                self.scanClaudeUIQuota(forceReport: false, deep: false, menuOnly: false)
            } else {
                self.scanClaudeUIQuota(forceReport: false, deep: false, menuOnly: true)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.9) { [weak self] in
            self?.ensureClaudeAXObserver()
            self?.scanClaudeUIQuota(forceReport: true, deep: true, menuOnly: false)
        }
    }

    func requestAccessibilityPermission() {
        let key = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
        let opts = [key: true] as CFDictionary
        let alreadyTrusted = AXIsProcessTrustedWithOptions(opts)
        if !alreadyTrusted {
            if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
                NSWorkspace.shared.open(url)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.ensureClaudeAXObserver()
            self?.scanClaudeUIQuota(forceReport: true, deep: true, menuOnly: false)
        }
    }

    func hasUsageCueStatic(_ list: [String]) -> Bool {
        return list.contains { s in
            let sl = s.lowercased()
            return sl.contains("5-hour") || sl.contains("5 hour") || sl.contains("weekly")
                || sl.contains("plan usage") || sl.contains("usage limits")
                || sl.contains("current session") || sl.contains("all models")
                || sl.contains("resets ") || sl.contains("当前会话") || sl.contains("每周") || sl.contains("所有模型")
        }
    }

    // Local on-device Vision OCR for Claude's built-in "Tap to copy as an image" usage card (0 network, 0 extra permissions!)
    func checkClipboardUsageImage() {
        let pb = NSPasteboard.general
        let cc = pb.changeCount
        if cc == lastPasteboardChangeCount { return }
        lastPasteboardChangeCount = cc

        if let str = pb.string(forType: .string), str.count < 1200 {
            let lines = str.components(separatedBy: .newlines).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            if hasUsageCueStatic(lines) {
                postIngestUI(texts: lines, axTrusted: AXIsProcessTrusted(), nodesVisited: lines.count, debugInfo: "clipboard_text")
                return
            }
        }

        guard let imgData = pb.data(forType: .png) ?? pb.data(forType: .tiff),
              imgData.count > 1000 && imgData.count < 4_000_000 else { return }

        axQueue.async { [weak self] in
            guard let self = self,
                  let src = CGImageSourceCreateWithData(imgData as CFData, nil),
                  let cgImg = CGImageSourceCreateImageAtIndex(src, 0, nil) else { return }
            let w = cgImg.width
            let h = cgImg.height
            if w < 160 || h < 80 || w > 2400 || h > 1800 { return }

            func runOCR(cpuOnly: Bool) -> [String]? {
                let req = VNRecognizeTextRequest()
                req.recognitionLevel = .accurate
                req.usesLanguageCorrection = false
                if cpuOnly { req.usesCPUOnly = true }
                req.recognitionLanguages = ["en-US", "zh-Hans"]
                let handler = VNImageRequestHandler(cgImage: cgImg, options: [:])
                do {
                    try handler.perform([req])
                    let obs = req.results ?? []
                    let sorted = obs.sorted { a, b in
                        let ay = a.boundingBox.midY
                        let by = b.boundingBox.midY
                        if abs(ay - by) > 0.025 { return ay > by }
                        return a.boundingBox.minX < b.boundingBox.minX
                    }
                    return sorted.compactMap { $0.topCandidates(1).first?.string.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                } catch {
                    return nil
                }
            }

            let lines = runOCR(cpuOnly: false) ?? runOCR(cpuOnly: true) ?? []
            if self.hasUsageCueStatic(lines) {
                self.postIngestUI(texts: lines, axTrusted: AXIsProcessTrusted(), nodesVisited: lines.count, debugInfo: "vision_clipboard_\(w)x\(h)")
            }
        }
    }

    func collectTextsFromSubtree(_ root: AXUIElement, maxNodes: Int) -> ([String], Int) {
        var texts: [String] = []
        var count = 0

        func getKids(_ el: AXUIElement) -> [AXUIElement] {
            for attr in [kAXChildrenAttribute, kAXVisibleChildrenAttribute, kAXContentsAttribute] {
                var ref: CFTypeRef?
                if AXUIElementCopyAttributeValue(el, attr as CFString, &ref) == .success,
                   let arr = ref as? [AXUIElement], !arr.isEmpty {
                    return arr
                }
            }
            return []
        }

        func collectAttrs(_ el: AXUIElement) {
            for attr in [kAXValueAttribute, kAXTitleAttribute, kAXDescriptionAttribute, kAXHelpAttribute] {
                var ref: CFTypeRef?
                if AXUIElementCopyAttributeValue(el, attr as CFString, &ref) == .success,
                   let s = ref as? String {
                    let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmed.isEmpty && trimmed.count <= 200 {
                        texts.append(trimmed)
                    }
                }
            }
        }

        func walk(_ el: AXUIElement, _ depth: Int) {
            if depth > 22 || count >= maxNodes { return }
            count += 1
            collectAttrs(el)
            for c in getKids(el) {
                if count >= maxNodes { break }
                walk(c, depth + 1)
            }
        }

        walk(root, 0)
        return (texts, count)
    }

    func scanSpecificAXElement(_ elem: AXUIElement, tag: String) {
        guard serverPort > 0 else { return }
        axQueue.async { [weak self] in
            guard let self = self, AXIsProcessTrusted() else { return }
            AXUIElementSetMessagingTimeout(elem, 0.8)
            let (texts, count) = self.collectTextsFromSubtree(elem, maxNodes: 260)
            if self.hasUsageCueStatic(texts) {
                self.postIngestUI(texts: texts, axTrusted: true, nodesVisited: count, debugInfo: "\(tag)_hit_\(count)")
            }
        }
    }

    func scanClaudeUIQuota(forceReport: Bool, deep: Bool, menuOnly: Bool = false) {
        guard serverPort > 0 else { return }
        axQueue.async { [weak self] in
            guard let self = self, !self.axScanning else { return }
            self.axScanning = true
            defer { self.axScanning = false }

            let trusted = AXIsProcessTrusted()
            if !trusted {
                if forceReport {
                    self.postIngestUI(texts: [], axTrusted: false, nodesVisited: 0, debugInfo: "untrusted")
                }
                return
            }

            guard let claudeApp = NSWorkspace.shared.runningApplications.first(where: {
                $0.bundleIdentifier == "com.anthropic.claudefordesktop"
            }) else {
                if forceReport {
                    self.postIngestUI(texts: [], axTrusted: true, nodesVisited: 0, debugInfo: "claude_not_running")
                }
                return
            }

            let pid = claudeApp.processIdentifier
            let axApp = AXUIElementCreateApplication(pid)
            AXUIElementSetMessagingTimeout(axApp, 0.8)

            func axRole(_ el: AXUIElement) -> String {
                var r: CFTypeRef?
                if AXUIElementCopyAttributeValue(el, kAXRoleAttribute as CFString, &r) == .success, let s = r as? String {
                    return s
                }
                return ""
            }

            func axChildren(_ el: AXUIElement) -> [AXUIElement] {
                for attr in [kAXChildrenAttribute, kAXVisibleChildrenAttribute, kAXContentsAttribute] {
                    var chRef: CFTypeRef?
                    if AXUIElementCopyAttributeValue(el, attr as CFString, &chRef) == .success,
                       let arr = chRef as? [AXUIElement], !arr.isEmpty {
                        return arr
                    }
                }
                return []
            }

            var texts: [String] = []
            var visited = 0

            func collectText(_ el: AXUIElement) {
                for attr in [kAXValueAttribute, kAXTitleAttribute, kAXDescriptionAttribute, kAXHelpAttribute] {
                    var ref: CFTypeRef?
                    if AXUIElementCopyAttributeValue(el, attr as CFString, &ref) == .success,
                       let s = ref as? String {
                        let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !trimmed.isEmpty && trimmed.count <= 200 {
                            texts.append(trimmed)
                        }
                    }
                }
            }

            func walkForward(_ el: AXUIElement, _ depth: Int, _ budget: Int, _ count: inout Int) {
                if depth > 22 || count >= budget { return }
                count += 1
                visited += 1
                collectText(el)
                for c in axChildren(el) {
                    if count >= budget { break }
                    walkForward(c, depth + 1, budget, &count)
                }
            }

            // 1. Check Claude's open native ✳️ TrayUsageMenuController NSMenu / popup
            var menuRoots: [AXUIElement] = []
            func addUniqueRoot(_ el: AXUIElement) {
                if !menuRoots.contains(where: { CFEqual($0, el) }) {
                    menuRoots.append(el)
                }
            }

            var focusedWin: AXUIElement?
            var focusedWinRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(axApp, kAXFocusedWindowAttribute as CFString, &focusedWinRef) == .success,
               let fw = focusedWinRef {
                focusedWin = (fw as! AXUIElement)
            }

            for ch in axChildren(axApp) {
                let r = axRole(ch)
                if r == "AXMenu" || r == "AXPopover" || r == "AXSheet" || r == "AXUnknown" {
                    addUniqueRoot(ch)
                } else if r == "AXWindow" {
                    if let fw = focusedWin, CFEqual(ch, fw) { continue }
                    addUniqueRoot(ch)
                }
            }

            var extrasRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(axApp, "AXExtrasMenuBar" as CFString, &extrasRef) == .success,
               let extras = extrasRef {
                for item in axChildren(extras as! AXUIElement) {
                    for s in axChildren(item) { addUniqueRoot(s) }
                }
            }

            let sysWide = AXUIElementCreateSystemWide()
            AXUIElementSetMessagingTimeout(sysWide, 0.5)
            var sysFocRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(sysWide, kAXFocusedUIElementAttribute as CFString, &sysFocRef) == .success,
               let sf = sysFocRef {
                var ep: pid_t = 0
                if AXUIElementGetPid(sf as! AXUIElement, &ep) == .success && ep == pid {
                    var cur = sf as! AXUIElement
                    for _ in 0..<6 {
                        let cr = axRole(cur)
                        if cr == "AXMenu" || cr == "AXPopover" {
                            addUniqueRoot(cur)
                            break
                        }
                        var parRef: CFTypeRef?
                        if AXUIElementCopyAttributeValue(cur, kAXParentAttribute as CFString, &parRef) == .success, let par = parRef {
                            cur = (par as! AXUIElement)
                        } else { break }
                    }
                }
            }

            let mouseLoc = NSEvent.mouseLocation
            if let screenH = NSScreen.screens.first?.frame.height {
                let topY = Float(screenH - mouseLoc.y)
                let mx = Float(mouseLoc.x)
                if topY >= 0 && topY < 360 {
                    for dy: Float in [0, 75, 150, 220] {
                        let py = topY + dy
                        if py > Float(screenH) - 10 { continue }
                        var hitEl: AXUIElement?
                        if AXUIElementCopyElementAtPosition(sysWide, mx, py, &hitEl) == .success, let h = hitEl {
                            var hp: pid_t = 0
                            if AXUIElementGetPid(h, &hp) == .success && hp == pid {
                                var cur = h
                                for _ in 0..<8 {
                                    let cr = axRole(cur)
                                    if cr == "AXMenu" || cr == "AXPopover" || cr == "AXWindow" {
                                        if let fw = focusedWin, CFEqual(cur, fw) { break }
                                        addUniqueRoot(cur)
                                        break
                                    }
                                    var parRef: CFTypeRef?
                                    if AXUIElementCopyAttributeValue(cur, kAXParentAttribute as CFString, &parRef) == .success, let par = parRef {
                                        cur = (par as! AXUIElement)
                                    } else { break }
                                }
                            }
                        }
                    }
                }
            }

            if !menuRoots.isEmpty {
                for mr in menuRoots.prefix(5) {
                    var cnt = 0
                    walkForward(mr, 0, 220, &cnt)
                    if self.hasUsageCueStatic(texts) {
                        self.postIngestUI(texts: texts, axTrusted: true, nodesVisited: visited, debugInfo: "menu_hit_\(visited)")
                        return
                    }
                }
            }

            if menuOnly && !forceReport {
                return
            }

            // 2. Inspect Electron windows (Radix portals at end of AXWebArea + Settings -> Usage)
            if !self.axEnabledPids.contains(pid) {
                AXUIElementSetAttributeValue(axApp, "AXManualAccessibility" as CFString, kCFBooleanTrue)
                AXUIElementSetAttributeValue(axApp, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)
                usleep(260_000)
            }

            var windows: [AXUIElement] = []
            func appendUniqueWin(_ w: AXUIElement) {
                if !windows.contains(where: { CFEqual($0, w) }) {
                    windows.append(w)
                }
            }
            var winsRef: CFTypeRef?
            if AXUIElementCopyAttributeValue(axApp, kAXWindowsAttribute as CFString, &winsRef) == .success,
               let arr = winsRef as? [AXUIElement] {
                for w in arr {
                    if let fw = focusedWin, CFEqual(w, fw) { continue }
                    appendUniqueWin(w)
                }
            }
            if let fw = focusedWin {
                appendUniqueWin(fw)
            }

            var sawPopulatedWebArea = false

            func walkWindow(_ el: AXUIElement, _ depth: Int, _ budget: Int, _ count: inout Int) {
                if depth > 22 || count >= budget { return }
                count += 1
                visited += 1
                let role = axRole(el)
                collectText(el)
                let kids = axChildren(el)
                if kids.isEmpty { return }

                if role == "AXWebArea" {
                    sawPopulatedWebArea = true
                    if kids.count > 1 {
                        for c in kids.dropFirst().suffix(10).reversed() {
                            if count >= budget { break }
                            walkForward(c, depth + 1, budget, &count)
                            if self.hasUsageCueStatic(texts) { return }
                        }
                    }
                    let rootEl = kids[0]
                    let rootKids = axChildren(rootEl)
                    if rootKids.count > 1 {
                        for c in rootKids.suffix(8).reversed() {
                            if count >= budget { break }
                            walkForward(c, depth + 2, budget, &count)
                            if self.hasUsageCueStatic(texts) { return }
                        }
                    }
                    walkForward(rootEl, depth + 1, budget, &count)
                    return
                }

                for c in kids {
                    if count >= budget { break }
                    walkWindow(c, depth + 1, budget, &count)
                    if self.hasUsageCueStatic(texts) { return }
                }
            }

            let perWinBudget = deep ? 1300 : 480
            for w in windows.prefix(4) {
                var wCount = 0
                walkWindow(w, 0, perWinBudget, &wCount)
                if self.hasUsageCueStatic(texts) { break }
            }

            if sawPopulatedWebArea {
                self.axEnabledPids.insert(pid)
            }

            let cueHit = self.hasUsageCueStatic(texts)
            if cueHit || forceReport {
                self.postIngestUI(texts: cueHit ? texts : [], axTrusted: true, nodesVisited: visited, debugInfo: cueHit ? "web_hit_\(visited)" : "web_miss_w\(windows.count)_n\(visited)")
            }
        }
    }

    func postIngestUI(texts: [String], axTrusted: Bool, nodesVisited: Int, debugInfo: String = "") {
        guard serverPort > 0, let url = URL(string: "http://127.0.0.1:\(serverPort)/api/quota/ingest-ui") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue(appToken, forHTTPHeaderField: "X-App-Token")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.timeoutInterval = 3.0
        let payload: [String: Any] = ["texts": texts, "axTrusted": axTrusted, "nodesVisited": nodesVisited, "debug": debugInfo]
        req.httpBody = try? JSONSerialization.data(withJSONObject: payload)
        URLSession.shared.dataTask(with: req) { [weak self] data, _, _ in
            guard let data = data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            let updated = obj["updated"] as? Bool ?? false
            if updated {
                DispatchQueue.main.async {
                    self?.refreshMenuBarTitle()
                    self?.refreshAllWebViews()
                }
            }
        }.resume()
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let dict = message.body as? [String: Any],
              let action = dict["action"] as? String else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self = self else { return }
            switch action {
            case "pinFloat":
                self.showFloatingWindow()
            case "unpinToPopover":
                self.floatingWindow?.orderOut(nil)
                self.showPopoverOrFallback()
            case "openMainWindow":
                self.showMainWindow()
            case "closePopover":
                if self.popover.isShown { self.popover.performClose(nil) }
            case "requestAccessibility":
                self.requestAccessibilityPermission()
            case "openFullDiskAccess":
                if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                    NSWorkspace.shared.open(url)
                }
            case "resizePopover":
                if let h = dict["height"] as? CGFloat {
                    let clamped = min(max(h, 250), 500)
                    self.popover.contentSize = NSSize(width: 332, height: clamped)
                }
            case "scanNow":
                self.scanClaudeUIQuota(forceReport: true, deep: true)
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) {
                    self.refreshMenuBarTitle()
                    self.refreshAllWebViews()
                }
            case "refreshMenuBar":
                self.refreshMenuBarTitle()
                self.refreshAllWebViews()
            default:
                break
            }
        }
    }

    func startMenuBarPoller() {
        pollTimer = Timer.scheduledTimer(withTimeInterval: 15.0, repeats: true) { [weak self] _ in
            self?.refreshMenuBarTitle()
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.refreshMenuBarTitle()
        }
    }

    func refreshMenuBarTitle() {
        guard serverPort > 0, let url = URL(string: "http://127.0.0.1:\(serverPort)/api/state") else { return }
        var req = URLRequest(url: url)
        req.setValue(appToken, forHTTPHeaderField: "X-App-Token")
        req.timeoutInterval = 3.0
        URLSession.shared.dataTask(with: req) { [weak self] data, _, _ in
            guard let data = data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            let hg = obj["hostGuard"] as? [String: Any] ?? [:]
            let vp = obj["egressProbe"] as? [String: Any] ?? [:]
            let gateState = hg["gateState"] as? String ?? "UNKNOWN"
            let initialized = obj["initialized"] as? Bool ?? false
            let ip = (vp["ip"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? (hg["liveIP"] as? String ?? "-")

            var label = "C · 待初始化"
            var tip = "宿主机 Claude 账号管家 · 出口 IP: \(ip) · 点击打开悬浮窗"

            if gateState == "BLOCKED" {
                label = "🔴 已拦截"
                tip = "宿主机 Anthropic 门禁拦截中 | 出口 IP: \(ip) | 点击查看详情"
            } else if initialized,
                      let activeId = obj["activeSlot"] as? String,
                      let slots = obj["slots"] as? [String: Any],
                      let slot = slots[activeId] as? [String: Any] {
                let name = slot["name"] as? String ?? activeId
                let quota = slot["quota"] as? [String: Any] ?? [:]
                let ipOk = obj["ipMatchesActiveSlot"] as? Bool ?? false
                let dot = ipOk ? "🟢" : "⛔"
                let fh = quota["fhPct"] as? Double
                let sd = quota["sdPct"] as? Double
                if let fhVal = fh {
                    label = "\(dot) \(name) 5h:\(Int(round(fhVal)))%"
                } else if let sdVal = sd {
                    label = "\(dot) \(name) 7d:\(Int(round(sdVal)))%"
                } else {
                    label = "\(dot) \(name)"
                }
                let fhStr = fh != nil ? "\(Int(round(fh!)))%" : "—"
                let sdStr = sd != nil ? "\(Int(round(sd!)))%" : "—"
                tip = "宿主机 · \(name) | 5h: \(fhStr) · 7d: \(sdStr) | 出口: \(ip) | 左键浮窗 / 右键菜单"
            } else if let lq = obj["liveQuota"] as? [String: Any] {
                if let fh = lq["fhPct"] as? Double {
                    label = "C · 5h:\(Int(round(fh)))%"
                    tip = "宿主机待初始化 | 当前 5h: \(Int(round(fh)))% | 出口: \(ip)"
                } else if let sd = lq["sdPct"] as? Double {
                    label = "C · 7d:\(Int(round(sd)))%"
                    tip = "宿主机待初始化 | 当前 7d: \(Int(round(sd)))% | 出口: \(ip)"
                }
            }

            DispatchQueue.main.async {
                self?.statusItem.button?.title = label
                self?.statusItem.button?.toolTip = tip
            }
        }.resume()
    }

    func callSimplePost(_ endpoint: String) {
        guard serverPort > 0, let url = URL(string: "http://127.0.0.1:\(serverPort)\(endpoint)") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue(appToken, forHTTPHeaderField: "X-App-Token")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = "{}".data(using: .utf8)
        URLSession.shared.dataTask(with: req) { [weak self] _, _, _ in
            DispatchQueue.main.async {
                self?.refreshMenuBarTitle()
                self?.refreshAllWebViews()
            }
        }.resume()
    }

    @objc func triggerScanNow() {
        scanClaudeUIQuota(forceReport: true, deep: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
            self?.refreshMenuBarTitle()
            self?.refreshAllWebViews()
        }
    }

    @objc func triggerQuickLock() {
        callSimplePost("/api/gate/lock")
    }

    @objc func triggerQuickUnlock() {
        callSimplePost("/api/gate/unlock")
    }

    @objc func quitApp() {
        NSApp.terminate(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            showPopoverOrFallback()
        }
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        pollTimer?.invalidate()
        axScanTimer?.invalidate()
        detachClaudeAXObserver()
        if let proc = serverProcess, proc.isRunning {
            proc.terminate()
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
