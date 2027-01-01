using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClaudeHostAccountManager;

internal sealed class TrayAppContext : ApplicationContext
{
    private readonly BackendHost _backend;
    private readonly NotifyIcon _trayIcon;
    private readonly System.Windows.Forms.Timer _pollTimer;
    private WebViewForm? _popoverForm;
    private WebViewForm? _floatForm;
    private WebViewForm? _mainForm;
    private Icon? _currentIcon;
    private string _lastGateState = "";

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    private static extern bool DestroyIcon(IntPtr handle);

    public TrayAppContext()
    {
        _backend = new BackendHost();
        bool started = _backend.Start();

        _trayIcon = new NotifyIcon
        {
            Icon = CreateBadgeIcon(Color.FromArgb(37, 99, 235), "C"),
            Text = started ? "宿主机 Claude 账号管家 · 加载中" : "宿主机 Claude 账号管家 · 后端启动失败",
            Visible = true,
            ContextMenuStrip = BuildContextMenu()
        };
        _currentIcon = _trayIcon.Icon;

        _trayIcon.MouseUp += (_, e) =>
        {
            if (e.Button == MouseButtons.Left)
            {
                TogglePopover();
            }
        };

        _pollTimer = new System.Windows.Forms.Timer { Interval = 15000 };
        _pollTimer.Tick += async (_, _) => await RefreshTrayStateAsync();
        _pollTimer.Start();

        // Show compact popover briefly on startup (same ergonomics as macOS menubar app)
        var initTimer = new System.Windows.Forms.Timer { Interval = 350 };
        initTimer.Tick += async (_, _) =>
        {
            initTimer.Stop();
            initTimer.Dispose();
            await RefreshTrayStateAsync();
            ShowPopover();
        };
        initTimer.Start();
    }

    private ContextMenuStrip BuildContextMenu()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("打开精简悬浮窗", null, (_, _) => ShowPopover());
        menu.Items.Add("📌 置顶小浮窗", null, (_, _) => ShowFloatWindow());
        menu.Items.Add("⤢ 展开完整管理大窗", null, (_, _) => ShowMainWindow());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("立即刷新额度与 7896 出口", null, async (_, _) =>
        {
            await RefreshTrayStateAsync(probe: true);
            RefreshAllWebViews();
        });
        menu.Items.Add("立即熔断拦截宿主机 Anthropic", null, async (_, _) =>
        {
            await _backend.PostSimpleAsync("/api/gate/lock");
            await RefreshTrayStateAsync();
            RefreshAllWebViews();
        });
        menu.Items.Add("核验 7896 出口并放行", null, async (_, _) =>
        {
            await _backend.PostSimpleAsync("/api/gate/unlock", "{\"autoSwitch\":true}");
            await RefreshTrayStateAsync();
            RefreshAllWebViews();
        });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("退出宿主机 Claude 账号管家", null, (_, _) => ExitApplication());
        return menu;
    }

    private string GetErrorHtml()
    {
        var escaped = System.Net.WebUtility.HtmlEncode(_backend.LastError);
        return $"<html><body style='font-family:Segoe UI,Microsoft YaHei UI,sans-serif;padding:20px;'><h3>宿主机后端服务启动失败</h3><p style='color:#dc2626'>{escaped}</p></body></html>";
    }

    private WebViewForm EnsurePopover()
    {
        if (_popoverForm == null || _popoverForm.IsDisposed)
        {
            var url = _backend.Port > 0 ? _backend.BuildUrl("popover") : "";
            _popoverForm = new WebViewForm(PanelMode.Popover, url, GetErrorHtml(), HandleWebAction);
        }
        return _popoverForm;
    }

    private WebViewForm EnsureFloatWindow()
    {
        if (_floatForm == null || _floatForm.IsDisposed)
        {
            var url = _backend.Port > 0 ? _backend.BuildUrl("float") : "";
            _floatForm = new WebViewForm(PanelMode.Float, url, GetErrorHtml(), HandleWebAction);
        }
        return _floatForm;
    }

    private WebViewForm EnsureMainWindow()
    {
        if (_mainForm == null || _mainForm.IsDisposed)
        {
            var url = _backend.Port > 0 ? _backend.BuildUrl("window") : "";
            _mainForm = new WebViewForm(PanelMode.Window, url, GetErrorHtml(), HandleWebAction);
        }
        return _mainForm;
    }

    private void TogglePopover()
    {
        var pop = EnsurePopover();
        if (pop.Visible)
        {
            if (!pop.ModalOpen) pop.Hide();
            else pop.Activate();
        }
        else
        {
            ShowPopover();
        }
    }

    private void ShowPopover()
    {
        if (_floatForm != null && _floatForm.Visible) _floatForm.Hide();
        var pop = EnsurePopover();
        pop.PositionAboveTray();
        pop.Show();
        pop.Activate();
        pop.TriggerRefresh();
    }

    private void ShowFloatWindow()
    {
        if (_popoverForm != null && _popoverForm.Visible) _popoverForm.Hide();
        var fw = EnsureFloatWindow();
        if (!fw.Visible) fw.PositionTopRight();
        fw.Show();
        fw.Activate();
        fw.TriggerRefresh();
    }

    private void ShowMainWindow()
    {
        if (_popoverForm != null && _popoverForm.Visible) _popoverForm.Hide();
        var mw = EnsureMainWindow();
        if (mw.WindowState == FormWindowState.Minimized) mw.WindowState = FormWindowState.Normal;
        mw.Show();
        mw.Activate();
        mw.TriggerRefresh();
    }

    private void RefreshAllWebViews()
    {
        _popoverForm?.TriggerRefresh();
        _floatForm?.TriggerRefresh();
        _mainForm?.TriggerRefresh();
    }

    private async void HandleWebAction(string action, JsonElement payload)
    {
        switch (action)
        {
            case "pinFloat":
                ShowFloatWindow();
                break;
            case "unpinToPopover":
                _floatForm?.Hide();
                ShowPopover();
                break;
            case "openMainWindow":
                ShowMainWindow();
                break;
            case "closePopover":
                if (_popoverForm != null)
                {
                    _popoverForm.ModalOpen = false;
                    _popoverForm.Hide();
                }
                break;
            case "modalState":
                if (_popoverForm != null && payload.TryGetProperty("open", out var openProp))
                {
                    _popoverForm.ModalOpen = openProp.GetBoolean();
                }
                break;
            case "resizePopover":
                if (_popoverForm != null && payload.TryGetProperty("height", out var hProp) && hProp.TryGetInt32(out int h))
                {
                    _popoverForm.ResizePopoverHeight(h);
                }
                break;
            case "scanNow":
            case "refreshMenuBar":
                await RefreshTrayStateAsync();
                RefreshAllWebViews();
                break;
        }
    }

    private async Task RefreshTrayStateAsync(bool probe = false)
    {
        var raw = await _backend.GetStateJsonAsync(probe);
        if (string.IsNullOrEmpty(raw)) return;

        try
        {
            using var doc = JsonDocument.Parse(raw);
            var root = doc.RootElement;
            bool initialized = root.TryGetProperty("initialized", out var iniP) && iniP.GetBoolean();
            string gateState = "UNKNOWN";
            string liveIp = "-";
            string blockReason = "";

            if (root.TryGetProperty("hostGuard", out var hg) && hg.ValueKind == JsonValueKind.Object)
            {
                if (hg.TryGetProperty("gateState", out var gs)) gateState = gs.GetString() ?? "UNKNOWN";
                if (hg.TryGetProperty("liveIP", out var li) && !string.IsNullOrEmpty(li.GetString())) liveIp = li.GetString()!;
                if (hg.TryGetProperty("blockReason", out var br)) blockReason = br.GetString() ?? "";
            }
            if (root.TryGetProperty("egressProbe", out var ep) && ep.ValueKind == JsonValueKind.Object &&
                ep.TryGetProperty("ip", out var epIp) && !string.IsNullOrEmpty(epIp.GetString()))
            {
                liveIp = epIp.GetString()!;
            }

            Color badgeColor = Color.FromArgb(217, 119, 6); // Amber default
            string tip = $"Claude管家 待初始化 | {liveIp}";

            if (gateState == "BLOCKED")
            {
                badgeColor = Color.FromArgb(220, 38, 38); // Red
                tip = $"🔴 已拦截 | {liveIp}";
                if (_lastGateState != "BLOCKED" && !string.IsNullOrEmpty(blockReason))
                {
                    _trayIcon.ShowBalloonTip(4000, "⛔ 宿主机 Claude 门禁已拦截", blockReason, ToolTipIcon.Warning);
                }
            }
            else if (initialized &&
                     root.TryGetProperty("activeSlot", out var actP) &&
                     root.TryGetProperty("slots", out var slotsP) &&
                     slotsP.TryGetProperty(actP.GetString() ?? "", out var slot))
            {
                string name = slot.TryGetProperty("name", out var np) ? (np.GetString() ?? "槽位") : "槽位";
                bool ipOk = root.TryGetProperty("ipMatchesActiveSlot", out var ipm) && ipm.GetBoolean();
                badgeColor = ipOk ? Color.FromArgb(22, 163, 74) : Color.FromArgb(220, 38, 38);
                string qPart = "";
                if (slot.TryGetProperty("quota", out var q) && q.ValueKind == JsonValueKind.Object)
                {
                    if (q.TryGetProperty("fhPct", out var fh) && fh.ValueKind == JsonValueKind.Number)
                        qPart = $" 5h:{Math.Round(fh.GetDouble())}%";
                    else if (q.TryGetProperty("sdPct", out var sd) && sd.ValueKind == JsonValueKind.Number)
                        qPart = $" 7d:{Math.Round(sd.GetDouble())}%";
                }
                tip = $"{(ipOk ? "🟢" : "⛔")} {name}{qPart} | {liveIp}";
            }
            else if (gateState == "ALLOW")
            {
                badgeColor = Color.FromArgb(37, 99, 235); // Blue ready
                tip = $"Claude管家 待初始化 | {liveIp}";
            }

            _lastGateState = gateState;
            UpdateTrayVisual(badgeColor, tip);
        }
        catch { }
    }

    private void UpdateTrayVisual(Color bgColor, string tooltip)
    {
        // NotifyIcon.Text strictly caps at 63 chars on Windows WinForms!
        var safeTip = tooltip.Length > 63 ? tooltip.Substring(0, 62) + "…" : tooltip;
        var newIcon = CreateBadgeIcon(bgColor, "C");
        var oldIcon = _currentIcon;
        _trayIcon.Icon = newIcon;
        _trayIcon.Text = safeTip;
        _currentIcon = newIcon;
        if (oldIcon != null)
        {
            try
            {
                var h = oldIcon.Handle;
                oldIcon.Dispose();
                DestroyIcon(h);
            }
            catch { }
        }
    }

    private static Icon CreateBadgeIcon(Color bgColor, string letter)
    {
        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);

        using (var brush = new SolidBrush(bgColor))
        {
            g.FillEllipse(brush, 2, 2, 28, 28);
        }
        using (var pen = new Pen(Color.FromArgb(220, 255, 255, 255), 1.5f))
        {
            g.DrawEllipse(pen, 2, 2, 28, 28);
        }
        using (var font = new Font("Segoe UI", 16f, FontStyle.Bold, GraphicsUnit.Pixel))
        using (var txtBrush = new SolidBrush(Color.White))
        {
            var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
            g.DrawString(letter, font, txtBrush, new RectangleF(0, 1, 32, 31), sf);
        }

        IntPtr hIcon = bmp.GetHicon();
        return Icon.FromHandle(hIcon);
    }

    private void ExitApplication()
    {
        _pollTimer.Stop();
        _trayIcon.Visible = false;
        _popoverForm?.ForceClose();
        _floatForm?.ForceClose();
        _mainForm?.ForceClose();
        _backend.Dispose();
        ExitThread();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _pollTimer.Dispose();
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _backend.Dispose();
        }
        base.Dispose(disposing);
    }
}
