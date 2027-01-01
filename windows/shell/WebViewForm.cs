using System;
using System.Drawing;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace ClaudeHostAccountManager;

internal enum PanelMode
{
    Popover,
    Float,
    Window
}

internal sealed class WebViewForm : Form
{
    private readonly PanelMode _mode;
    private readonly string _url;
    private readonly string _errorHtml;
    private readonly Action<string, JsonElement> _onAction;
    private readonly WebView2 _webView;
    private bool _initialized;
    private bool _reallyClosing;
    public bool ModalOpen { get; set; }

    public WebViewForm(PanelMode mode, string url, string errorHtml, Action<string, JsonElement> onAction)
    {
        _mode = mode;
        _url = url;
        _errorHtml = errorHtml;
        _onAction = onAction;

        AutoScaleMode = AutoScaleMode.Dpi;
        BackColor = Color.FromArgb(245, 245, 247);

        if (mode == PanelMode.Popover)
        {
            Text = "宿主机 Claude 账号管家";
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            ClientSize = new Size(356, 344);
            Padding = new Padding(1);
            BackColor = Color.FromArgb(205, 208, 214);
        }
        else if (mode == PanelMode.Float)
        {
            Text = "宿主机 Claude 账号管家";
            FormBorderStyle = FormBorderStyle.SizableToolWindow;
            ShowInTaskbar = false;
            TopMost = true;
            StartPosition = FormStartPosition.Manual;
            ClientSize = new Size(356, 376);
            MinimumSize = new Size(320, 300);
            PositionTopRight();
        }
        else
        {
            Text = "宿主机 Claude 账号管家 · 完整面板";
            FormBorderStyle = FormBorderStyle.Sizable;
            ShowInTaskbar = true;
            TopMost = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(1020, 760);
            MinimumSize = new Size(740, 560);
        }

        _webView = new WebView2
        {
            Dock = DockStyle.Fill
        };
        Controls.Add(_webView);

        if (mode == PanelMode.Popover)
        {
            Deactivate += (_, _) =>
            {
                // Lock popover open while any confirmation/edit/calibrate modal is open!
                if (!ModalOpen && Visible)
                {
                    Hide();
                }
            };
        }

        FormClosing += (_, e) =>
        {
            if (!_reallyClosing && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
            }
        };

        Shown += async (_, _) => await EnsureWebViewInitializedAsync();
    }

    public void ForceClose()
    {
        _reallyClosing = true;
        Close();
    }

    public void PositionAboveTray()
    {
        var wa = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1920, 1040);
        int x = Math.Max(wa.Left + 8, wa.Right - Width - 12);
        int y = Math.Max(wa.Top + 8, wa.Bottom - Height - 10);
        Location = new Point(x, y);
    }

    public void PositionTopRight()
    {
        var wa = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1920, 1040);
        int x = Math.Max(wa.Left + 8, wa.Right - Width - 16);
        int y = wa.Top + 14;
        Location = new Point(x, y);
    }

    public void ResizePopoverHeight(int logicalHeight)
    {
        if (_mode != PanelMode.Popover) return;
        float scale = DeviceDpi / 96f;
        int clamped = Math.Clamp((int)Math.Round(logicalHeight * scale), (int)(260 * scale), (int)(540 * scale));
        int width = (int)Math.Round(356 * scale);
        Size = new Size(width, clamped);
        PositionAboveTray();
    }

    private async Task EnsureWebViewInitializedAsync()
    {
        if (_initialized) return;
        _initialized = true;
        try
        {
            var userDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "ClaudeHostAccountManager",
                "WebView2Data");
            Directory.CreateDirectory(userDataDir);
            var env = await CoreWebView2Environment.CreateAsync(null, userDataDir);
            await _webView.EnsureCoreWebView2Async(env);

            var settings = _webView.CoreWebView2.Settings;
            settings.AreDefaultContextMenusEnabled = false;
            settings.IsStatusBarEnabled = false;
            settings.AreDevToolsEnabled = false;

            _webView.CoreWebView2.NavigationStarting += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Uri) &&
                    !e.Uri.StartsWith("http://127.0.0.1:", StringComparison.OrdinalIgnoreCase) &&
                    !e.Uri.StartsWith("about:", StringComparison.OrdinalIgnoreCase))
                {
                    e.Cancel = true;
                }
            };

            _webView.CoreWebView2.WebMessageReceived += (_, e) =>
            {
                try
                {
                    using var doc = JsonDocument.Parse(e.WebMessageAsJson);
                    var root = doc.RootElement;
                    if (root.ValueKind == JsonValueKind.Object &&
                        root.TryGetProperty("action", out var actProp))
                    {
                        var action = actProp.GetString() ?? "";
                        var cloned = root.Clone();
                        BeginInvoke(() => _onAction(action, cloned));
                    }
                }
                catch { }
            };

            if (!string.IsNullOrEmpty(_url))
            {
                _webView.CoreWebView2.Navigate(_url);
            }
            else
            {
                _webView.CoreWebView2.NavigateToString(_errorHtml);
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                $"初始化 Edge WebView2 失败：{ex.Message}\n请确认系统已安装 Microsoft Edge WebView2 Runtime。",
                "宿主机 Claude 账号管家",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    public void TriggerRefresh()
    {
        if (_webView.CoreWebView2 == null) return;
        try
        {
            _ = _webView.CoreWebView2.ExecuteScriptAsync("if(window.loadState)loadState(false);");
        }
        catch { }
    }
}
