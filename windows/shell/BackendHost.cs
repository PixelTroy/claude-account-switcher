using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ClaudeHostAccountManager;

internal sealed class BackendHost : IDisposable
{
    private Process? _process;
    private readonly HttpClient _http;
    public int Port { get; private set; }
    public string AppToken { get; } = Guid.NewGuid().ToString("N");
    public string LastError { get; private set; } = "";

    public BackendHost()
    {
        // Strictly bypass Windows system proxy (127.0.0.1:7890) for local 127.0.0.1 API calls!
        var handler = new HttpClientHandler
        {
            UseProxy = false,
            Proxy = null
        };
        _http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(5)
        };
    }

    public string BuildUrl(string mode)
    {
        return $"http://127.0.0.1:{Port}/?token={AppToken}&mode={Uri.EscapeDataString(mode)}";
    }

    public static string? FindPythonExecutable()
    {
        var envPy = Environment.GetEnvironmentVariable("CLAUDE_HOST_MGR_PYTHON");
        if (!string.IsNullOrWhiteSpace(envPy) && IsRealExecutable(envPy))
            return envPy;

        var bundledPy = Path.Combine(AppContext.BaseDirectory, "python", "python.exe");
        if (IsRealExecutable(bundledPy))
            return bundledPy;

        var candidates = new List<string>();
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var pyRoot = Path.Combine(localApp, "Programs", "Python");
        if (Directory.Exists(pyRoot))
        {
            foreach (var dir in Directory.GetDirectories(pyRoot, "Python3*"))
            {
                candidates.Add(Path.Combine(dir, "python.exe"));
            }
            candidates.Sort(StringComparer.OrdinalIgnoreCase);
            candidates.Reverse(); // Prefer newest Python 3.x
        }

        candidates.Add(@"C:\Program Files\Python313\python.exe");
        candidates.Add(@"C:\Program Files\Python312\python.exe");
        candidates.Add(@"C:\Program Files\Python311\python.exe");
        candidates.Add(@"C:\Program Files\Python310\python.exe");

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var seg in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = seg.Trim().Trim('"');
            if (trimmed.Contains("WindowsApps", StringComparison.OrdinalIgnoreCase))
                continue;
            candidates.Add(Path.Combine(trimmed, "python.exe"));
            candidates.Add(Path.Combine(trimmed, "python3.exe"));
        }

        foreach (var cand in candidates)
        {
            if (IsRealExecutable(cand))
                return cand;
        }
        return null;
    }

    private static bool IsRealExecutable(string path)
    {
        try
        {
            if (!File.Exists(path)) return false;
            var fi = new FileInfo(path);
            return fi.Length > 0; // Skip 0-byte WindowsApps Store aliases
        }
        catch
        {
            return false;
        }
    }

    public static string? FindServerScript()
    {
        var envPath = Environment.GetEnvironmentVariable("CLAUDE_HOST_MGR_SERVER_PY");
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
            return Path.GetFullPath(envPath);

        var baseDir = AppContext.BaseDirectory;
        var probes = new[]
        {
            Path.Combine(baseDir, "backend", "server.py"),
            Path.Combine(baseDir, "server.py"),
            Path.Combine(baseDir, "..", "backend", "server.py"),
            Path.Combine(baseDir, "..", "..", "backend", "server.py"),
            Path.Combine(baseDir, "..", "..", "..", "backend", "server.py"),
            Path.Combine(baseDir, "..", "..", "..", "..", "backend", "server.py"),
            Path.Combine(Environment.CurrentDirectory, "windows", "backend", "server.py"),
            Path.Combine(Environment.CurrentDirectory, "backend", "server.py")
        };

        foreach (var p in probes)
        {
            var full = Path.GetFullPath(p);
            if (File.Exists(full))
                return full;
        }
        return null;
    }

    public bool Start()
    {
        var pythonExe = FindPythonExecutable();
        if (string.IsNullOrEmpty(pythonExe))
        {
            LastError = "未找到可用的 Python 3 解释器（请确认已安装 Python 3.10+）";
            return false;
        }

        var serverPy = FindServerScript();
        if (string.IsNullOrEmpty(serverPy))
        {
            LastError = "未找到 windows/backend/server.py 后端脚本";
            return false;
        }

        var logDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ClaudeHostAccountManager");
        Directory.CreateDirectory(logDir);
        var errLogPath = Path.Combine(logDir, "backend-stderr.log");

        var psi = new ProcessStartInfo
        {
            FileName = pythonExe,
            Arguments = $"\"{serverPy}\" --port 0",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = Path.GetDirectoryName(serverPy) ?? AppContext.BaseDirectory
        };
        psi.Environment["CLAUDE_HOST_MGR_TOKEN"] = AppToken;
        psi.Environment["PYTHONUNBUFFERED"] = "1";
        psi.Environment["PYTHONUTF8"] = "1";

        try
        {
            var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            var readyTcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);

            proc.OutputDataReceived += (_, e) =>
            {
                if (string.IsNullOrEmpty(e.Data)) return;
                var line = e.Data.Trim();
                if (line.StartsWith("READY ", StringComparison.Ordinal) &&
                    int.TryParse(line.Substring(6).Trim(), out int p) && p > 0)
                {
                    readyTcs.TrySetResult(p);
                }
            };

            var errBuilder = new StringBuilder();
            proc.ErrorDataReceived += (_, e) =>
            {
                if (e.Data == null) return;
                lock (errBuilder)
                {
                    if (errBuilder.Length < 4096) errBuilder.AppendLine(e.Data);
                }
                try { File.AppendAllText(errLogPath, e.Data + Environment.NewLine, Encoding.UTF8); } catch { }
            };

            if (!proc.Start())
            {
                LastError = "启动 Python 后端进程失败";
                return false;
            }
            _process = proc;
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            if (readyTcs.Task.Wait(TimeSpan.FromSeconds(10)))
            {
                Port = readyTcs.Task.Result;
                return true;
            }

            LastError = $"等待后端 READY 超时: {errBuilder}";
            return false;
        }
        catch (Exception ex)
        {
            LastError = $"启动后端异常: {ex.Message}";
            return false;
        }
    }

    public async Task<string?> GetStateJsonAsync(bool probe = false)
    {
        if (Port <= 0) return null;
        using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{Port}/api/state?probe={(probe ? 1 : 0)}");
        req.Headers.Add("X-App-Token", AppToken);
        try
        {
            using var resp = await _http.SendAsync(req).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;
            return await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    public async Task<bool> PostSimpleAsync(string endpoint, string jsonBody = "{}")
    {
        if (Port <= 0) return false;
        using var req = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{Port}{endpoint}");
        req.Headers.Add("X-App-Token", AppToken);
        req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
        try
        {
            using var resp = await _http.SendAsync(req).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        try
        {
            if (_process != null && !_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                _process.WaitForExit(1500);
            }
        }
        catch { }
        try { _process?.Dispose(); } catch { }
        try { _http.Dispose(); } catch { }
    }
}
