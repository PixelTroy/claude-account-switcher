#Requires -Version 5.1
param(
    [switch]$Run,
    [switch]$Test
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$WinRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $WinRoot
$ShellProj = Join-Path $WinRoot "shell\ClaudeHostAccountManager.csproj"
$DistDir = Join-Path $WinRoot "dist"

# Locate dotnet.exe
$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue
if (-not $dotnet) {
    foreach ($cand in @("$env:USERPROFILE\.dotnet\dotnet.exe", "C:\Program Files\dotnet\dotnet.exe")) {
        if (Test-Path $cand) { $dotnet = $cand; break }
    }
}
if (-not $dotnet) { throw "dotnet 8 SDK not found! Install .NET 8 SDK first." }

# Locate real Python 3
$py = $null
foreach ($cand in @(
    (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python" -Filter "python.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName),
    "C:\Program Files\Python312\python.exe",
    "C:\Program Files\Python311\python.exe"
)) {
    if ($cand -and (Test-Path $cand) -and ((Get-Item $cand).Length -gt 0)) { $py = $cand; break }
}
if (-not $py) { throw "Python 3 not found!" }

if ($Test) {
    Write-Host "=== Running Windows Isolated Test Suite ===" -ForegroundColor Cyan
    & $py (Join-Path $WinRoot "tests\test_windows_account_mgr.py")
    if ($LASTEXITCODE -ne 0) { throw "Windows backend tests failed!" }
}

Write-Host "=== Building C# (.NET 8) WinForms + WebView2 Tray Shell ===" -ForegroundColor Cyan
if (Test-Path $DistDir) { Remove-Item $DistDir -Recurse -Force }
& $dotnet publish $ShellProj -c Release -o $DistDir --nologo
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed!" }

New-Item -ItemType Directory -Path (Join-Path $DistDir "backend") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $DistDir "shared") -Force | Out-Null
Copy-Item (Join-Path $WinRoot "backend\server.py") (Join-Path $DistDir "backend\server.py") -Force
Copy-Item (Join-Path $RepoRoot "shared\ui.html") (Join-Path $DistDir "shared\ui.html") -Force

$exe = Join-Path $DistDir "ClaudeHostAccountManager.exe"
Write-Host "[OK] Build complete: $exe" -ForegroundColor Green

if ($Run) {
    Write-Host "Launching $exe ..." -ForegroundColor Cyan
    Start-Process -FilePath $exe -WorkingDirectory $DistDir
}
