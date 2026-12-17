$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\RustBucket"
$rb = Join-Path $InstallDir "rb.exe"
if (Test-Path $rb) {
    & $rb shell-uninstall
}

$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\RustBucket.lnk"
if (Test-Path $startMenu) { Remove-Item $startMenu -Force }

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath) {
    $filtered = ($userPath -split ';') | Where-Object { $_ -and $_ -ne $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", ($filtered -join ';'), "User")
}

if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
}

Write-Host "Uninstalled RustBucket."
