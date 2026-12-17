$ErrorActionPreference = "Stop"

$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\RustBucket"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$Src = $PSScriptRoot
foreach ($f in @("rb.exe", "rustbucket-gui.exe", "README.md", "LICENSE-MIT", "LICENSE-APACHE", "uninstall.ps1")) {
    $cand = Join-Path $Src $f
    if (Test-Path $cand) {
        Copy-Item $cand $InstallDir -Force
    }
}

# Add to user PATH
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
if (($userPath -split ';') -notcontains $InstallDir) {
    $newPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
}

# Start Menu shortcut
$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\RustBucket.lnk"
$wsh = New-Object -ComObject WScript.Shell
$sc = $wsh.CreateShortcut($startMenu)
$sc.TargetPath = Join-Path $InstallDir "rustbucket-gui.exe"
$sc.WorkingDirectory = $InstallDir
$sc.Save()

# Explorer context menu & file associations
& (Join-Path $InstallDir "rb.exe") shell-install

Write-Host "Installed RustBucket to $InstallDir"
