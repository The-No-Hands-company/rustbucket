$ErrorActionPreference = "Stop"

cargo build --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$dist = Join-Path $PSScriptRoot "..\dist"
New-Item -ItemType Directory -Force -Path $dist | Out-Null

$stage = Join-Path $dist "stage"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item "target\release\rb.exe" $stage
Copy-Item "target\release\rustbucket-gui.exe" $stage
Copy-Item "README.md" $stage
Copy-Item "LICENSE-MIT" $stage
Copy-Item "LICENSE-APACHE" $stage
Copy-Item (Join-Path $PSScriptRoot "install.ps1") $stage
Copy-Item (Join-Path $PSScriptRoot "uninstall.ps1") $stage

$zipOut = Join-Path $dist "rustbucket-v1.0.0-win64.zip"
if (Test-Path $zipOut) { Remove-Item -Force $zipOut }
& "target\release\rb.exe" create $zipOut `
    "$stage\rb.exe" `
    "$stage\rustbucket-gui.exe" `
    "$stage\README.md" `
    "$stage\LICENSE-MIT" `
    "$stage\LICENSE-APACHE" `
    "$stage\install.ps1" `
    "$stage\uninstall.ps1"
Remove-Item -Recurse -Force $stage
Write-Host "Packaged $zipOut"

$iscc = @("C:\Program Files (x86)\Inno Setup 6\ISCC.exe", "C:\Program Files\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($iscc) {
    & $iscc (Join-Path $PSScriptRoot "installer.iss")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
