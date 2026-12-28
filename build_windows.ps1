# Build the one-file installer on Windows 11.
#   .\build_windows.ps1
#
# No bundle is built or embedded: hdfr owns its release tarball
# (python tools/make_bundle.py in the hdfr repo) and the operator loads it into
# the installer's page at run time.
param(
    [string]$Python = "py"
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

& $Python -m pip install --upgrade pip
& $Python -m pip install pyinstaller cryptography pyelftools
# Optional: gives the installer its own window instead of a browser tab.
try {
    & $Python -m pip install pywebview
} catch {
    Write-Warning "pywebview not installed - the exe will open a browser tab"
}

Write-Host "note: the installer ships no bundle - load one in its page at run time"

& $Python tools/selftest.py
& $Python -m PyInstaller --noconfirm --clean HDFetchRun.spec

$exe = "dist\HDFetchRun-Installer.exe"
if (-not (Test-Path $exe)) { throw "build produced no exe" }
Write-Host ""
Write-Host "built: $exe" -ForegroundColor Green
Write-Host ("size:  {0:N1} MB" -f ((Get-Item $exe).Length / 1MB))
Write-Host "Run it on the VM, then open the URL it shows."
