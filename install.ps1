# F.U.N.S. one-shot installer (Windows PowerShell).
# Copies funs.py to %LOCALAPPDATA%\Programs\FUNS, adds a `funs` shim there,
# and puts that folder on your user PATH.
# Usage: .\install.ps1              install
#        .\install.ps1 -Uninstall   remove
param([switch]$Uninstall)

$Dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$TargetDir = Join-Path $env:LOCALAPPDATA "Programs\FUNS"
$Shim = Join-Path $TargetDir "funs.cmd"

if ($Uninstall) {
    Remove-Item -Recurse -Force $TargetDir -ErrorAction SilentlyContinue
    Write-Host "funs: removed $TargetDir (remove it from your PATH manually if you added it)"
    exit 0
}

New-Item -ItemType Directory -Force $TargetDir | Out-Null
Copy-Item (Join-Path $Dir "funs.py") (Join-Path $TargetDir "funs.py") -Force
Set-Content -Path $Shim -Value '@echo off', 'python "%~dp0funs.py" %*'
python (Join-Path $TargetDir "funs.py") --version | Out-Null

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($userPath -split ";") -notcontains $TargetDir) {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$TargetDir", "User")
    Write-Host "funs: added $TargetDir to your user PATH (restart your terminal to pick it up)"
}

Write-Host "funs: installed -> $Shim"
Write-Host "funs: try it:  funs doctor   |   funs fps   |   funs web --open"
