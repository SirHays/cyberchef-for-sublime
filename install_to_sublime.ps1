# Install CyberChef and Manuf packages into Sublime Text 4 Packages directory
$ErrorActionPreference = "Stop"
$srcRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$destRoot = Join-Path $env:APPDATA "Sublime Text\Packages"

if (-not (Test-Path $destRoot)) {
    New-Item -ItemType Directory -Path $destRoot | Out-Null
}

foreach ($pkg in @("CyberChef", "Manuf")) {
    $src = Join-Path $srcRoot $pkg
    $dst = Join-Path $destRoot $pkg
    if (Test-Path $dst) {
        Remove-Item -Recurse -Force $dst
    }
    Copy-Item -Recurse -Force $src $dst
    Write-Host "Installed $pkg -> $dst"
}
Write-Host "Done! Open Sublime Text and press Ctrl+Shift+P, then type 'CyberChef:' or 'Manuf:'."
