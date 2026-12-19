# Crea la carpeta portable target\release\rd-app a partir del binario release.
# Uso: powershell -ExecutionPolicy Bypass -File packaging\empaquetar_portable.ps1
$ErrorActionPreference = "Stop"
$raiz = Split-Path -Parent $PSScriptRoot
Push-Location $raiz
try {
    cargo build --release -p rd-app
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release -p rd-app falló" }
    $destino = Join-Path $raiz "target\release\rd-app"
    New-Item -ItemType Directory -Force -Path $destino | Out-Null
    Copy-Item -Force (Join-Path $raiz "target\release\rd-app.exe") (Join-Path $destino "rd-app.exe")
    Copy-Item -Force (Join-Path $raiz "packaging\README_PORTABLE.txt") (Join-Path $destino "README.txt")
    Write-Host "Carpeta portable lista en $destino"
    Write-Host "Instalador opcional (si tienes Inno Setup): iscc packaging\rd-app.iss"
} finally {
    Pop-Location
}
