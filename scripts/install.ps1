# Pasang (atau copot dengan -Uninstall) Moonronda di Windows.
# Jalankan di PowerShell administrator dari paket rilis, atau setelah `cargo build --release`.
[CmdletBinding()]
param([switch]$Uninstall)
$ErrorActionPreference = 'Stop'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $admin) { throw 'Jalankan sebagai Administrator.' }

$target = Join-Path $env:ProgramFiles 'Moonronda'
$data = Join-Path $env:ProgramData 'Moonronda'

if (Get-Service rondad -ErrorAction SilentlyContinue) {
    Stop-Service rondad -ErrorAction SilentlyContinue
    sc.exe delete rondad | Out-Null
    Start-Sleep -Seconds 2
}
if ($Uninstall) {
    Remove-Item $target -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Dicopot. Data di $data tidak dihapus."
    return
}

# Paket rilis menaruh biner di akar; hasil build sendiri ada di target\release.
$build = Join-Path $PSScriptRoot '..'
if (-not (Test-Path (Join-Path $build 'rondad.exe'))) { $build = Join-Path $build 'target\release' }
New-Item -ItemType Directory -Force $target | Out-Null
Copy-Item (Join-Path $build 'ronda.exe'), (Join-Path $build 'rondad.exe') $target -Force

# Pengguna biasa bisa membuat folder di ProgramData, jadi pemilik dan ACL diatur ulang:
# hanya SYSTEM (S-1-5-18) dan Administrators (S-1-5-32-544).
if (Test-Path $data) {
    if ((Get-Item $data).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$data adalah junction/symlink; periksa dulu." }
} else {
    New-Item -ItemType Directory $data | Out-Null
}
icacls $data /setowner '*S-1-5-32-544' /T /L | Out-Null
if ($LASTEXITCODE) { throw 'gagal mengatur pemilik folder data' }
icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE) { throw 'gagal mengatur ACL folder data' }

New-Service -Name rondad -DisplayName 'Moonronda daemon' -StartupType Automatic `
    -BinaryPathName "`"$target\rondad.exe`" --service" | Out-Null
sc.exe failure rondad reset= 86400 actions= restart/10000 | Out-Null
Start-Service rondad
Write-Host "Selesai. Coba (PowerShell administrator): & `"$target\ronda.exe`" daemon ping"
