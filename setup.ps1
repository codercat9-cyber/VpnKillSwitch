# =============================================================
#  VPN Kill Switch - установка
#  Права администратора НЕ нужны: демон пишет только в HKCU
#  и слушает петлевой адрес.
# =============================================================

$ErrorActionPreference = "Stop"
$exe = Join-Path $PSScriptRoot "vpn_proxy_daemon.exe"

Write-Host ""
Write-Host "  VPN Kill Switch - установка" -ForegroundColor Cyan
Write-Host "  ---------------------------" -ForegroundColor DarkGray
Write-Host ""

if (-not (Test-Path $exe)) {
    Write-Host "  vpn_proxy_daemon.exe не найден рядом со скриптом." -ForegroundColor Red
    Write-Host "  Распакуй архив целиком и запусти снова."
    Write-Host ""
    Read-Host "  Enter чтобы закрыть"
    exit 1
}

Write-Host "  [1/4] Останавливаю старые копии, если есть..."
Get-Process -Name vpn_proxy_daemon, VpnKillUI -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 600

# Ярлык в автозагрузке запускал бы вторую копию без флага фона,
# и та просила бы первую показать окно при каждом входе в систему.
Write-Host "  [2/4] Убираю лишние ярлыки из автозагрузки..."
$lnk = Join-Path ([Environment]::GetFolderPath('Startup')) "VPN Proxy Daemon.lnk"
if (Test-Path $lnk) { Remove-Item $lnk -Force -ErrorAction SilentlyContinue }

Write-Host "  [3/4] Прописываю автозапуск (в фоне, без окна)..."
$run = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Set-ItemProperty -Path $run -Name "VPNProxyDaemon" -Value ('"' + $exe + '" --tray')

Write-Host "  [4/4] Запускаю..."
Start-Process -FilePath $exe -ArgumentList "--tray"
Start-Sleep -Seconds 3

$ok = @(Get-Process -Name vpn_proxy_daemon -ErrorAction SilentlyContinue).Count -gt 0
Write-Host ""
if ($ok) {
    Write-Host "  Готово. Значок в трее, окна нет - так и задумано." -ForegroundColor Green
    Write-Host ""
    Write-Host "  Прокси для программ:  SOCKS5  127.0.0.1  порт 1080"
    Write-Host "  Двойной клик по значку в трее откроет окно."
} else {
    Write-Host "  Демон не запустился. Попробуй вручную:" -ForegroundColor Yellow
    Write-Host "  $exe"
}
Write-Host ""
Read-Host "  Enter чтобы закрыть"
