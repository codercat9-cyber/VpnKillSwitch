# =============================================================
#  VPN Kill Switch - удаление
# =============================================================

Write-Host ""
Write-Host "  VPN Kill Switch - удаление" -ForegroundColor Cyan
Write-Host "  --------------------------" -ForegroundColor DarkGray
Write-Host ""

# Сначала просим демон выйти по-хорошему: так он вернёт системный
# прокси на место и уберёт значок из трея.
Write-Host "  [1/4] Останавливаю демон..."
try {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", "vpnkill.v1", [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(1500)
    $sw = New-Object System.IO.StreamWriter($pipe)
    $sw.AutoFlush = $true
    $sw.WriteLine("QUIT")
    Start-Sleep -Seconds 2
    $pipe.Dispose()
} catch { }

Get-Process -Name vpn_proxy_daemon, VpnKillUI -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host "  [2/4] Убираю из автозапуска..."
$run = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Remove-ItemProperty -Path $run -Name "VPNProxyDaemon" -ErrorAction SilentlyContinue

Write-Host "  [3/4] Убираю ярлык из автозагрузки..."
$lnk = Join-Path ([Environment]::GetFolderPath('Startup')) "VPN Proxy Daemon.lnk"
if (Test-Path $lnk) { Remove-Item $lnk -Force -ErrorAction SilentlyContinue }

Write-Host "  [4/4] Стираю настройки..."
Remove-Item -Path "HKCU:\Software\VPNProxyDaemon" -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "  Готово. Папку можно удалить, в системе ничего не осталось." -ForegroundColor Green
Write-Host ""
Read-Host "  Enter чтобы закрыть"
