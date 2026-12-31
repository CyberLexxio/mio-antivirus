# Chiude Mio Antivirus e il suo motore prima di installare la nuova versione
$ErrorActionPreference = 'SilentlyContinue'
try {
    $c = New-Object Net.Sockets.TcpClient('127.0.0.1', 47831)
    $b = [Text.Encoding]::ASCII.GetBytes('quit')
    $c.GetStream().Write($b, 0, $b.Length)
    $c.Close()
    Start-Sleep -Seconds 3
} catch {}
for ($i = 0; $i -lt 10; $i++) {
    $open = @(Get-CimInstance Win32_Process | Where-Object {
        ($_.Name -match '^(python|pythonw|py|pyw)[\d.]*\.exe$' -and $_.CommandLine -like '*mio_antivirus*') -or
        (($_.Name -eq 'clamd.exe' -or $_.Name -eq 'clamscan.exe') -and $_.CommandLine -like '*.mio_antivirus*') })
    if ($open.Count -eq 0) { exit 0 }
    $open | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Start-Sleep -Seconds 1
}
exit 1
