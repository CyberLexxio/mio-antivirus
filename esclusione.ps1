# Dice alla protezione di Windows di non ricontrollare i file letti dal motore di Mio Antivirus.
# Riguarda solo quel programma, con il suo percorso completo. La disinstallazione la toglie.
param([ValidateSet('aggiungi', 'togli')][string]$Azione = 'aggiungi')
$ErrorActionPreference = 'Stop'
$motore = Join-Path $env:ProgramFiles 'ClamAV\clamd.exe'
$segno = Join-Path $env:ProgramFiles 'MioAntivirus\esclusione.txt'
try {
    if ($Azione -eq 'togli') {
        Remove-MpPreference -ExclusionProcess $motore
        exit 0
    }
    if (-not (Test-Path -LiteralPath $motore)) { throw 'motore non trovato' }
    # Se la protezione di Windows non gira (per esempio perche' c'e' un altro antivirus) non c'e' niente da escludere
    $servizio = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
    if (-not $servizio -or "$($servizio.Status)" -ne 'Running') {
        Set-Content -LiteralPath $segno -Value 'assente' -Encoding ASCII
        Write-Host 'La protezione di Windows non e'' attiva: niente da escludere.'
        exit 0
    }
    Add-MpPreference -ExclusionProcess $motore
    if (@((Get-MpPreference).ExclusionProcess) -notcontains $motore) { throw 'Windows non l''ha registrata' }
    Set-Content -LiteralPath $segno -Value 'si' -Encoding ASCII
    exit 0
} catch {
    $perche = "$($_.Exception.Message)" -replace '\s+', ' '
    if ($Azione -eq 'aggiungi') {
        Set-Content -LiteralPath $segno -Value "no: $perche" -Encoding UTF8 -ErrorAction SilentlyContinue
    }
    Write-Host "Esclusione del motore non riuscita: $perche"
    exit 1
}
