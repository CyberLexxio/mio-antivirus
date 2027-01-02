# Dice alla protezione di Windows di non ricontrollare i file letti dal motore di Mio Antivirus.
# Riguarda solo quel programma, con il suo percorso completo. La disinstallazione la toglie.
param([ValidateSet('aggiungi', 'togli')][string]$Azione = 'aggiungi', [string]$Lingua = 'it')
$ErrorActionPreference = 'Stop'
$motore = Join-Path $env:ProgramFiles 'ClamAV\clamd.exe'
$segno = Join-Path $env:ProgramFiles 'MioAntivirus\esclusione.txt'

# le due scritte che possono comparire nella finestra del Setup, in UTF-16 cosi' si leggono tutti gli alfabeti
$testi = @{
    'it' = "La protezione di Windows non è attiva: niente da escludere.", "Esclusione del motore non riuscita: {0}"
    'en' = "Windows protection is not active: nothing to exclude.", "Could not exclude the engine: {0}"
    'es' = "La protección de Windows no está activa: no hay nada que excluir.", "No se pudo excluir el motor: {0}"
    'fr' = "La protection Windows n'est pas active : rien à exclure.", "Impossible d'exclure le moteur : {0}"
    'de' = "Der Windows-Schutz ist nicht aktiv: nichts auszuschließen.", "Die Engine konnte nicht ausgeschlossen werden: {0}"
    'pt' = "A proteção do Windows não está ativa: nada a excluir.", "Não foi possível excluir o motor: {0}"
    'pl' = "Ochrona Windows nie jest aktywna: nie ma czego wykluczać.", "Nie udało się wykluczyć silnika: {0}"
    'ru' = "Защита Windows не активна: исключать нечего.", "Не удалось добавить движок в исключения: {0}"
    'zh' = "Windows 保护未启用：无需添加排除项。", "无法将引擎加入排除项：{0}"
    'ja' = "Windows の保護は有効ではありません。除外するものはありません。", "エンジンを除外できませんでした: {0}"
}
$testo = $testi[$Lingua]
if (-not $testo) { $testo = $testi['it'] }
function Say($riga) {
    if (-not $script:uscita) {
        $script:uscita = New-Object IO.StreamWriter([Console]::OpenStandardOutput(), (New-Object Text.UnicodeEncoding($false, $true)))
        $script:uscita.AutoFlush = $true
    }
    # nella finestra del Setup i nomi dei motori non compaiono mai
    $script:uscita.WriteLine(("$riga" -replace '(?i)\b(fresh)?clam\w*|\byara[\w-]*', '***'))
}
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
        Say $testo[0]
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
    Say ([string]::Format($testo[1], $perche))
    exit 1
}
