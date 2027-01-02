param([string]$Lingua = 'it')   # la lingua scelta nel Setup

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$env:PYTHONUNBUFFERED = '1'   # cosi' le righe di pip compaiono man mano
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$here       = Split-Path -Parent $MyInvocation.MyCommand.Path
$installDir = Join-Path $env:ProgramFiles 'MioAntivirus'
$clamDir    = Join-Path $env:ProgramFiles 'ClamAV'
$clamExe    = Join-Path $clamDir 'clamscan.exe'
$is64       = [Environment]::Is64BitOperatingSystem   # Windows 10 esiste anche a 32 bit
$pySuffisso = if ($is64) { '-amd64' } else { '' }

# ------------------------------------------------------------ scritte nella finestra del Setup
# Lo script gira nascosto: quello che scrive compare dentro la finestra del Setup, in UTF-16 cosi' si leggono tutti
# gli alfabeti. Le stesse righe vengono salvate, per l'assistenza.
$uscita = New-Object IO.StreamWriter([Console]::OpenStandardOutput(), (New-Object Text.UnicodeEncoding($false, $true)))
$uscita.AutoFlush = $true
$registro = $null
try {
    $logDir = Join-Path $env:USERPROFILE '.mio_antivirus'
    New-Item -ItemType Directory -Force $logDir | Out-Null
    $registro = New-Object IO.StreamWriter((Join-Path $logDir 'installazione.log'), $false, [Text.Encoding]::Unicode)
    $registro.AutoFlush = $true
} catch {}

function Log($riga) {
    if ($registro) { try { $registro.WriteLine("$riga") } catch {} }
}

# nella finestra del Setup i nomi dei motori non compaiono mai; il registro su disco resta completo, per l'assistenza
function Say($riga) {
    $uscita.WriteLine(("$riga" -replace '(?i)\b(fresh)?clam\w*|\byara[\w-]*', '***'))
    Log $riga
}

# le traduzioni stanno in messaggi_setup.json; in italiano non servono
$messaggi = $null
if ($Lingua -ne 'it') {
    try {
        $tutti = Get-Content -LiteralPath (Join-Path $here 'messaggi_setup.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $messaggi = $tutti.$Lingua
    } catch {}
}
function T([string]$testo) {
    if ($messaggi) {
        $voce = $messaggi.PSObject.Properties[$testo]
        if ($voce) { $testo = "$($voce.Value)" }
    }
    if ($args.Count) { return [string]::Format($testo, [object[]]$args) }
    return $testo
}

function Step($t) { Say ''; Say "== $t ==" }

function Refresh-Path {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' +
                [Environment]::GetEnvironmentVariable('Path', 'User')
}

# ------------------------------------------------------------ programmi a riga di comando
# Questo script gira nascosto e quello che scrive finisce dentro la finestra del Setup. I programmi qui sotto
# mandano gli avvisi su "stderr": senza questo, PowerShell li prenderebbe per errori dell'installazione.
function Invoke-Tool([scriptblock]$command, [switch]$Quiet) {
    $ErrorActionPreference = 'Continue'
    & $command 2>&1 | ForEach-Object { if (-not $Quiet) { Log "$_" } }   # le righe tecniche restano nel registro
}

# freshclam scarica piu' file uno dopo l'altro: nella finestra del Setup compare una sola percentuale per tutti.
# Le sue righe restano solo nel registro.
function Update-ClamDatabase($exe) {
    $ErrorActionPreference = 'Continue'
    $unit = @{ 'B' = 1; 'KiB' = 1KB; 'MiB' = 1MB; 'GiB' = 1GB }
    $peso = @{ 'daily' = 30; 'main' = 68; 'bytecode' = 2 }   # quanto vale ogni file sul totale
    $fatto = 0; $file = 'main'; $shown = 0; $pausa = ''
    & $exe --stdout --show-progress 2>&1 | ForEach-Object {
        $line = ("$_" -replace '\x1b\[[\d;?]*[A-Za-z]', '').Trim()
        $percent = 0
        if ($line -match '([\d.]+)(B|KiB|MiB|GiB)/([\d.]+)(B|KiB|MiB|GiB)$') {
            $done = [double]$Matches[1] * $unit[$Matches[2]]
            $total = [double]$Matches[3] * $unit[$Matches[4]]
            if ($total -ge 5MB) { $percent = $fatto + [int][math]::Floor($peso[$file] * $done / $total) }
        }
        elseif ($line) {
            Log $line
            # il server puo' mettere in pausa i download di questo computer senza che risulti un errore
            if ($line -match 'cool-down until after:\s*(\d{4})-(\d\d)-(\d\d) (\d\d:\d\d)') {
                $pausa = T '{0} del {1}' $Matches[4] "$($Matches[3])/$($Matches[2])"
            }
            if ($line -match '^(daily|main|bytecode) database available for ') { $file = $Matches[1] }
            elseif ($line -match '^(daily|main|bytecode)(\.c[vl]d)? (updated|database is up.to.date)') {
                $fatto = [math]::Min(100, $fatto + $peso[$Matches[1]]); $percent = $fatto
            }
        }
        if ($percent -ge $shown + 10 -and $percent -lt 100) {
            $shown = $percent
            Say (T '   scaricato {0}%' $percent)
        }
    }
    if ($pausa) {
        Say (T 'Firme del motore NON aggiornate: il server ha messo in pausa i download fino alle {0}.' $pausa)
        Say (T 'Non serve fare niente: dopo quell''ora ci riprova il programma, da solo.')
    }
    elseif ($LASTEXITCODE -eq 0) { Say (T '   scaricato {0}%' 100) }
}

function Test-Url($u) {
    try {
        $r = Invoke-WebRequest $u -Method Head -UseBasicParsing -TimeoutSec 20
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}

# ------------------------------------------------------------ programmi installati (per rimuovere le vecchie versioni)
function Get-UninstallEntries {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
              'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
              'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($k in $keys) {
        Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } |
            Select-Object DisplayName, DisplayVersion, UninstallString, QuietUninstallString, PSChildName
    }
}

# ------------------------------------------------------------ Python: versione installata
function Get-PyInfo($exe) {
    try {
        $v = (& $exe -c "import sys,tkinter;print('.'.join(map(str,sys.version_info[:3])))" 2>$null)
        if ($LASTEXITCODE -eq 0 -and $v) {
            $txt = ("$($v | Select-Object -First 1)").Trim()
            return [pscustomobject]@{ Path = $exe; Version = [version]$txt }
        }
    } catch {}
    return $null
}

function Find-Python {
    Refresh-Path
    $cands = @()
    try {
        $p = (& py -3 -c "import sys;print(sys.executable)" 2>$null)
        if ($LASTEXITCODE -eq 0 -and $p) { $cands += ("$($p | Select-Object -First 1)").Trim() }
    } catch {}
    $cands += Get-ChildItem "$env:ProgramFiles\Python3*\python.exe" -ErrorAction SilentlyContinue | ForEach-Object FullName
    $cands += Get-ChildItem "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe" -ErrorAction SilentlyContinue | ForEach-Object FullName
    $infos = @()
    foreach ($c in ($cands | Select-Object -Unique)) {
        $i = Get-PyInfo $c
        if ($i) { $infos += $i }
    }
    if (-not $infos) { return $null }
    return ($infos | Sort-Object Version -Descending | Select-Object -First 1)
}

# ------------------------------------------------------------ Python: ultima versione disponibile
function Get-LatestPython {
    $cands = @()
    try {
        $list = Invoke-RestMethod 'https://endoflife.date/api/python.json' -Headers @{ 'User-Agent' = 'MioAntivirus' } -TimeoutSec 20
        foreach ($e in $list) {
            if ("$($e.latest)" -match '^\d+\.\d+\.\d+$') { $cands += [version]"$($e.latest)" }
        }
    } catch {}
    if (-not $cands) {
        try {
            $html = (Invoke-WebRequest 'https://www.python.org/ftp/python/' -UseBasicParsing -TimeoutSec 30).Content
            $cands = [regex]::Matches($html, 'href="(\d+\.\d+\.\d+)/"') |
                     ForEach-Object { [version]$_.Groups[1].Value } |
                     Sort-Object -Descending | Select-Object -First 8
        } catch {}
    }
    # a 32 bit mi fermo alla serie 3.14: per questa i componenti a 32 bit ci sono di sicuro
    if (-not $is64) { $cands = $cands | Where-Object { $_.Major -eq 3 -and $_.Minor -le 14 } }
    # prendo la prima versione che ha davvero l'installer finale per Windows (esclude beta e release solo-sorgenti)
    foreach ($v in ($cands | Select-Object -First 6)) {
        if (Test-Url "https://www.python.org/ftp/python/$v/python-$v$pySuffisso.exe") { return $v }
    }
    return $null
}

function Remove-OldPython($old) {
    $bit = if ($is64) { 64 } else { 32 }
    $name = "Python $($old.Version) ($bit-bit)"
    $e = Get-UninstallEntries | Where-Object { $_.DisplayName -eq $name } | Select-Object -First 1
    if (-not $e) {
        Say (T 'Non trovo la vecchia versione {0} tra i programmi installati: la lascio dov''è.' $old.Version)
        return
    }
    Say (T 'Rimuovo la vecchia versione di Python ({0})...' $old.Version)
    $cmd = if ($e.QuietUninstallString) { "$($e.QuietUninstallString)" } else { "$($e.UninstallString) /quiet" }
    $exe = $null
    $args2 = ''
    if ($cmd -match '^\s*"([^"]+)"\s*(.*)$') { $exe = $Matches[1]; $args2 = $Matches[2] }
    elseif ($cmd -match '^\s*(\S+)\s*(.*)$') { $exe = $Matches[1]; $args2 = $Matches[2] }
    if (-not $exe -or -not (Test-Path $exe)) {
        Say (T 'Programma di disinstallazione non trovato: lascio la vecchia versione.')
        return
    }
    if ($args2 -notmatch '/quiet|/passive') { $args2 = "$args2 /quiet" }
    $r = Start-Process $exe -ArgumentList $args2 -Wait -PassThru
    if ($r.ExitCode -ne 0 -and $r.ExitCode -ne 3010) {
        Say (T 'Rimozione della vecchia versione non riuscita (codice {0}): la lascio.' $r.ExitCode)
        return
    }
    # cartella rimasta dopo la disinstallazione
    $oldDir = Split-Path $old.Path
    if ((Test-Path $oldDir) -and ((Split-Path $oldDir -Leaf) -match '^Python3\d+$')) {
        try { Remove-Item $oldDir -Recurse -Force -ErrorAction Stop }
        catch { Say (T 'Non riesco a cancellare la cartella {0}.' $oldDir) }
    }
    Say (T 'Vecchia versione di Python rimossa.')
}

function Install-Python($ver) {
    $exe = Join-Path $env:TEMP "python-$ver$pySuffisso.exe"
    Say (T 'Scarico Python {0} da python.org...' $ver)
    Invoke-WebRequest "https://www.python.org/ftp/python/$ver/python-$ver$pySuffisso.exe" -OutFile $exe -UseBasicParsing
    Say (T 'Installo Python {0} (può richiedere qualche minuto)...' $ver)
    $r = Start-Process $exe -ArgumentList '/quiet', 'InstallAllUsers=1', 'PrependPath=1', 'Include_tcltk=1', 'Include_launcher=1' -Wait -PassThru
    if ($r.ExitCode -ne 0 -and $r.ExitCode -ne 3010) { throw (T 'Installazione di Python {0} fallita (codice {1}).' $ver $r.ExitCode) }
}

# ------------------------------------------------------------ ClamAV
function Get-ClamInstalledVersion {
    if (-not (Test-Path $clamExe)) { return $null }
    try {
        $out = ("$(& $clamExe --version 2>$null | Select-Object -First 1)")
        if ($out -match 'ClamAV (\d+\.\d+\.\d+)') { return [version]$Matches[1] }
    } catch {}
    return $null
}

function Get-ClamMsi($asset) {
    $msi = Join-Path $env:TEMP $asset.name
    Log "scarico $($asset.name)"
    Say (T 'Scarico il motore principale...')
    Invoke-WebRequest $asset.browser_download_url -OutFile $msi -UseBasicParsing
    return $msi
}

function Install-ClamMsi($msi) {
    Say (T 'Installo il motore principale...')
    $r = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart' -Wait -PassThru
    if ($r.ExitCode -ne 0 -and $r.ExitCode -ne 3010) { throw (T 'Installazione del motore principale fallita (codice {0}).' $r.ExitCode) }
}

function Install-Clam($asset) {
    $msi = Get-ClamMsi $asset
    Install-ClamMsi $msi
}

function Remove-OldClam {
    $e = Get-UninstallEntries | Where-Object { $_.DisplayName -match '^ClamAV' } | Select-Object -First 1
    if (-not $e) { return $false }
    $guid = $null
    if ("$($e.PSChildName)" -match '^\{[0-9A-Fa-f\-]{36}\}$') { $guid = "$($e.PSChildName)" }
    elseif ("$($e.UninstallString)" -match '(\{[0-9A-Fa-f\-]{36}\})') { $guid = $Matches[1] }
    if (-not $guid) { return $false }
    $r = Start-Process msiexec.exe -ArgumentList '/x', $guid, '/qn', '/norestart' -Wait -PassThru
    return ($r.ExitCode -eq 0 -or $r.ExitCode -eq 3010)
}

# tutto il resto passa da Say, anche un'uscita non prevista: cosi' la finestra del Setup resta leggibile
& {
try {
    # chiudo l'antivirus se e' gia' aperto, cosi' si puo' aggiornare
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -match '^pythonw?\.exe$' -and $_.CommandLine -like '*mio_antivirus*') -or
        ($_.Name -eq 'clamd.exe' -and $_.CommandLine -like '*.mio_antivirus*')
    } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

    # ============================================================ 1) Python
    Step '1/5 Python'
    $info = Find-Python
    if ($info) { Say (T 'Python installato: {0}' $info.Version) }
    else { Say (T 'Python non trovato.') }

    Say (T 'Controllo l''ultima versione disponibile...')
    $latestPy = Get-LatestPython
    if ($latestPy) { Say (T 'Ultima versione: {0}' $latestPy) }
    else { Say (T 'Non riesco a controllare l''ultima versione di Python.') }

    if (-not $info) {
        # non c'e' Python: installo l'ultima versione (o una versione sicura se il controllo fallisce)
        $target = if ($latestPy) { $latestPy } else { '3.12.8' }
        try { Install-Python $target }
        catch {
            Say (T 'Installazione da python.org non riuscita: {0}' $_.Exception.Message)
            if (Get-Command winget -ErrorAction SilentlyContinue) {
                Say (T 'Provo con winget...')
                try { Invoke-Tool { winget install -e --id Python.Python.3.12 --silent --accept-package-agreements --accept-source-agreements } } catch {}
            }
        }
        $info = Find-Python
        if (-not $info) { throw (T 'Installazione di Python non riuscita.') }
    }
    elseif ($latestPy -and $info.Version -lt $latestPy) {
        Say (T 'Aggiorno Python da {0} a {1}...' $info.Version $latestPy)
        $old = $info
        try {
            Install-Python $latestPy
            $new = Find-Python
            if ($new -and $new.Version -gt $old.Version) {
                $info = $new
                if ((Split-Path $new.Path) -ne (Split-Path $old.Path)) {
                    # la nuova versione sta in una cartella diversa: tolgo la vecchia
                    Remove-OldPython $old
                    $chk = Find-Python
                    if ($chk) { $info = $chk }
                } else {
                    Say (T 'Python aggiornato sul posto: la vecchia versione è stata sostituita.')
                }
            } else {
                Say (T 'La nuova versione non risulta installata: tengo quella attuale.')
            }
        } catch {
            Say (T 'Aggiornamento di Python non riuscito, continuo con la versione attuale: {0}' $_.Exception.Message)
        }
    }
    else {
        Say (T 'Python è già aggiornato.')
    }
    $py = $info.Path
    Say (T 'Python pronto: {0}  ({1})' $info.Version $py)
    $pyw = Join-Path (Split-Path $py) 'pythonw.exe'

    # componenti per l'icona vicino all'orologio (se non riesce, il programma funziona lo stesso)
    Say (T 'Installo i componenti per l''icona vicino all''orologio...')
    try {
        Invoke-Tool { & $py -m pip install --upgrade --disable-pip-version-check --progress-bar off pystray pillow }
        if ($LASTEXITCODE -ne 0) { Say (T 'Componenti dell''icona non installati.') }
    } catch { Say (T 'Componenti dell''icona non installati.') }

    # secondo motore di riconoscimento (se non riesce, il programma funziona lo stesso con gli altri)
    if ($is64) {
        Say (T 'Installo il secondo motore...')
        try {
            Invoke-Tool { & $py -m pip install --upgrade --disable-pip-version-check --progress-bar off --only-binary=:all: --no-cache-dir yara-x }
            if ($LASTEXITCODE -ne 0) { Say (T 'Secondo motore non installato.') }
        } catch { Say (T 'Secondo motore non installato.') }
    } else {
        Say (T 'Sui computer a 32 bit il secondo motore non è disponibile: gli altri funzionano.')
    }

    # terzo motore: intelligenza artificiale per i programmi (il modello poi lo scarica il programma)
    Say (T 'Installo il terzo motore...')
    try {
        Invoke-Tool { & $py -m pip install --upgrade --disable-pip-version-check --progress-bar off --only-binary=numpy,pefile --no-cache-dir numpy pefile 'signify==0.7.1' }
        if ($LASTEXITCODE -ne 0) { Say (T 'Terzo motore non installato.') }
    } catch { Say (T 'Terzo motore non installato.') }

    # ============================================================ 2) Motore principale
    Step (T '2/5 Motore principale')
    $installed = Get-ClamInstalledVersion
    Log "versione installata: $installed"
    if ($installed -or (Test-Path $clamExe)) { Say (T 'Motore principale già presente.') }
    else { Say (T 'Motore principale da installare.') }

    $latestClam = $null
    $asset = $null
    Say (T 'Controllo l''ultima versione disponibile...')
    try {
        $rel = Invoke-RestMethod 'https://api.github.com/repos/Cisco-Talos/clamav/releases/latest' -Headers @{ 'User-Agent' = 'MioAntivirus' } -TimeoutSec 30
        if ("$($rel.tag_name)" -match '(\d+\.\d+\.\d+)') { $latestClam = [version]$Matches[1] }
        $pacchetto = if ($is64) { 'win\.x64\.msi$' } else { 'win\.win32\.msi$' }
        $asset = $rel.assets | Where-Object { $_.name -match $pacchetto } | Select-Object -First 1
        if ($latestClam) { Log "ultima versione disponibile: $latestClam" }
    } catch {
        Log $_.Exception.Message
        Say (T 'Non riesco a controllare se il motore principale è aggiornato.')
    }

    if (-not (Test-Path $clamExe)) {
        if (-not $asset) { throw (T 'Non riesco a scaricare il motore principale. Controlla la connessione e rilancia questo file.') }
        Install-Clam $asset
    }
    elseif ($installed -and $latestClam -and $asset -and $installed -lt $latestClam) {
        Say (T 'Aggiorno il motore principale...')
        $bak = Join-Path $env:TEMP 'clam_db_bak'
        $dbDir = Join-Path $clamDir 'database'
        $msi = $null
        try {
            $msi = Get-ClamMsi $asset
            # tengo da parte il database gia' scaricato, cosi' non va riscaricato tutto
            if (Test-Path $bak) { Remove-Item $bak -Recurse -Force -ErrorAction SilentlyContinue }
            if (Test-Path $dbDir) { Move-Item $dbDir $bak -Force -ErrorAction SilentlyContinue }
            Say (T 'Rimuovo la vecchia versione del motore principale...')
            if (Remove-OldClam) { Say (T 'Vecchia versione rimossa.') }
            else { Say (T 'Non riesco a rimuovere la vecchia versione: installo la nuova sopra.') }
            Install-ClamMsi $msi
        } catch {
            Log $_.Exception.Message
            Say (T 'Aggiornamento del motore principale non riuscito.')
            if (-not (Test-Path $clamExe) -and $msi) {
                try { Install-ClamMsi $msi } catch { Say (T 'Anche il secondo tentativo è fallito.') }
            }
        }
        if (Test-Path $bak) {
            if (-not (Test-Path $dbDir)) {
                New-Item -ItemType Directory -Force $clamDir | Out-Null
                Move-Item $bak $dbDir -Force -ErrorAction SilentlyContinue
            } else {
                Get-ChildItem $bak | Move-Item -Destination $dbDir -Force -ErrorAction SilentlyContinue
                Remove-Item $bak -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        $now = Get-ClamInstalledVersion
        if ($now) { Log "versione $now"; Say (T 'Motore principale aggiornato.') }
    }
    else {
        Say (T 'Il motore principale è già aggiornato.')
    }
    if (-not (Test-Path $clamExe)) { throw (T 'Motore principale non trovato dopo l''installazione.') }
    Say (T 'Motore principale pronto.')

    # ============================================================ 3) Configurazione
    Step (T '3/5 Configurazione del motore')
    $conf = Join-Path $clamDir 'freshclam.conf'
    if (-not (Test-Path $conf)) {
        $sample = Join-Path $clamDir 'conf_examples\freshclam.conf.sample'
        if (-not (Test-Path $sample)) { throw (T 'File di configurazione del motore non trovato.') }
        Get-Content $sample | ForEach-Object {
            if ($_ -match '^\s*Example\s*$') { '#Example' } else { $_ }
        } | Set-Content $conf -Encoding ASCII
    }
    $db = Join-Path $clamDir 'database'
    New-Item -ItemType Directory -Force $db | Out-Null
    # permesso agli utenti di aggiornare il database senza essere amministratori
    Invoke-Tool -Quiet { icacls $db /grant '*S-1-5-32-545:(OI)(CI)M' /T /C }
    Say (T 'Configurazione completata.')

    # ============================================================ 4) Database
    Step (T '4/5 Aggiorno il database dei virus (può volerci qualche minuto)')
    Update-ClamDatabase (Join-Path $clamDir 'freshclam.exe')
    if ($LASTEXITCODE -ne 0) {
        Say (T 'Attenzione: aggiornamento del database non riuscito. Riprova dal programma, scheda Aggiornamenti.')
    }

    # ============================================================ 5) Programma + collegamento + avvio
    Step (T '5/5 Installo il programma')
    $src = Join-Path $here 'mio_antivirus.py'
    if (-not (Test-Path $src)) { throw (T 'mio_antivirus.py non trovato accanto a questo file.') }
    New-Item -ItemType Directory -Force $installDir | Out-Null
    $dst = Join-Path $installDir 'mio_antivirus.py'
    Copy-Item $src $dst -Force
    $agg = Join-Path $here 'aggiornamenti.json'   # indirizzo e chiave per gli aggiornamenti del programma
    if (Test-Path $agg) { Copy-Item $agg (Join-Path $installDir 'aggiornamenti.json') -Force }
    $ico = Join-Path $installDir 'icon.ico'

    $lnkPath = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Mio Antivirus.lnk'
    $ws  = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut($lnkPath)
    $lnk.TargetPath = $pyw
    $lnk.Arguments = '"' + $dst + '"'
    $lnk.WorkingDirectory = $installDir
    $lnk.Description = 'Mio Antivirus'
    if (Test-Path $ico) { $lnk.IconLocation = $ico }
    $lnk.Save()
    # collegamento anche nel menu Start
    Copy-Item $lnkPath (Join-Path ([Environment]::GetFolderPath('Programs')) 'Mio Antivirus.lnk') -Force

    Say ''
    Say (T 'FATTO! Apro Mio Antivirus...')
    Start-Sleep -Seconds 3

    # avvio tramite Esplora risorse: il programma parte con i permessi normali, non da amministratore
    try {
        Start-Process explorer.exe -ArgumentList ('"' + $lnkPath + '"')
    } catch {
        Start-Process $pyw -ArgumentList ('"' + $dst + '"')
    }
    if ($registro) { $registro.Close() }
    exit 0
}
catch {
    Say ''
    Say (T 'ERRORE: {0}' $_.Exception.Message)
    if ($registro) { $registro.Close() }
    exit 1
}
} 3>&1 6>&1 | ForEach-Object { Say "$_" }
