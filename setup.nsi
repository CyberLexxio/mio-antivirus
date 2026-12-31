Unicode true
!include "LogicLib.nsh"
!include "MUI2.nsh"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\MioAntivirus"
!define PS "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
Name "Mio Antivirus"
BrandingText "Mio Antivirus - CyberLexxio"
OutFile "MioAntivirus_Setup.exe"
InstallDir "$PROGRAMFILES64\MioAntivirus"
RequestExecutionLevel admin
!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
AutoCloseWindow true
ShowInstDetails show
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Italian"

Section "Install"
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "chiudi.ps1"
  DetailPrint "Chiudo Mio Antivirus, se e' aperto..."
  nsExec::Exec '"${PS}" -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\chiudi.ps1"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Non riesco a chiudere Mio Antivirus. Riavvia il computer e rilancia il Setup."
    Abort
  ${EndIf}
  SetOutPath "$INSTDIR"
  File "icon.ico"
  File "esclusione.ps1"
  SetOutPath "$PLUGINSDIR"
  File "installa.ps1"
  File "mio_antivirus.py"
  File /nonfatal "aggiornamenti.json"
  DetailPrint "Installazione dei componenti e aggiornamento (puo' richiedere diversi minuti)..."
  ; PowerShell resta nascosto: quello che scrive compare qui dentro, riga per riga
  nsExec::ExecToLog /OEM '"${PS}" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\installa.ps1"'
  Pop $0
  ${If} $0 S!= "0"
    MessageBox MB_ICONSTOP "Installazione non completata: il motivo e' scritto nelle ultime righe della finestra del Setup. Controlla la connessione a internet e riprova."
    Abort
  ${EndIf}
  DetailPrint "Chiedo a Windows di non ricontrollare i file letti dal motore..."
  nsExec::ExecToLog /OEM /TIMEOUT=60000 '"${PS}" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\esclusione.ps1" aggiungi'
  Pop $1
  ${If} $1 != 0
    DetailPrint "Non riuscito: l'antivirus e' installato e funziona lo stesso."
  ${EndIf}
  WriteUninstaller "$INSTDIR\Disinstalla.exe"
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "Mio Antivirus"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "11.2"
  WriteRegStr HKLM "${UNKEY}" "Publisher" "CyberLexxio"
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\Disinstalla.exe"'
  WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1
  DetailPrint "Installazione completata. Questa finestra si chiude da sola tra 5 secondi."
  Sleep 5000
SectionEnd

Section "Uninstall"
  nsExec::Exec `"${PS}" -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($$_.Name -match '^pythonw?\.exe$$' -and $$_.CommandLine -like '*mio_antivirus*') -or ($$_.Name -eq 'clamd.exe' -and $$_.CommandLine -like '*.mio_antivirus*') } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force }"`
  Pop $0
  nsExec::Exec /TIMEOUT=60000 '"${PS}" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\esclusione.ps1" togli'
  Pop $0
  Delete "$INSTDIR\esclusione.ps1"
  Delete "$INSTDIR\esclusione.txt"
  DeleteRegKey HKCU "Software\Classes\*\shell\MioAntivirus"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\MioAntivirus"
  DeleteRegKey HKCU "Software\Classes\Drive\shell\MioAntivirus"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "MioAntivirus"
  Delete "$DESKTOP\Mio Antivirus.lnk"
  Delete "$SMPROGRAMS\Mio Antivirus.lnk"
  Delete "$INSTDIR\mio_antivirus.py"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\aggiornamenti.json"
  Delete "$INSTDIR\Disinstalla.exe"
  RMDir /r "$INSTDIR\__pycache__"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNKEY}"
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Eliminare anche impostazioni, cronologia e file in quarantena?" IDNO fine
    RMDir /r "$PROFILE\.mio_antivirus"
  fine:
SectionEnd
