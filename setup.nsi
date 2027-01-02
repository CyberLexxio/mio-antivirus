Unicode true
!include "LogicLib.nsh"
!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\MioAntivirus"
Var PS   ; PowerShell del sistema: a 64 bit sui computer a 64 bit (Sysnative), quello normale su quelli a 32
Name "Mio Antivirus"
BrandingText "Mio Antivirus - CyberLexxio"
OutFile "MioAntivirus_Setup.exe"
InstallDir "$PROGRAMFILES64\MioAntivirus"
RequestExecutionLevel admin
!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
AutoCloseWindow true
ShowInstDetails show

; la lingua si sceglie all'avvio del Setup; il programma e il Setup successivo la ricordano
!define MUI_LANGDLL_REGISTRY_ROOT "HKCU"
!define MUI_LANGDLL_REGISTRY_KEY "Software\MioAntivirus"
!define MUI_LANGDLL_REGISTRY_VALUENAME "Lingua"
!define MUI_LANGDLL_ALWAYSSHOW
!define MUI_LANGDLL_WINDOWTITLE "Mio Antivirus"
!define MUI_LANGDLL_INFO "Choose your language - Scegli la lingua"

!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_INSTFILES
; l'elenco all'avvio mostra le lingue nell'ordine inverso a questo
!insertmacro MUI_LANGUAGE "Japanese"
!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "Russian"
!insertmacro MUI_LANGUAGE "Polish"
!insertmacro MUI_LANGUAGE "PortugueseBR"
!insertmacro MUI_LANGUAGE "German"
!insertmacro MUI_LANGUAGE "French"
!insertmacro MUI_LANGUAGE "Spanish"
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Italian"
!insertmacro MUI_RESERVEFILE_LANGDLL

; le informazioni che Windows mostra nelle proprieta' del file
VIProductVersion "13.0.0.0"
VIAddVersionKey /LANG=${LANG_ITALIAN} "ProductName" "Mio Antivirus"
VIAddVersionKey /LANG=${LANG_ITALIAN} "CompanyName" "CyberLexxio"
VIAddVersionKey /LANG=${LANG_ITALIAN} "LegalCopyright" "© CyberLexxio. Tutti i diritti riservati."
VIAddVersionKey /LANG=${LANG_ITALIAN} "FileDescription" "Mio Antivirus Setup"
VIAddVersionKey /LANG=${LANG_ITALIAN} "FileVersion" "13.0"
VIAddVersionKey /LANG=${LANG_ITALIAN} "ProductVersion" "13.0"
VIAddVersionKey /LANG=${LANG_ITALIAN} "OriginalFilename" "MioAntivirus_Setup.exe"

LangString LINGUA ${LANG_ITALIAN} "it"
LangString LINGUA ${LANG_ENGLISH} "en"
LangString LINGUA ${LANG_SPANISH} "es"
LangString LINGUA ${LANG_FRENCH} "fr"
LangString LINGUA ${LANG_GERMAN} "de"
LangString LINGUA ${LANG_PORTUGUESEBR} "pt"
LangString LINGUA ${LANG_POLISH} "pl"
LangString LINGUA ${LANG_RUSSIAN} "ru"
LangString LINGUA ${LANG_SIMPCHINESE} "zh"
LangString LINGUA ${LANG_JAPANESE} "ja"

LangString Vecchio ${LANG_ITALIAN} "Mio Antivirus richiede Windows 10 o una versione più recente."
LangString Vecchio ${LANG_ENGLISH} "Mio Antivirus requires Windows 10 or later."
LangString Vecchio ${LANG_SPANISH} "Mio Antivirus requiere Windows 10 o una versión posterior."
LangString Vecchio ${LANG_FRENCH} "Mio Antivirus nécessite Windows 10 ou une version plus récente."
LangString Vecchio ${LANG_GERMAN} "Mio Antivirus benötigt Windows 10 oder neuer."
LangString Vecchio ${LANG_PORTUGUESEBR} "O Mio Antivirus requer o Windows 10 ou mais recente."
LangString Vecchio ${LANG_POLISH} "Mio Antivirus wymaga systemu Windows 10 lub nowszego."
LangString Vecchio ${LANG_RUSSIAN} "Для Mio Antivirus нужна Windows 10 или новее."
LangString Vecchio ${LANG_SIMPCHINESE} "Mio Antivirus 需要 Windows 10 或更高版本。"
LangString Vecchio ${LANG_JAPANESE} "Mio Antivirus には Windows 10 以降が必要です。"

LangString Chiudo ${LANG_ITALIAN} "Chiudo Mio Antivirus, se è aperto..."
LangString Chiudo ${LANG_ENGLISH} "Closing Mio Antivirus, if it is open..."
LangString Chiudo ${LANG_SPANISH} "Cerrando Mio Antivirus, si está abierto..."
LangString Chiudo ${LANG_FRENCH} "Fermeture de Mio Antivirus, s'il est ouvert..."
LangString Chiudo ${LANG_GERMAN} "Mio Antivirus wird geschlossen, falls geöffnet..."
LangString Chiudo ${LANG_PORTUGUESEBR} "Fechando o Mio Antivirus, se estiver aberto..."
LangString Chiudo ${LANG_POLISH} "Zamykam Mio Antivirus, jeśli jest otwarty..."
LangString Chiudo ${LANG_RUSSIAN} "Закрываю Mio Antivirus, если он открыт..."
LangString Chiudo ${LANG_SIMPCHINESE} "正在关闭 Mio Antivirus（如果已打开）..."
LangString Chiudo ${LANG_JAPANESE} "Mio Antivirus を開いている場合は閉じています..."

LangString NonSiChiude ${LANG_ITALIAN} "Non riesco a chiudere Mio Antivirus. Chiudilo dall'icona vicino all'orologio (Esci) oppure riavvia il computer, poi rilancia il Setup."
LangString NonSiChiude ${LANG_ENGLISH} "Mio Antivirus could not be closed. Close it from the icon near the clock (Exit) or restart the computer, then run the Setup again."
LangString NonSiChiude ${LANG_SPANISH} "No se puede cerrar Mio Antivirus. Ciérralo desde el icono junto al reloj (Salir) o reinicia el equipo, y vuelve a ejecutar el Setup."
LangString NonSiChiude ${LANG_FRENCH} "Impossible de fermer Mio Antivirus. Fermez-le depuis l'icône près de l'horloge (Quitter) ou redémarrez l'ordinateur, puis relancez le Setup."
LangString NonSiChiude ${LANG_GERMAN} "Mio Antivirus kann nicht geschlossen werden. Über das Symbol neben der Uhr (Beenden) schließen oder den Computer neu starten, dann das Setup erneut ausführen."
LangString NonSiChiude ${LANG_PORTUGUESEBR} "Não foi possível fechar o Mio Antivirus. Feche-o pelo ícone perto do relógio (Sair) ou reinicie o computador e execute o Setup novamente."
LangString NonSiChiude ${LANG_POLISH} "Nie można zamknąć Mio Antivirus. Zamknij go z ikony przy zegarze (Zakończ) albo uruchom komputer ponownie, a potem włącz Setup jeszcze raz."
LangString NonSiChiude ${LANG_RUSSIAN} "Не удаётся закрыть Mio Antivirus. Закройте его через значок рядом с часами («Выход») или перезагрузите компьютер и запустите установку снова."
LangString NonSiChiude ${LANG_SIMPCHINESE} "无法关闭 Mio Antivirus。请从时钟旁的图标中将其退出，或重启电脑，然后重新运行安装程序。"
LangString NonSiChiude ${LANG_JAPANESE} "Mio Antivirus を閉じることができません。時計の横のアイコンから「終了」するか、コンピューターを再起動してから、セットアップをもう一度実行してください。"

LangString Componenti ${LANG_ITALIAN} "Installazione dei componenti e aggiornamento (può richiedere diversi minuti)..."
LangString Componenti ${LANG_ENGLISH} "Installing the components and updating (this may take several minutes)..."
LangString Componenti ${LANG_SPANISH} "Instalando los componentes y actualizando (puede tardar varios minutos)..."
LangString Componenti ${LANG_FRENCH} "Installation des composants et mise à jour (cela peut prendre plusieurs minutes)..."
LangString Componenti ${LANG_GERMAN} "Komponenten werden installiert und aktualisiert (kann mehrere Minuten dauern)..."
LangString Componenti ${LANG_PORTUGUESEBR} "Instalando os componentes e atualizando (pode levar vários minutos)..."
LangString Componenti ${LANG_POLISH} "Instalacja składników i aktualizacja (może potrwać kilka minut)..."
LangString Componenti ${LANG_RUSSIAN} "Установка компонентов и обновление (это может занять несколько минут)..."
LangString Componenti ${LANG_SIMPCHINESE} "正在安装组件并更新（可能需要几分钟）..."
LangString Componenti ${LANG_JAPANESE} "コンポーネントのインストールと更新を行っています (数分かかることがあります)..."

LangString NonCompletata ${LANG_ITALIAN} "Installazione non completata: il motivo è scritto nelle ultime righe della finestra del Setup. Controlla la connessione a internet e riprova."
LangString NonCompletata ${LANG_ENGLISH} "Installation not completed: the reason is in the last lines of the Setup window. Check your internet connection and try again."
LangString NonCompletata ${LANG_SPANISH} "Instalación no completada: el motivo está en las últimas líneas de la ventana del Setup. Comprueba la conexión a internet y vuelve a intentarlo."
LangString NonCompletata ${LANG_FRENCH} "Installation non terminée : la raison est indiquée dans les dernières lignes de la fenêtre du Setup. Vérifiez la connexion internet et réessayez."
LangString NonCompletata ${LANG_GERMAN} "Installation nicht abgeschlossen: Der Grund steht in den letzten Zeilen des Setup-Fensters. Internetverbindung prüfen und erneut versuchen."
LangString NonCompletata ${LANG_PORTUGUESEBR} "Instalação não concluída: o motivo está nas últimas linhas da janela do Setup. Verifique a conexão com a internet e tente de novo."
LangString NonCompletata ${LANG_POLISH} "Instalacja nie została ukończona: powód jest w ostatnich wierszach okna Setup. Sprawdź połączenie z internetem i spróbuj ponownie."
LangString NonCompletata ${LANG_RUSSIAN} "Установка не завершена: причина указана в последних строках окна установки. Проверьте подключение к интернету и попробуйте снова."
LangString NonCompletata ${LANG_SIMPCHINESE} "安装未完成：原因见安装窗口的最后几行。请检查网络连接后重试。"
LangString NonCompletata ${LANG_JAPANESE} "インストールは完了しませんでした。理由はセットアップ画面の最後の行に表示されています。インターネット接続を確認して、もう一度お試しください。"

LangString Esclusione ${LANG_ITALIAN} "Chiedo a Windows di non ricontrollare i file letti dal motore..."
LangString Esclusione ${LANG_ENGLISH} "Asking Windows not to re-check the files read by the engine..."
LangString Esclusione ${LANG_SPANISH} "Pidiendo a Windows que no vuelva a revisar los archivos que lee el motor..."
LangString Esclusione ${LANG_FRENCH} "Demande à Windows de ne pas revérifier les fichiers lus par le moteur..."
LangString Esclusione ${LANG_GERMAN} "Windows wird gebeten, von der Engine gelesene Dateien nicht erneut zu prüfen..."
LangString Esclusione ${LANG_PORTUGUESEBR} "Pedindo ao Windows para não verificar de novo os arquivos lidos pelo motor..."
LangString Esclusione ${LANG_POLISH} "Proszę Windows, aby nie sprawdzał ponownie plików czytanych przez silnik..."
LangString Esclusione ${LANG_RUSSIAN} "Прошу Windows не перепроверять файлы, которые читает движок..."
LangString Esclusione ${LANG_SIMPCHINESE} "正在让 Windows 不再重复检查引擎读取的文件..."
LangString Esclusione ${LANG_JAPANESE} "エンジンが読むファイルを Windows が再検査しないように設定しています..."

LangString NonRiuscito ${LANG_ITALIAN} "Non riuscito: l'antivirus è installato e funziona lo stesso."
LangString NonRiuscito ${LANG_ENGLISH} "It did not work: the antivirus is installed and works anyway."
LangString NonRiuscito ${LANG_SPANISH} "No se pudo: el antivirus está instalado y funciona igualmente."
LangString NonRiuscito ${LANG_FRENCH} "Échec : l'antivirus est installé et fonctionne quand même."
LangString NonRiuscito ${LANG_GERMAN} "Nicht gelungen: Das Antivirus ist installiert und funktioniert trotzdem."
LangString NonRiuscito ${LANG_PORTUGUESEBR} "Não funcionou: o antivírus está instalado e funciona mesmo assim."
LangString NonRiuscito ${LANG_POLISH} "Nie udało się: antywirus jest zainstalowany i mimo to działa."
LangString NonRiuscito ${LANG_RUSSIAN} "Не получилось: антивирус установлен и всё равно работает."
LangString NonRiuscito ${LANG_SIMPCHINESE} "设置失败：防病毒软件已安装，仍可正常使用。"
LangString NonRiuscito ${LANG_JAPANESE} "設定できませんでした。ウイルス対策はインストールされており、問題なく動作します。"

LangString Completata ${LANG_ITALIAN} "Installazione completata. Questa finestra si chiude da sola tra 5 secondi."
LangString Completata ${LANG_ENGLISH} "Installation complete. This window closes by itself in 5 seconds."
LangString Completata ${LANG_SPANISH} "Instalación completada. Esta ventana se cierra sola en 5 segundos."
LangString Completata ${LANG_FRENCH} "Installation terminée. Cette fenêtre se ferme toute seule dans 5 secondes."
LangString Completata ${LANG_GERMAN} "Installation abgeschlossen. Dieses Fenster schließt sich in 5 Sekunden."
LangString Completata ${LANG_PORTUGUESEBR} "Instalação concluída. Esta janela fecha sozinha em 5 segundos."
LangString Completata ${LANG_POLISH} "Instalacja zakończona. To okno zamknie się samo za 5 sekund."
LangString Completata ${LANG_RUSSIAN} "Установка завершена. Это окно закроется само через 5 секунд."
LangString Completata ${LANG_SIMPCHINESE} "安装完成。此窗口将在 5 秒后自动关闭。"
LangString Completata ${LANG_JAPANESE} "インストールが完了しました。この画面は 5 秒後に自動的に閉じます。"

LangString Eliminare ${LANG_ITALIAN} "Eliminare anche impostazioni, cronologia e file in quarantena?"
LangString Eliminare ${LANG_ENGLISH} "Also delete settings, history and quarantined files?"
LangString Eliminare ${LANG_SPANISH} "¿Eliminar también los ajustes, el historial y los archivos en cuarentena?"
LangString Eliminare ${LANG_FRENCH} "Supprimer aussi les réglages, l'historique et les fichiers en quarantaine ?"
LangString Eliminare ${LANG_GERMAN} "Auch Einstellungen, Verlauf und Dateien in Quarantäne löschen?"
LangString Eliminare ${LANG_PORTUGUESEBR} "Excluir também as configurações, o histórico e os arquivos em quarentena?"
LangString Eliminare ${LANG_POLISH} "Usunąć także ustawienia, historię i pliki w kwarantannie?"
LangString Eliminare ${LANG_RUSSIAN} "Удалить также настройки, историю и файлы в карантине?"
LangString Eliminare ${LANG_SIMPCHINESE} "是否同时删除设置、历史记录和隔离区中的文件？"
LangString Eliminare ${LANG_JAPANESE} "設定、履歴、隔離したファイルも削除しますか？"

!macro SCEGLI_POWERSHELL
  ${If} ${RunningX64}
    StrCpy $PS "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  ${Else}
    StrCpy $PS "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  ${EndIf}
!macroend

Function .onInit
  !insertmacro SCEGLI_POWERSHELL
  ; se la lingua di Windows non e' tra quelle tradotte, parte l'inglese (<> confronta numeri, != testi)
  System::Call 'kernel32::GetUserDefaultUILanguage() i .r0'
  IntOp $1 $0 & 0x3FF
  ${If} $1 <> 0x10
  ${AndIf} $1 <> 0x09
  ${AndIf} $1 <> 0x0A
  ${AndIf} $1 <> 0x0C
  ${AndIf} $1 <> 0x07
  ${AndIf} $1 <> 0x16
  ${AndIf} $1 <> 0x15
  ${AndIf} $1 <> 0x19
  ${AndIf} $1 <> 0x04
  ${AndIf} $1 <> 0x11
    StrCpy $LANGUAGE ${LANG_ENGLISH}
  ${EndIf}
  !insertmacro MUI_LANGDLL_DISPLAY
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "$(Vecchio)"
    Abort
  ${EndIf}
FunctionEnd

Function un.onInit
  !insertmacro SCEGLI_POWERSHELL
  !insertmacro MUI_UNGETLANGUAGE
FunctionEnd

Section "Install"
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "chiudi.ps1"
  DetailPrint "$(Chiudo)"
  nsExec::Exec '"$PS" -NoProfile -ExecutionPolicy Bypass -File "$PLUGINSDIR\chiudi.ps1"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(NonSiChiude)"
    Abort
  ${EndIf}
  SetOutPath "$INSTDIR"
  File "icon.ico"
  File "esclusione.ps1"
  File "LICENZE.txt"
  ; la lingua scelta: il programma la legge quando parte
  FileOpen $0 "$INSTDIR\lingua.txt" w
  FileWrite $0 "$(LINGUA)"
  FileClose $0
  SetOutPath "$PLUGINSDIR"
  File "installa.ps1"
  File "messaggi_setup.json"
  File "mio_antivirus.py"
  File /nonfatal "aggiornamenti.json"
  DetailPrint "$(Componenti)"
  ; PowerShell resta nascosto: quello che scrive compare qui dentro, riga per riga (in UTF-16)
  nsExec::ExecToLog '"$PS" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\installa.ps1" -Lingua $(LINGUA)'
  Pop $0
  ${If} $0 S!= "0"
    MessageBox MB_ICONSTOP "$(NonCompletata)"
    Abort
  ${EndIf}
  DetailPrint "$(Esclusione)"
  nsExec::ExecToLog /TIMEOUT=60000 '"$PS" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\esclusione.ps1" aggiungi -Lingua $(LINGUA)'
  Pop $1
  ${If} $1 != 0
    DetailPrint "$(NonRiuscito)"
  ${EndIf}
  WriteUninstaller "$INSTDIR\Disinstalla.exe"
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "Mio Antivirus"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "13.0"
  WriteRegStr HKLM "${UNKEY}" "Publisher" "CyberLexxio"
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\Disinstalla.exe"'
  WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1
  DetailPrint "$(Completata)"
  Sleep 5000
SectionEnd

Section "Uninstall"
  nsExec::Exec `"$PS" -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($$_.Name -match '^pythonw?\.exe$$' -and $$_.CommandLine -like '*mio_antivirus*') -or ($$_.Name -eq 'clamd.exe' -and $$_.CommandLine -like '*.mio_antivirus*') } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force }"`
  Pop $0
  ; i file esca della guardia documenti: si tolgono solo se sono rimasti come li aveva creati il programma
  nsExec::Exec /TIMEOUT=60000 `"$PS" -NoProfile -Command "$$f = Join-Path $$env:USERPROFILE '.mio_antivirus\esche.json'; if (Test-Path -LiteralPath $$f) { (Get-Content -Raw -LiteralPath $$f | ConvertFrom-Json).PSObject.Properties | ForEach-Object { if ((Test-Path -LiteralPath $$_.Name) -and (Get-FileHash -LiteralPath $$_.Name -Algorithm SHA256).Hash -eq $$_.Value) { Remove-Item -LiteralPath $$_.Name -Force }; $$d = Split-Path -Parent $$_.Name; if ((Split-Path -Leaf $$d) -like '!Mio Antivirus*' -and (Test-Path -LiteralPath $$d) -and -not (Get-ChildItem -Force -LiteralPath $$d)) { Remove-Item -LiteralPath $$d -Force } }; Remove-Item -LiteralPath $$f -Force }"`
  Pop $0
  nsExec::Exec /TIMEOUT=60000 '"$PS" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\esclusione.ps1" togli'
  Pop $0
  Delete "$INSTDIR\esclusione.ps1"
  Delete "$INSTDIR\esclusione.txt"
  Delete "$INSTDIR\lingua.txt"
  DeleteRegKey HKCU "Software\MioAntivirus"
  DeleteRegKey HKCU "Software\Classes\*\shell\MioAntivirus"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\MioAntivirus"
  DeleteRegKey HKCU "Software\Classes\Drive\shell\MioAntivirus"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "MioAntivirus"
  Delete "$DESKTOP\Mio Antivirus.lnk"
  Delete "$SMPROGRAMS\Mio Antivirus.lnk"
  Delete "$INSTDIR\mio_antivirus.py"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\aggiornamenti.json"
  Delete "$INSTDIR\LICENZE.txt"
  Delete "$INSTDIR\Disinstalla.exe"
  RMDir /r "$INSTDIR\__pycache__"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNKEY}"
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "$(Eliminare)" IDNO fine
    RMDir /r "$PROFILE\.mio_antivirus"
  fine:
SectionEnd
