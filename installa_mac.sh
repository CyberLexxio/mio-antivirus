#!/bin/bash
# Mio Antivirus per macOS (26 e 27, Apple Silicon e Intel) - creatore del programma: CyberLexxio
# Uso, da utente normale (la password di amministratore la chiede lui):  bash installa_mac.sh
# Scritto per il bash 3.2 che c'e' su ogni Mac.

# La chiave pubblica con cui e' firmato il programma: senza quella firma non si installa niente.
CHIAVE="0xa6e157c1168c4f47e8f5d69fe4d51835f32c3bf168bb41b898d4e0f1f67cb1ea2ab518082cc169e7e42947a8397ad804b8f9388e5ab657074e25e7daf65ea964b481c0391b400a5e818825a3d41fdb7ae345f91a0fe0eaae3f3bdabfe9786a48ff3e07208a08e9410acf6674f775f76a51b9f58fb9e76b80a55858f1364f80835fdc1be5b2ba8a9ee33247174164ac553e5fddb0bd1842a586e04d604b1433e913939a938417b1ac47b57d30f15df22b4c49e4de3a1b216123d3e2227327a024f86088b287876d9606888a5b98a225b70421f29b25970c67a83613c6145a3dad43330d0a39561bb266363e3da92ff0e92c6a41540087e7cc5514bb40e56ab9976b67eabc2594a66154ee85e9b418643f19adb37f97a453bd0c625b5d105f0234d08a98e1ef766889455ce7de575852d84428ee7c9bbdaea3df96408f7e307c95a564a08ee16efd4154de1313aac05541cfd3aa7098a78237967351f92198437f297d5403bec153e8d07080000b76e0874224b8b82e516d9030dd0e60806e9279"
VERSIONE_ONLINE="https://raw.githubusercontent.com/CyberLexxio/mio-antivirus/main/versione.json"
# Serie di Python usata su Mac (con la parte grafica provata, Tk 8.6).
SERIE_PY="3.13"

lingua_del_sistema() {
    local l
    l="$(defaults read -g AppleLanguages 2>/dev/null | sed -n 's/^[[:space:]]*"\{0,1\}\([a-z][a-z]\).*/\1/p' | head -n 1)"
    [ -n "$l" ] || l="$(printf '%s' "${LANG:-it}" | cut -c1-2)"
    case "$l" in
        it|en|es|fr|de|pt|pl|ru|zh|ja) printf '%s' "$l" ;;
        *) printf 'en' ;;
    esac
}

t() {
    case "$LINGUA:$1" in
        it:inizio) printf '%s' 'Installazione di Mio Antivirus' ;;
        en:inizio) printf '%s' 'Installing Mio Antivirus' ;;
        es:inizio) printf '%s' 'Instalación de Mio Antivirus' ;;
        fr:inizio) printf '%s' 'Installation de Mio Antivirus' ;;
        de:inizio) printf '%s' 'Installation von Mio Antivirus' ;;
        pt:inizio) printf '%s' 'Instalação do Mio Antivirus' ;;
        pl:inizio) printf '%s' 'Instalacja Mio Antivirus' ;;
        ru:inizio) printf '%s' 'Установка Mio Antivirus' ;;
        zh:inizio) printf '%s' '正在安装 Mio Antivirus' ;;
        ja:inizio) printf '%s' 'Mio Antivirus をインストールしています' ;;
        it:serve_password) printf '%s' 'Serve la password di amministratore per installare i componenti.' ;;
        en:serve_password) printf '%s' 'The administrator password is needed to install the components.' ;;
        es:serve_password) printf '%s' 'Se necesita la contraseña de administrador para instalar los componentes.' ;;
        fr:serve_password) printf '%s' 'Le mot de passe administrateur est nécessaire pour installer les composants.' ;;
        de:serve_password) printf '%s' 'Zum Installieren der Komponenten wird das Administratorpasswort benötigt.' ;;
        pt:serve_password) printf '%s' 'É necessária a senha de administrador para instalar os componentes.' ;;
        pl:serve_password) printf '%s' 'Do zainstalowania składników potrzebne jest hasło administratora.' ;;
        ru:serve_password) printf '%s' 'Для установки компонентов нужен пароль администратора.' ;;
        zh:serve_password) printf '%s' '安装组件需要管理员密码。' ;;
        ja:serve_password) printf '%s' 'コンポーネントのインストールには管理者パスワードが必要です。' ;;
        it:senza_sudo) printf '%s' 'Non usare sudo: avvia il comando come utente normale, la password la chiede lui.' ;;
        en:senza_sudo) printf '%s' 'Don'"'"'t use sudo: run the command as a normal user, it asks for the password itself.' ;;
        es:senza_sudo) printf '%s' 'No uses sudo: ejecuta el comando como usuario normal, él mismo pide la contraseña.' ;;
        fr:senza_sudo) printf '%s' 'N'"'"'utilisez pas sudo : lancez la commande en utilisateur normal, elle demande elle-même le mot de passe.' ;;
        de:senza_sudo) printf '%s' 'Kein sudo verwenden: Starte den Befehl als normaler Benutzer, er fragt selbst nach dem Passwort.' ;;
        pt:senza_sudo) printf '%s' 'Não use sudo: execute o comando como usuário normal, ele mesmo pede a senha.' ;;
        pl:senza_sudo) printf '%s' 'Nie używaj sudo: uruchom polecenie jako zwykły użytkownik, samo poprosi o hasło.' ;;
        ru:senza_sudo) printf '%s' 'Не используйте sudo: запустите команду от обычного пользователя, пароль она спросит сама.' ;;
        zh:senza_sudo) printf '%s' '不要使用 sudo：请以普通用户身份运行命令，它会自己询问密码。' ;;
        ja:senza_sudo) printf '%s' 'sudo は使わないでください。通常のユーザーで実行すると、必要なときにパスワードを尋ねます。' ;;
        it:passo1) printf '%s' '1/4 Preparo i componenti...' ;;
        en:passo1) printf '%s' '1/4 Preparing the components...' ;;
        es:passo1) printf '%s' '1/4 Preparando los componentes...' ;;
        fr:passo1) printf '%s' '1/4 Préparation des composants...' ;;
        de:passo1) printf '%s' '1/4 Komponenten werden vorbereitet...' ;;
        pt:passo1) printf '%s' '1/4 Preparando os componentes...' ;;
        pl:passo1) printf '%s' '1/4 Przygotowywanie składników...' ;;
        ru:passo1) printf '%s' '1/4 Подготовка компонентов...' ;;
        zh:passo1) printf '%s' '1/4 正在准备组件……' ;;
        ja:passo1) printf '%s' '1/4 コンポーネントを準備しています…' ;;
        it:passo2) printf '%s' '2/4 Scarico il programma e controllo la sua firma...' ;;
        en:passo2) printf '%s' '2/4 Downloading the program and checking its signature...' ;;
        es:passo2) printf '%s' '2/4 Descargando el programa y comprobando su firma...' ;;
        fr:passo2) printf '%s' '2/4 Téléchargement du programme et vérification de sa signature...' ;;
        de:passo2) printf '%s' '2/4 Programm wird geladen und seine Signatur geprüft...' ;;
        pt:passo2) printf '%s' '2/4 Baixando o programa e verificando sua assinatura...' ;;
        pl:passo2) printf '%s' '2/4 Pobieranie programu i sprawdzanie jego podpisu...' ;;
        ru:passo2) printf '%s' '2/4 Загрузка программы и проверка её подписи...' ;;
        zh:passo2) printf '%s' '2/4 正在下载程序并验证其签名……' ;;
        ja:passo2) printf '%s' '2/4 プログラムをダウンロードして署名を確認しています…' ;;
        it:passo3) printf '%s' '3/4 Installo i motori di riconoscimento...' ;;
        en:passo3) printf '%s' '3/4 Installing the detection engines...' ;;
        es:passo3) printf '%s' '3/4 Instalando los motores de detección...' ;;
        fr:passo3) printf '%s' '3/4 Installation des moteurs de détection...' ;;
        de:passo3) printf '%s' '3/4 Erkennungs-Engines werden installiert...' ;;
        pt:passo3) printf '%s' '3/4 Instalando os motores de detecção...' ;;
        pl:passo3) printf '%s' '3/4 Instalowanie silników rozpoznawania...' ;;
        ru:passo3) printf '%s' '3/4 Установка движков распознавания...' ;;
        zh:passo3) printf '%s' '3/4 正在安装识别引擎……' ;;
        ja:passo3) printf '%s' '3/4 検出エンジンをインストールしています…' ;;
        it:no_componenti) printf '%s' 'Installazione dei componenti non riuscita. I dettagli sono nel file:' ;;
        en:no_componenti) printf '%s' 'The components could not be installed. Details are in the file:' ;;
        es:no_componenti) printf '%s' 'No se pudieron instalar los componentes. Los detalles están en el archivo:' ;;
        fr:no_componenti) printf '%s' 'Impossible d'"'"'installer les composants. Les détails sont dans le fichier :' ;;
        de:no_componenti) printf '%s' 'Die Komponenten konnten nicht installiert werden. Details stehen in der Datei:' ;;
        pt:no_componenti) printf '%s' 'Não foi possível instalar os componentes. Os detalhes estão no arquivo:' ;;
        pl:no_componenti) printf '%s' 'Nie udało się zainstalować składników. Szczegóły są w pliku:' ;;
        ru:no_componenti) printf '%s' 'Не удалось установить компоненты. Подробности в файле:' ;;
        zh:no_componenti) printf '%s' '组件安装失败。详细信息见文件：' ;;
        ja:no_componenti) printf '%s' 'コンポーネントをインストールできませんでした。詳細は次のファイルにあります：' ;;
        it:no_download) printf '%s' 'Download non riuscito: controlla la connessione e riprova. Dettagli:' ;;
        en:no_download) printf '%s' 'Download failed: check your connection and try again. Details:' ;;
        es:no_download) printf '%s' 'La descarga ha fallado: revisa la conexión y vuelve a intentarlo. Detalles:' ;;
        fr:no_download) printf '%s' 'Échec du téléchargement : vérifiez la connexion et réessayez. Détails :' ;;
        de:no_download) printf '%s' 'Download fehlgeschlagen: Prüfe die Verbindung und versuche es erneut. Details:' ;;
        pt:no_download) printf '%s' 'Falha no download: verifique a conexão e tente novamente. Detalhes:' ;;
        pl:no_download) printf '%s' 'Pobieranie nie powiodło się: sprawdź połączenie i spróbuj ponownie. Szczegóły:' ;;
        ru:no_download) printf '%s' 'Загрузка не удалась: проверьте подключение и попробуйте снова. Подробности:' ;;
        zh:no_download) printf '%s' '下载失败：请检查网络连接后重试。详细信息：' ;;
        ja:no_download) printf '%s' 'ダウンロードに失敗しました。接続を確認してもう一度お試しください。詳細：' ;;
        it:firma) printf '%s' 'La firma del programma non è valida: installazione annullata. Dettagli:' ;;
        en:firma) printf '%s' 'The program'"'"'s signature is not valid: installation cancelled. Details:' ;;
        es:firma) printf '%s' 'La firma del programa no es válida: instalación cancelada. Detalles:' ;;
        fr:firma) printf '%s' 'La signature du programme n'"'"'est pas valide : installation annulée. Détails :' ;;
        de:firma) printf '%s' 'Die Signatur des Programms ist ungültig: Installation abgebrochen. Details:' ;;
        pt:firma) printf '%s' 'A assinatura do programa não é válida: instalação cancelada. Detalhes:' ;;
        pl:firma) printf '%s' 'Podpis programu jest nieprawidłowy: instalacja przerwana. Szczegóły:' ;;
        ru:firma) printf '%s' 'Подпись программы недействительна: установка отменена. Подробности:' ;;
        zh:firma) printf '%s' '程序签名无效：安装已取消。详细信息：' ;;
        ja:firma) printf '%s' 'プログラムの署名が無効です。インストールを中止しました。詳細：' ;;
        it:non_parte) printf '%s' 'Il programma non riesce a partire su questo computer. I dettagli sono nel file:' ;;
        en:non_parte) printf '%s' 'The program cannot start on this computer. Details are in the file:' ;;
        es:non_parte) printf '%s' 'El programa no consigue arrancar en este equipo. Los detalles están en el archivo:' ;;
        fr:non_parte) printf '%s' 'Le programme ne parvient pas à démarrer sur cet ordinateur. Les détails sont dans le fichier :' ;;
        de:non_parte) printf '%s' 'Das Programm kann auf diesem Computer nicht starten. Details stehen in der Datei:' ;;
        pt:non_parte) printf '%s' 'O programa não consegue iniciar neste computador. Os detalhes estão no arquivo:' ;;
        pl:non_parte) printf '%s' 'Program nie może się uruchomić na tym komputerze. Szczegóły są w pliku:' ;;
        ru:non_parte) printf '%s' 'Программа не может запуститься на этом компьютере. Подробности в файле:' ;;
        zh:non_parte) printf '%s' '程序无法在这台电脑上启动。详细信息见文件：' ;;
        ja:non_parte) printf '%s' 'このコンピューターではプログラムを起動できません。詳細は次のファイルにあります：' ;;
        it:senza_secondo) printf '%s' 'Il secondo motore non è disponibile su questo computer: gli altri funzionano.' ;;
        en:senza_secondo) printf '%s' 'The second engine is not available on this computer: the others work.' ;;
        es:senza_secondo) printf '%s' 'El segundo motor no está disponible en este equipo: los demás funcionan.' ;;
        fr:senza_secondo) printf '%s' 'Le deuxième moteur n'"'"'est pas disponible sur cet ordinateur : les autres fonctionnent.' ;;
        de:senza_secondo) printf '%s' 'Die zweite Engine ist auf diesem Computer nicht verfügbar: Die anderen funktionieren.' ;;
        pt:senza_secondo) printf '%s' 'O segundo motor não está disponível neste computador: os outros funcionam.' ;;
        pl:senza_secondo) printf '%s' 'Drugi silnik nie jest dostępny na tym komputerze: pozostałe działają.' ;;
        ru:senza_secondo) printf '%s' 'Второй движок недоступен на этом компьютере: остальные работают.' ;;
        zh:senza_secondo) printf '%s' '这台电脑无法使用第二引擎：其他引擎正常工作。' ;;
        ja:senza_secondo) printf '%s' 'このコンピューターでは2つ目のエンジンは利用できません。ほかのエンジンは動作します。' ;;
        it:non_mac) printf '%s' 'Questa installazione è per macOS.' ;;
        en:non_mac) printf '%s' 'This installer is for macOS.' ;;
        es:non_mac) printf '%s' 'Este instalador es para macOS.' ;;
        fr:non_mac) printf '%s' 'Cet installateur est pour macOS.' ;;
        de:non_mac) printf '%s' 'Diese Installation ist für macOS.' ;;
        pt:non_mac) printf '%s' 'Este instalador é para macOS.' ;;
        pl:non_mac) printf '%s' 'Ten instalator jest dla macOS.' ;;
        ru:non_mac) printf '%s' 'Этот установщик предназначен для macOS.' ;;
        zh:non_mac) printf '%s' '此安装程序适用于 macOS。' ;;
        ja:non_mac) printf '%s' 'このインストーラーは macOS 用です。' ;;
        it:mac_vecchio) printf '%s' 'Attenzione: questa versione di macOS è più vecchia della 26 e il programma non è stato pensato per lei.' ;;
        en:mac_vecchio) printf '%s' 'Warning: this macOS version is older than 26 and the program was not designed for it.' ;;
        es:mac_vecchio) printf '%s' 'Atención: esta versión de macOS es anterior a la 26 y el programa no está pensado para ella.' ;;
        fr:mac_vecchio) printf '%s' 'Attention : cette version de macOS est antérieure à la 26 et le programme n'"'"'est pas prévu pour elle.' ;;
        de:mac_vecchio) printf '%s' 'Achtung: Diese macOS-Version ist älter als 26, das Programm ist nicht dafür gedacht.' ;;
        pt:mac_vecchio) printf '%s' 'Atenção: esta versão do macOS é anterior à 26 e o programa não foi pensado para ela.' ;;
        pl:mac_vecchio) printf '%s' 'Uwaga: ta wersja macOS jest starsza niż 26 i program nie był dla niej przewidziany.' ;;
        ru:mac_vecchio) printf '%s' 'Внимание: эта версия macOS старше 26, программа для неё не предназначалась.' ;;
        zh:mac_vecchio) printf '%s' '注意：此 macOS 版本早于 26，本程序并非为它设计。' ;;
        ja:mac_vecchio) printf '%s' '注意：この macOS は 26 より古いバージョンで、このプログラムは対象外です。' ;;
        it:passo4_mac) printf '%s' '4/4 Creo l'"'"'applicazione...' ;;
        en:passo4_mac) printf '%s' '4/4 Creating the application...' ;;
        es:passo4_mac) printf '%s' '4/4 Creando la aplicación...' ;;
        fr:passo4_mac) printf '%s' '4/4 Création de l'"'"'application...' ;;
        de:passo4_mac) printf '%s' '4/4 Die App wird erstellt...' ;;
        pt:passo4_mac) printf '%s' '4/4 Criando o aplicativo...' ;;
        pl:passo4_mac) printf '%s' '4/4 Tworzenie aplikacji...' ;;
        ru:passo4_mac) printf '%s' '4/4 Создание приложения...' ;;
        zh:passo4_mac) printf '%s' '4/4 正在创建应用程序……' ;;
        ja:passo4_mac) printf '%s' '4/4 アプリを作成しています…' ;;
        it:fatto_mac) printf '%s' 'Fatto! Mio Antivirus si sta aprendo. Lo trovi anche nella cartella Applicazioni e con Spotlight.' ;;
        en:fatto_mac) printf '%s' 'Done! Mio Antivirus is opening. You also find it in the Applications folder and with Spotlight.' ;;
        es:fatto_mac) printf '%s' '¡Listo! Mio Antivirus se está abriendo. También lo encuentras en la carpeta Aplicaciones y con Spotlight.' ;;
        fr:fatto_mac) printf '%s' 'C'"'"'est fait ! Mio Antivirus s'"'"'ouvre. Vous le trouvez aussi dans le dossier Applications et avec Spotlight.' ;;
        de:fatto_mac) printf '%s' 'Fertig! Mio Antivirus wird geöffnet. Du findest es auch im Ordner Programme und mit Spotlight.' ;;
        pt:fatto_mac) printf '%s' 'Pronto! O Mio Antivirus está abrindo. Você também o encontra na pasta Aplicativos e pelo Spotlight.' ;;
        pl:fatto_mac) printf '%s' 'Gotowe! Mio Antivirus się otwiera. Znajdziesz go też w folderze Aplikacje i przez Spotlight.' ;;
        ru:fatto_mac) printf '%s' 'Готово! Mio Antivirus открывается. Он также есть в папке «Программы» и в Spotlight.' ;;
        zh:fatto_mac) printf '%s' '完成！Mio Antivirus 正在打开。你也可以在“应用程序”文件夹或通过聚焦搜索找到它。' ;;
        ja:fatto_mac) printf '%s' '完了です！Mio Antivirus を開いています。「アプリケーション」フォルダーや Spotlight からも開けます。' ;;
        it:permessi_mac) printf '%s' 'Se macOS chiede di accedere a Scrivania, Documenti o Download, premi Consenti. Per controllare tutto il Mac attiva «Python» in Impostazioni di Sistema > Privacy e sicurezza > Accesso completo al disco.' ;;
        en:permessi_mac) printf '%s' 'If macOS asks for access to Desktop, Documents or Downloads, click Allow. To check the whole Mac, turn on "Python" in System Settings > Privacy & Security > Full Disk Access.' ;;
        es:permessi_mac) printf '%s' 'Si macOS pide acceso a Escritorio, Documentos o Descargas, pulsa Permitir. Para revisar todo el Mac, activa «Python» en Ajustes del Sistema > Privacidad y seguridad > Acceso total al disco.' ;;
        fr:permessi_mac) printf '%s' 'Si macOS demande l'"'"'accès au Bureau, aux Documents ou aux Téléchargements, cliquez sur Autoriser. Pour vérifier tout le Mac, activez « Python » dans Réglages Système > Confidentialité et sécurité > Accès complet au disque.' ;;
        de:permessi_mac) printf '%s' 'Wenn macOS Zugriff auf Schreibtisch, Dokumente oder Downloads verlangt, klicke auf Erlauben. Um den ganzen Mac zu prüfen, aktiviere „Python“ unter Systemeinstellungen > Datenschutz & Sicherheit > Festplattenvollzugriff.' ;;
        pt:permessi_mac) printf '%s' 'Se o macOS pedir acesso à Mesa, aos Documentos ou aos Downloads, clique em Permitir. Para verificar o Mac inteiro, ative "Python" em Ajustes do Sistema > Privacidade e Segurança > Acesso Total ao Disco.' ;;
        pl:permessi_mac) printf '%s' 'Jeśli macOS poprosi o dostęp do Biurka, Dokumentów lub Pobranych, kliknij Pozwól. Aby sprawdzić cały komputer, włącz „Python” w Ustawieniach systemowych > Prywatność i ochrona > Pełny dostęp do dysku.' ;;
        ru:permessi_mac) printf '%s' 'Если macOS запросит доступ к рабочему столу, документам или загрузкам, нажмите «Разрешить». Чтобы проверять весь Mac, включите «Python» в «Системные настройки > Конфиденциальность и безопасность > Полный доступ к диску».' ;;
        zh:permessi_mac) printf '%s' '如果 macOS 请求访问桌面、文稿或下载，请点“允许”。要检查整台 Mac，请在“系统设置 > 隐私与安全性 > 完全磁盘访问权限”中打开“Python”。' ;;
        ja:permessi_mac) printf '%s' 'macOS がデスクトップ、書類、ダウンロードへのアクセスを求めたら「許可」を押してください。Mac 全体を調べるには、システム設定 > プライバシーとセキュリティ > フルディスクアクセス で「Python」をオンにしてください。' ;;
    esac
}

dire() { printf '%s\n' "$(t "$1")"; }
esegui() { { printf '\n$ %s\n' "$*"; "$@" </dev/null; } >>"$LOG" 2>&1; }
fallito() { dire "$1"; printf '  %s\n' "$LOG"; exit 1; }
scarica() { curl -fL --retry 3 --progress-bar -o "$2" "$1" </dev/null; }

# Un Python di python.org con la parte grafica giusta (quello di Apple apre una richiesta di sviluppatore).
trova_python() {
    local p
    for p in /Library/Frameworks/Python.framework/Versions/$SERIE_PY/bin/python3 \
             /Library/Frameworks/Python.framework/Versions/3.12/bin/python3; do
        [ -x "$p" ] || continue
        "$p" -c 'import tkinter, venv, ensurepip; assert 8.6 <= tkinter.TkVersion < 9' >/dev/null 2>&1 || continue
        SISTEMA_PY="$p"
        return 0
    done
    return 1
}

# Installa un pacchetto solo se ha la firma Apple di chi lo deve aver fatto.
installa_pacchetto() {
    local firma
    firma="$(pkgutil --check-signature "$1" </dev/null 2>&1)" || { printf '%s\n' "$firma" >>"$LOG"; return 1; }
    printf '%s\n' "$firma" >>"$LOG"
    printf '%s\n' "$firma" | grep -q "Developer ID Installer: $2" || return 1
    esegui sudo installer -pkg "$1" -target /
}

componente_python() {
    trova_python && return 0
    local n url serie
    serie="$(printf '%s' "$SERIE_PY" | sed 's/\./\\./g')"
    for n in $(curl -fsSL https://www.python.org/ftp/python/ </dev/null |
               sed -n "s/.*href=\"$serie\.\([0-9][0-9]*\)\/\".*/\1/p" | sort -rn); do
        url="https://www.python.org/ftp/python/$SERIE_PY.$n/python-$SERIE_PY.$n-macos11.pkg"
        curl -fsIL "$url" >/dev/null 2>&1 </dev/null || continue
        scarica "$url" "$LAVORO/interprete.pkg" || return 1
        installa_pacchetto "$LAVORO/interprete.pkg" "Python Software Foundation" || return 1
        break
    done
    trova_python
}

componente_motore() {
    [ -x /usr/local/clamav/bin/clamscan ] && [ -x /usr/local/clamav/sbin/clamd ] && return 0
    local url
    url="$("$SISTEMA_PY" - <<'PY' 2>>"$LOG"
import json, urllib.request
req = urllib.request.Request("https://api.github.com/repos/Cisco-Talos/clamav/releases/latest",
                             headers={"User-Agent": "MioAntivirus-installazione"})
with urllib.request.urlopen(req, timeout=60) as r:
    assets = json.load(r)["assets"]
print(next(a["browser_download_url"] for a in assets if a["name"].endswith(".macos.universal.pkg")))
PY
)"
    case "$url" in
        https://github.com/Cisco-Talos/clamav/releases/download/*) ;;
        *) return 1 ;;
    esac
    scarica "$url" "$LAVORO/motore.pkg" || return 1
    installa_pacchetto "$LAVORO/motore.pkg" "Cisco" || return 1
    [ -x /usr/local/clamav/bin/clamscan ]
}

# I certificati per le connessioni sicure: il Python di python.org li mette con questo comando.
certificati() {
    local c="/Applications/Python $SERIE_PY/Install Certificates.command"
    "$SISTEMA_PY" -c 'import urllib.request; urllib.request.urlopen("https://github.com", timeout=30)' >/dev/null 2>&1 && return 0
    [ -x "$c" ] && esegui "$c"
}

chiudi_programma() {
    "$SISTEMA_PY" - <<'PY' 2>/dev/null
import socket, time
try:
    with socket.create_connection(("127.0.0.1", 47831), timeout=3) as s:
        s.sendall(b"quit")
    time.sleep(3)
except OSError:
    pass
PY
}

programma() {
    "$SISTEMA_PY" - "$SORGENTE" "$APP" "$CHIAVE" "$VERSIONE_ONLINE" >>"$LOG" 2>&1 <<'PY'
import hashlib, json, os, sys, urllib.request
base, app, key, online = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]


def get(name):
    req = urllib.request.Request(f"{base}/{name}", headers={"User-Agent": "MioAntivirus-installazione"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def put(name, data):
    path = os.path.join(app, name)
    with open(path + ".nuovo", "wb") as f:
        f.write(data)
    os.replace(path + ".nuovo", path)


try:
    manifest = json.loads(get("versione.json"))
    code = get("mio_antivirus.py")
    extra = {name: get(name) for name in ("LICENZE.txt", "disinstalla_mac.sh")}
except Exception as e:
    print("download non riuscito:", e)
    sys.exit(2)
n = int(key, 16)
size = (n.bit_length() + 7) // 8
sha = hashlib.sha256(code).hexdigest()
digest = bytes.fromhex("3031300d060960864801650304020105000420") + \
    hashlib.sha256(f"{manifest['version']}\n{sha}".encode()).digest()
expected = b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest
if size < 256 or sha != manifest["sha256"] or pow(int(manifest["sig"], 16), 65537, n).to_bytes(size, "big") != expected:
    print("firma non valida")
    sys.exit(3)
put("mio_antivirus.py", code)
put("aggiornamenti.json", json.dumps({"url": online, "n": key}).encode())
put("LICENZE.txt", extra["LICENZE.txt"])
put("disinstalla.sh", extra["disinstalla_mac.sh"])
print("programma versione", manifest["version"], "installato")
PY
}

# La parte che legge le firme digitali non riconosce le versioni di OpenSSL come 3.0.13: si corregge qui.
rattoppa_firme() {
    "$PY" - >>"$LOG" 2>&1 <<'PY'
import pathlib, sysconfig
cartella = pathlib.Path(sysconfig.get_paths()["purelib"], "oscrypto", "_openssl")
for nome in ("_libcrypto_cffi.py", "_libcrypto_ctypes.py"):
    f = cartella / nome
    if f.is_file():
        testo = f.read_text(encoding="utf-8")
        nuovo = testo.replace(r"\\d\\.\\d\\.\\d[a-z]*", r"\\d\\.\\d+\\.\\d+[a-z]*")
        if nuovo != testo:
            f.write_text(nuovo, encoding="utf-8")
            print("corretto", nome)
PY
}

motori() {
    esegui "$SISTEMA_PY" -m venv --clear "$APP/venv" || fallito no_componenti
    PY="$APP/venv/bin/python"
    esegui "$PY" -m pip install --disable-pip-version-check --upgrade pip
    esegui "$PY" -m pip install --disable-pip-version-check --only-binary=:all: pillow numpy || fallito no_componenti
    esegui "$PY" -m pip install --disable-pip-version-check pystray pefile 'signify==0.7.1' || fallito no_componenti
    rattoppa_firme
    esegui "$PY" -m pip install --disable-pip-version-check --upgrade --only-binary=:all: yara-x || dire senza_secondo
}

# L'applicazione da aprire con un doppio clic (in Applicazioni dell'utente), con la sua icona.
applicazione() {
    local radice="$HOME/Applications/Mio Antivirus.app" insieme lato
    rm -rf "$radice"
    mkdir -p "$radice/Contents/MacOS" "$radice/Contents/Resources" || return 1
    cat >"$radice/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Mio Antivirus</string>
<key>CFBundleIdentifier</key><string>com.cyberlexxio.mioantivirus</string>
<key>CFBundleExecutable</key><string>MioAntivirus</string>
<key>CFBundleIconFile</key><string>icona</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>13</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
    printf '#!/bin/sh\nexec "%s" "%s" "$@"\n' "$PY" "$APP/mio_antivirus.py" >"$radice/Contents/MacOS/MioAntivirus"
    chmod 755 "$radice/Contents/MacOS/MioAntivirus"
    insieme="$LAVORO/icona.iconset"
    mkdir -p "$insieme"
    for lato in 16 32 128 256; do
        esegui sips -z "$lato" "$lato" "$HOME/.mio_antivirus/icona.png" --out "$insieme/icon_${lato}x${lato}.png"
    done
    esegui iconutil -c icns "$insieme" -o "$radice/Contents/Resources/icona.icns"
    return 0
}

main() {
    set -u
    LINGUA="$(lingua_del_sistema)"
    if [ "$(uname -s)" != Darwin ]; then
        dire non_mac
        exit 1
    fi
    if [ "$(id -u)" = 0 ]; then
        dire senza_sudo
        exit 1
    fi
    SORGENTE="${MIO_SORGENTE:-https://raw.githubusercontent.com/CyberLexxio/mio-antivirus/main}"
    APP="$HOME/Library/Application Support/MioAntivirus"
    LOG="$APP/installazione.log"
    mkdir -p "$APP" || exit 1
    : >"$LOG"
    LAVORO="$(mktemp -d)" || exit 1
    trap 'rm -rf "$LAVORO"' EXIT
    dire inizio
    [ "$(sw_vers -productVersion | cut -d. -f1)" -ge 26 ] 2>/dev/null || dire mac_vecchio
    dire serve_password
    sudo -v || exit 1
    dire passo1
    componente_python || fallito no_componenti
    certificati
    componente_motore || fallito no_componenti
    chiudi_programma
    dire passo2
    programma
    case $? in
        0) ;;
        3) fallito firma ;;
        *) fallito no_download ;;
    esac
    dire passo3
    motori
    # se il programma non riesce a partire lo si dice, invece di scrivere "Fatto"
    esegui "$PY" "$APP/mio_antivirus.py" --integra || fallito non_parte
    dire passo4_mac
    applicazione || fallito no_componenti
    open "$HOME/Applications/Mio Antivirus.app" </dev/null
    dire fatto_mac
    dire permessi_mac
}

main "$@"
