#!/usr/bin/env bash
# Mio Antivirus per Linux (Ubuntu, Debian, Mint, Fedora, Arch, openSUSE) - creatore del programma: CyberLexxio
# Uso, da utente normale (la password di amministratore la chiede lui):  bash installa_linux.sh

# La chiave pubblica con cui e' firmato il programma: senza quella firma non si installa niente.
CHIAVE="0xa6e157c1168c4f47e8f5d69fe4d51835f32c3bf168bb41b898d4e0f1f67cb1ea2ab518082cc169e7e42947a8397ad804b8f9388e5ab657074e25e7daf65ea964b481c0391b400a5e818825a3d41fdb7ae345f91a0fe0eaae3f3bdabfe9786a48ff3e07208a08e9410acf6674f775f76a51b9f58fb9e76b80a55858f1364f80835fdc1be5b2ba8a9ee33247174164ac553e5fddb0bd1842a586e04d604b1433e913939a938417b1ac47b57d30f15df22b4c49e4de3a1b216123d3e2227327a024f86088b287876d9606888a5b98a225b70421f29b25970c67a83613c6145a3dad43330d0a39561bb266363e3da92ff0e92c6a41540087e7cc5514bb40e56ab9976b67eabc2594a66154ee85e9b418643f19adb37f97a453bd0c625b5d105f0234d08a98e1ef766889455ce7de575852d84428ee7c9bbdaea3df96408f7e307c95a564a08ee16efd4154de1313aac05541cfd3aa7098a78237967351f92198437f297d5403bec153e8d07080000b76e0874224b8b82e516d9030dd0e60806e9279"
VERSIONE_ONLINE="https://raw.githubusercontent.com/CyberLexxio/mio-antivirus/main/versione.json"

lingua_del_sistema() {
    local l="${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}"
    l="${l%%.*}"; l="${l%%_*}"; l="$(printf '%s' "$l" | tr '[:upper:]' '[:lower:]')"
    case "$l" in
        it|en|es|fr|de|pt|pl|ru|zh|ja) printf '%s' "$l" ;;
        ""|c|posix) printf 'it' ;;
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
        it:passo4) printf '%s' '4/4 Scarico le firme dei virus (la prima volta può volerci qualche minuto)...' ;;
        en:passo4) printf '%s' '4/4 Downloading the virus signatures (the first time it can take a few minutes)...' ;;
        es:passo4) printf '%s' '4/4 Descargando las firmas de virus (la primera vez puede tardar unos minutos)...' ;;
        fr:passo4) printf '%s' '4/4 Téléchargement des signatures de virus (la première fois, cela peut prendre quelques minutes)...' ;;
        de:passo4) printf '%s' '4/4 Virensignaturen werden geladen (beim ersten Mal kann das ein paar Minuten dauern)...' ;;
        pt:passo4) printf '%s' '4/4 Baixando as assinaturas de vírus (na primeira vez pode levar alguns minutos)...' ;;
        pl:passo4) printf '%s' '4/4 Pobieranie sygnatur wirusów (za pierwszym razem może to potrwać kilka minut)...' ;;
        ru:passo4) printf '%s' '4/4 Загрузка вирусных сигнатур (в первый раз это может занять несколько минут)...' ;;
        zh:passo4) printf '%s' '4/4 正在下载病毒特征库（第一次可能需要几分钟）……' ;;
        ja:passo4) printf '%s' '4/4 ウイルス定義をダウンロードしています（初回は数分かかることがあります）…' ;;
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
        it:non_supportato) printf '%s' 'Questa distribuzione di Linux non è ancora supportata (servono apt, dnf, pacman o zypper).' ;;
        en:non_supportato) printf '%s' 'This Linux distribution is not supported yet (apt, dnf, pacman or zypper is needed).' ;;
        es:non_supportato) printf '%s' 'Esta distribución de Linux todavía no es compatible (se necesita apt, dnf, pacman o zypper).' ;;
        fr:non_supportato) printf '%s' 'Cette distribution Linux n'"'"'est pas encore prise en charge (apt, dnf, pacman ou zypper est nécessaire).' ;;
        de:non_supportato) printf '%s' 'Diese Linux-Distribution wird noch nicht unterstützt (apt, dnf, pacman oder zypper erforderlich).' ;;
        pt:non_supportato) printf '%s' 'Esta distribuição Linux ainda não é compatível (é preciso apt, dnf, pacman ou zypper).' ;;
        pl:non_supportato) printf '%s' 'Ta dystrybucja Linuksa nie jest jeszcze obsługiwana (potrzebny jest apt, dnf, pacman lub zypper).' ;;
        ru:non_supportato) printf '%s' 'Этот дистрибутив Linux пока не поддерживается (нужен apt, dnf, pacman или zypper).' ;;
        zh:non_supportato) printf '%s' '暂不支持此 Linux 发行版（需要 apt、dnf、pacman 或 zypper）。' ;;
        ja:non_supportato) printf '%s' 'この Linux ディストリビューションにはまだ対応していません（apt、dnf、pacman、zypper のいずれかが必要です）。' ;;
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
        it:firme_dopo) printf '%s' 'Le firme non sono ancora arrivate: il sistema le scaricherà da solo più tardi.' ;;
        en:firme_dopo) printf '%s' 'The signatures haven'"'"'t arrived yet: the system will download them by itself later.' ;;
        es:firme_dopo) printf '%s' 'Las firmas aún no han llegado: el sistema las descargará solo más tarde.' ;;
        fr:firme_dopo) printf '%s' 'Les signatures ne sont pas encore arrivées : le système les téléchargera tout seul plus tard.' ;;
        de:firme_dopo) printf '%s' 'Die Signaturen sind noch nicht da: Das System lädt sie später selbst herunter.' ;;
        pt:firme_dopo) printf '%s' 'As assinaturas ainda não chegaram: o sistema vai baixá-las sozinho mais tarde.' ;;
        pl:firme_dopo) printf '%s' 'Sygnatury jeszcze nie dotarły: system sam je później pobierze.' ;;
        ru:firme_dopo) printf '%s' 'Сигнатуры ещё не пришли: система загрузит их сама позже.' ;;
        zh:firme_dopo) printf '%s' '特征库尚未下载完成：系统稍后会自动下载。' ;;
        ja:firme_dopo) printf '%s' '定義ファイルはまだ届いていません。システムが後で自動的にダウンロードします。' ;;
        it:fatto) printf '%s' 'Fatto! Mio Antivirus si sta aprendo. Lo trovi anche nel menu delle applicazioni.' ;;
        en:fatto) printf '%s' 'Done! Mio Antivirus is opening. You also find it in the applications menu.' ;;
        es:fatto) printf '%s' '¡Listo! Mio Antivirus se está abriendo. También lo encuentras en el menú de aplicaciones.' ;;
        fr:fatto) printf '%s' 'C'"'"'est fait ! Mio Antivirus s'"'"'ouvre. Vous le trouvez aussi dans le menu des applications.' ;;
        de:fatto) printf '%s' 'Fertig! Mio Antivirus wird geöffnet. Du findest es auch im Anwendungsmenü.' ;;
        pt:fatto) printf '%s' 'Pronto! O Mio Antivirus está abrindo. Você também o encontra no menu de aplicativos.' ;;
        pl:fatto) printf '%s' 'Gotowe! Mio Antivirus się otwiera. Znajdziesz go też w menu programów.' ;;
        ru:fatto) printf '%s' 'Готово! Mio Antivirus открывается. Он также есть в меню приложений.' ;;
        zh:fatto) printf '%s' '完成！Mio Antivirus 正在打开。你也可以在应用程序菜单中找到它。' ;;
        ja:fatto) printf '%s' '完了です！Mio Antivirus を開いています。アプリケーションメニューからも開けます。' ;;
        it:fatto_dopo) printf '%s' 'Fatto! Apri Mio Antivirus dal menu delle applicazioni.' ;;
        en:fatto_dopo) printf '%s' 'Done! Open Mio Antivirus from the applications menu.' ;;
        es:fatto_dopo) printf '%s' '¡Listo! Abre Mio Antivirus desde el menú de aplicaciones.' ;;
        fr:fatto_dopo) printf '%s' 'C'"'"'est fait ! Ouvrez Mio Antivirus depuis le menu des applications.' ;;
        de:fatto_dopo) printf '%s' 'Fertig! Öffne Mio Antivirus über das Anwendungsmenü.' ;;
        pt:fatto_dopo) printf '%s' 'Pronto! Abra o Mio Antivirus pelo menu de aplicativos.' ;;
        pl:fatto_dopo) printf '%s' 'Gotowe! Otwórz Mio Antivirus z menu programów.' ;;
        ru:fatto_dopo) printf '%s' 'Готово! Откройте Mio Antivirus из меню приложений.' ;;
        zh:fatto_dopo) printf '%s' '完成！请从应用程序菜单打开 Mio Antivirus。' ;;
        ja:fatto_dopo) printf '%s' '完了です！アプリケーションメニューから Mio Antivirus を開いてください。' ;;
    esac
}

dire() { printf '%s\n' "$(t "$1")"; }
esegui() { { printf '\n$ %s\n' "$*"; "$@" </dev/null; } >>"$LOG" 2>&1; }
fallito() { dire "$1"; printf '  %s\n' "$LOG"; exit 1; }
amministratore() { if [ "$(id -u)" = 0 ]; then esegui "$@"; else esegui sudo "$@"; fi; }

# L'interprete della distribuzione: e' quello che vede i componenti appena installati.
# (Un altro Python messo a mano nel PC potrebbe non avere la parte grafica.)
scegli_python() {
    local p
    for p in /usr/bin/python3 /usr/bin/python3.[0-9]* python3; do
        command -v "$p" >/dev/null 2>&1 || continue
        "$p" -c 'import sys, tkinter, venv, ensurepip; sys.exit(sys.version_info < (3, 9))' >/dev/null 2>&1 || continue
        SISTEMA_PY="$(command -v "$p")"
        return 0
    done
    return 1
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

componenti() {
    if command -v apt-get >/dev/null 2>&1; then
        local aveva_demone=0
        dpkg -s clamav-daemon >/dev/null 2>&1 && aveva_demone=1
        amministratore apt-get update
        amministratore env DEBIAN_FRONTEND=noninteractive apt-get install -y \
            python3 python3-tk python3-venv python3-pil clamav clamav-daemon clamav-freshclam || fallito no_componenti
        local p
        for p in python3-numpy python3-pefile python3-pil.imagetk python3-gi libnotify-bin; do
            amministratore env DEBIAN_FRONTEND=noninteractive apt-get install -y "$p"
        done
        amministratore env DEBIAN_FRONTEND=noninteractive apt-get install -y gir1.2-ayatanaappindicator3-0.1 ||
            amministratore env DEBIAN_FRONTEND=noninteractive apt-get install -y gir1.2-appindicator3-0.1
        # il programma accende il suo motore solo quando serve: il servizio di sistema sprecherebbe memoria
        if [ "$aveva_demone" = 0 ] && command -v systemctl >/dev/null 2>&1; then
            amministratore systemctl disable --now clamav-daemon.socket clamav-daemon.service
        fi
        SERVIZIO=clamav-freshclam
    elif command -v dnf >/dev/null 2>&1; then
        amministratore dnf install -y python3 python3-tkinter python3-pillow clamav clamav-freshclam clamd ||
            fallito no_componenti
        local p
        for p in python3-numpy python3-pefile python3-pip python3-gobject libayatana-appindicator-gtk3 libnotify; do
            amministratore dnf install -y "$p"
        done
        SERVIZIO=clamav-freshclam
    elif command -v pacman >/dev/null 2>&1; then
        amministratore pacman -S --needed --noconfirm python tk python-pillow clamav || fallito no_componenti
        local p
        for p in python-numpy python-pefile python-gobject libayatana-appindicator libnotify; do
            amministratore pacman -S --needed --noconfirm "$p"
        done
        SERVIZIO=clamav-freshclam
    elif command -v zypper >/dev/null 2>&1; then
        amministratore zypper --non-interactive install python3 python3-tk python3-Pillow clamav ||
            fallito no_componenti
        local p
        for p in python3-numpy python3-pefile python3-gobject typelib-1_0-AyatanaAppIndicator3-0_1 libnotify-tools; do
            amministratore zypper --non-interactive install "$p"
        done
        SERVIZIO=freshclam
    else
        dire non_supportato
        exit 1
    fi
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
    extra = {name: get(name) for name in ("LICENZE.txt", "disinstalla_linux.sh")}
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
put("disinstalla.sh", extra["disinstalla_linux.sh"])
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
    esegui "$SISTEMA_PY" -m venv --clear --system-site-packages "$APP/venv" || fallito no_componenti
    PY="$APP/venv/bin/python"
    esegui "$PY" -m pip install --disable-pip-version-check --upgrade pystray
    esegui "$PY" -m pip install --disable-pip-version-check 'signify==0.7.1'
    rattoppa_firme
    esegui "$PY" -c 'import numpy, pefile' ||
        esegui "$PY" -m pip install --disable-pip-version-check --only-binary=numpy,pefile numpy pefile
    # secondo motore: esiste solo per i computer a 64 bit
    if [ "$(getconf LONG_BIT)" != 64 ] ||
       ! esegui "$PY" -m pip install --disable-pip-version-check --upgrade --only-binary=:all: yara-x; then
        dire senza_secondo
    fi
}

firme() {
    # le firme del motore le tiene aggiornate il servizio del sistema
    [ -n "${MIO_SENZA_FIRME:-}" ] && return 0
    if [ -d /run/systemd/system ]; then
        amministratore systemctl stop "$SERVIZIO"
        amministratore freshclam || dire firme_dopo
        amministratore systemctl enable --now "$SERVIZIO"
    else
        amministratore freshclam || dire firme_dopo
    fi
}

main() {
    set -u
    LINGUA="$(lingua_del_sistema)"
    if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        dire senza_sudo
        exit 1
    fi
    SORGENTE="${MIO_SORGENTE:-https://raw.githubusercontent.com/CyberLexxio/mio-antivirus/main}"
    APP="${XDG_DATA_HOME:-$HOME/.local/share}/mio-antivirus"
    LOG="$APP/installazione.log"
    mkdir -p "$APP" || exit 1
    : >"$LOG"
    dire inizio
    if [ "$(id -u)" != 0 ]; then
        dire serve_password
        sudo -v || exit 1
    fi
    dire passo1
    componenti
    scegli_python || fallito no_componenti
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
    dire passo4
    firme
    # se il programma non riesce a partire lo si dice, invece di scrivere "Fatto"
    esegui "$PY" "$APP/mio_antivirus.py" --integra || fallito non_parte
    if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
        nohup "$PY" "$APP/mio_antivirus.py" >/dev/null 2>&1 </dev/null &
        dire fatto
    else
        dire fatto_dopo
    fi
}

main "$@"
