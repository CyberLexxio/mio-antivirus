#!/usr/bin/env bash
# Toglie Mio Antivirus da Linux. Uso:  bash disinstalla_linux.sh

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
        it:tolto) printf '%s' 'Mio Antivirus è stato disinstallato.' ;;
        en:tolto) printf '%s' 'Mio Antivirus has been uninstalled.' ;;
        es:tolto) printf '%s' 'Mio Antivirus se ha desinstalado.' ;;
        fr:tolto) printf '%s' 'Mio Antivirus a été désinstallé.' ;;
        de:tolto) printf '%s' 'Mio Antivirus wurde deinstalliert.' ;;
        pt:tolto) printf '%s' 'O Mio Antivirus foi desinstalado.' ;;
        pl:tolto) printf '%s' 'Mio Antivirus został odinstalowany.' ;;
        ru:tolto) printf '%s' 'Mio Antivirus удалён.' ;;
        zh:tolto) printf '%s' 'Mio Antivirus 已卸载。' ;;
        ja:tolto) printf '%s' 'Mio Antivirus をアンインストールしました。' ;;
        it:dati_restano) printf '%s' 'Impostazioni, cronologia e quarantena restano in questa cartella (cancellala se non ti servono):' ;;
        en:dati_restano) printf '%s' 'Settings, history and quarantine stay in this folder (delete it if you don'"'"'t need them):' ;;
        es:dati_restano) printf '%s' 'Los ajustes, el historial y la cuarentena quedan en esta carpeta (bórrala si no los necesitas):' ;;
        fr:dati_restano) printf '%s' 'Les réglages, l'"'"'historique et la quarantaine restent dans ce dossier (supprimez-le si vous n'"'"'en avez pas besoin) :' ;;
        de:dati_restano) printf '%s' 'Einstellungen, Verlauf und Quarantäne bleiben in diesem Ordner (lösche ihn, wenn du sie nicht brauchst):' ;;
        pt:dati_restano) printf '%s' 'As configurações, o histórico e a quarentena ficam nesta pasta (apague-a se não precisar):' ;;
        pl:dati_restano) printf '%s' 'Ustawienia, historia i kwarantanna zostają w tym folderze (usuń go, jeśli ich nie potrzebujesz):' ;;
        ru:dati_restano) printf '%s' 'Настройки, история и карантин остаются в этой папке (удалите её, если они не нужны):' ;;
        zh:dati_restano) printf '%s' '设置、历史记录和隔离区保留在此文件夹中（如不需要可删除）：' ;;
        ja:dati_restano) printf '%s' '設定、履歴、隔離ファイルはこのフォルダーに残ります（不要なら削除してください）：' ;;
    esac
}

dire() { printf '%s\n' "$(t "$1")"; }

main() {
    set -u
    LINGUA="$(lingua_del_sistema)"
    local dati="${XDG_DATA_HOME:-$HOME/.local/share}" conf="${XDG_CONFIG_HOME:-$HOME/.config}" cartella f
    python3 - <<'PY' 2>/dev/null
import socket, time
try:
    with socket.create_connection(("127.0.0.1", 47831), timeout=3) as s:
        s.sendall(b"quit")
    time.sleep(3)
except OSError:
    pass
PY
    rm -f "$conf/autostart/mio-antivirus.desktop" "$dati/applications/mio-antivirus.desktop" \
        "$dati/kio/servicemenus/mio-antivirus.desktop"
    for cartella in "$dati/nautilus/scripts" "$dati/nemo/scripts"; do
        for f in "$cartella"/*; do
            [ -f "$f" ] && head -n 3 "$f" | grep -q '^# Mio Antivirus' && rm -f "$f"
        done
    done
    rm -rf "$dati/mio-antivirus"
    dire tolto
    dire dati_restano
    printf '  %s\n' "$HOME/.mio_antivirus"
}

main "$@"
